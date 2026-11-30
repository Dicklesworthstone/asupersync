//! Typed inbound admission through real V3 mTLS, including queued cancellation,
//! priority selection, cleanup ownership, and retained idempotency replies.

use super::*;
use asupersync::distributed::remote_owned::{
    RemoteAdmissionLimits, RemoteAdmissionUsage, RemotePeerLimits, RemotePriority,
    RemotePriorityPolicy, RemoteQueueLimits, RemoteQueueUsage, RemoteServiceAdmission,
};
use asupersync::distributed::{HasSchema, SchemaDescriptor};
use asupersync::remote::RemoteServiceWireOutcome;
use std::sync::Mutex;

// This input is used only by this one native journey. Its four runtime modes
// run sequentially, so no other test shares the deserialization witness.
static DESERIALIZATIONS: AtomicUsize = AtomicUsize::new(0);

#[derive(serde::Serialize)]
struct CountedInput(u64, u64);

impl HasSchema for CountedInput {
    fn schema() -> SchemaDescriptor {
        <(u64, u64)>::schema()
    }
}

impl<'de> serde::Deserialize<'de> for CountedInput {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        DESERIALIZATIONS.fetch_add(1, Ordering::SeqCst);
        let (left, right) =
            <(u64, u64) as serde::Deserialize>::deserialize(deserializer)?;
        Ok(Self(left, right))
    }
}

struct AdmittedAdd;
impl TypedRemoteComputation for AdmittedAdd {
    const NAME: &'static str = "typed.admitted.add";
    type Input = CountedInput;
    type Output = u64;
}

struct AdmittedWait;
impl TypedRemoteComputation for AdmittedWait {
    const NAME: &'static str = "typed.admitted.wait";
    type Input = ();
    type Output = ();
}

struct QueuedAdd;
impl TypedRemoteComputation for QueuedAdd {
    const NAME: &'static str = "typed.queued.add";
    type Input = CountedInput;
    type Output = u64;
}

struct UrgentAdd;
impl TypedRemoteComputation for UrgentAdd {
    const NAME: &'static str = "typed.urgent.add";
    type Input = CountedInput;
    type Output = u64;
}

fn service_admission() -> RemoteServiceAdmission {
    RemoteServiceAdmission::new_prioritized(
        RemoteAdmissionLimits {
            max_peers: 1,
            max_in_flight: 1,
            max_input_bytes: 1024,
        },
        [(
            NodeId::new("origin"),
            RemotePeerLimits {
                max_in_flight: 1,
                max_input_bytes: 1024,
                max_request_bytes: 1024,
            },
        )],
        RemoteQueueLimits {
            max_waiters: 2,
            max_waiters_per_peer: 2,
            max_input_bytes: 2048,
            max_input_bytes_per_peer: 2048,
        },
        RemotePriorityPolicy { max_bypass: 2 },
    )
    .unwrap()
}

fn recorded_sum(
    calls: Arc<AtomicUsize>,
    order: Arc<Mutex<Vec<&'static str>>>,
    label: &'static str,
) -> impl Fn(Cx, CountedInput) -> std::future::Ready<TypedRemoteOutcome<u64>>
+ Send
+ Sync
+ 'static {
    move |_, CountedInput(left, right)| {
        calls.fetch_add(1, Ordering::SeqCst);
        order.lock().unwrap().push(label);
        std::future::ready(TypedRemoteOutcome::Success(left + right))
    }
}

async fn fixture(
    cx: &Cx,
    runtime: RuntimeHandle,
    admission: RemoteServiceAdmission,
    order: Arc<Mutex<Vec<&'static str>>>,
) -> Fixture {
    Fixture::with_extra_registration(cx, runtime, move |registry, gate, calls| {
        admission
            .register_typed_json::<AdmittedAdd, _, _>(
                registry,
                limits(),
                ChildRegionSpec::inherit(),
                recorded_sum(Arc::clone(calls), Arc::clone(&order), "immediate"),
            )
            .unwrap();
        let gate = Arc::clone(gate);
        admission
            .register_typed_json::<AdmittedWait, _, _>(
                registry,
                limits(),
                ChildRegionSpec::inherit(),
                move |owner, ()| {
                    let gate = Arc::clone(&gate);
                    async move {
                        let _retired = Retirement(Arc::clone(&gate));
                        let mut cancellation = pin!(owner.cancelled());
                        poll_fn(|task| {
                            let result = cancellation.as_mut().poll(task);
                            if result.is_pending()
                                && !gate.parked.swap(true, Ordering::AcqRel)
                            {
                                gate.changed.notify_waiters();
                            }
                            result
                        })
                        .await;
                        let _ = owner.checkpoint();
                        gate.cancelled.store(true, Ordering::Release);
                        gate.changed.notify_waiters();
                        gate.wait(&gate.release).await;
                        TypedRemoteOutcome::Cancelled(owner.cancel_reason().unwrap())
                    }
                },
            )
            .unwrap();
        admission
            .register_typed_json_waiting::<QueuedAdd, _, _>(
                registry,
                limits(),
                ChildRegionSpec::inherit(),
                WAIT,
                recorded_sum(Arc::clone(calls), Arc::clone(&order), "queued"),
            )
            .unwrap();
        admission
            .register_typed_json_waiting_with_priority::<UrgentAdd, _, _>(
                registry,
                limits(),
                ChildRegionSpec::inherit(),
                WAIT,
                RemotePriority::Urgent,
                recorded_sum(Arc::clone(calls), order, "urgent"),
            )
            .unwrap();
        vec![
            AdmittedAdd::NAME,
            AdmittedWait::NAME,
            QueuedAdd::NAME,
            UrgentAdd::NAME,
        ]
    })
    .await
}

async fn wait_queued(cx: &Cx, admission: &RemoteServiceAdmission, expected: usize) {
    asupersync::time::timeout(cx.now(), WAIT, async {
        while admission.queue_usage().waiters != expected {
            asupersync::runtime::yield_now().await;
        }
    })
    .await
    .expect("actual service dispatches must reach the admission queue");
}

#[test]
fn typed_inbound_admission_owns_queued_and_active_work_through_mtls_cleanup_and_replay() {
    native(|cx, runtime| async move {
        DESERIALIZATIONS.store(0, Ordering::SeqCst);
        let admission = service_admission();
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut fixture = fixture(
            &cx,
            runtime,
            admission.clone(),
            Arc::clone(&order),
        )
        .await;
        let remote = fixture.remote_cx(&cx);
        let node = NodeId::new("worker");
        let held_bytes = PreparedTypedRemoteCall::<AdmittedWait>::encode(&(), limits())
            .unwrap()
            .encoded_len();
        let mut held =
            spawn_remote_typed::<AdmittedWait>(&remote, node.clone(), &(), limits()).unwrap();
        fixture.gate.wait(&fixture.gate.parked).await;
        assert_eq!(
            admission.usage(),
            RemoteAdmissionUsage {
                in_flight: 1,
                input_bytes: held_bytes,
            }
        );
        assert_eq!(
            admission.peer_usage(&NodeId::new("origin")),
            Some(admission.usage()),
            "the TLS-admitted peer owns the complete encoded input charge"
        );

        let mut refused =
            spawn_remote_typed::<AdmittedAdd>(&remote, node.clone(), &CountedInput(1, 2), limits()).unwrap();
        assert!(matches!(
            refused.join(&cx).await,
            Outcome::Ok(TypedRemoteOutcome::Failed(message))
                if message == "remote service admission refused: remote peer invocation limit reached"
        ));
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
        assert_eq!(DESERIALIZATIONS.load(Ordering::SeqCst), 0);

        let cancelled_input = CountedInput(90, 9);
        let cancelled_bytes =
            PreparedTypedRemoteCall::<QueuedAdd>::encode(&cancelled_input, limits())
                .unwrap()
                .encoded_len();
        let mut cancelled = spawn_remote_typed::<QueuedAdd>(
            &remote,
            node.clone(),
            &cancelled_input,
            limits(),
        )
        .unwrap();
        wait_queued(&cx, &admission, 1).await;
        assert_eq!(
            admission.queue_usage(),
            RemoteQueueUsage {
                waiters: 1,
                input_bytes: cancelled_bytes,
            }
        );
        assert!(matches!(
            cancelled.close(&cx).await,
            Outcome::Ok(TypedRemoteOutcome::Cancelled(reason))
                if reason == CancelReason::user("remote handle close")
        ));
        assert_eq!(admission.queue_usage(), RemoteQueueUsage::default());
        assert_eq!(admission.usage().in_flight, 1);
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
        assert_eq!(DESERIALIZATIONS.load(Ordering::SeqCst), 0);
        assert!(!fixture.gate.cancelled.load(Ordering::Acquire));

        let queued_input = CountedInput(20, 1);
        let urgent_input = CountedInput(40, 2);
        let queued_bytes = PreparedTypedRemoteCall::<QueuedAdd>::encode(&queued_input, limits())
            .unwrap()
            .encoded_len();
        let urgent_bytes = PreparedTypedRemoteCall::<UrgentAdd>::encode(&urgent_input, limits())
            .unwrap()
            .encoded_len();
        let mut queued =
            spawn_remote_typed::<QueuedAdd>(&remote, node.clone(), &queued_input, limits())
                .unwrap();
        wait_queued(&cx, &admission, 1).await;
        let mut urgent =
            spawn_remote_typed::<UrgentAdd>(&remote, node.clone(), &urgent_input, limits())
                .unwrap();
        wait_queued(&cx, &admission, 2).await;
        assert_eq!(
            admission.queue_usage(),
            RemoteQueueUsage {
                waiters: 2,
                input_bytes: queued_bytes + urgent_bytes,
            }
        );
        assert_eq!(
            admission.peer_queue_usage(&NodeId::new("origin")),
            Some(admission.queue_usage())
        );
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
        assert_eq!(DESERIALIZATIONS.load(Ordering::SeqCst), 0);

        // Control reaches the live typed handler despite both waiting slots
        // being full. Its real Pending cleanup keeps the active byte charge.
        let mut closing = Box::pin(held.close(&cx));
        poll_fn(|task| {
            assert!(closing.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        fixture.gate.wait(&fixture.gate.cancelled).await;
        assert!(!fixture.gate.retired.load(Ordering::Acquire));
        assert_eq!(
            admission.usage(),
            RemoteAdmissionUsage {
                in_flight: 1,
                input_bytes: held_bytes,
            }
        );
        assert_eq!(admission.queue_usage().waiters, 2);
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
        assert_eq!(DESERIALIZATIONS.load(Ordering::SeqCst), 0);
        fixture.gate.release();
        assert!(matches!(
            closing.await,
            Outcome::Ok(TypedRemoteOutcome::Cancelled(reason))
                if reason == CancelReason::user("remote handle close")
        ));
        assert!(fixture.gate.retired.load(Ordering::Acquire));
        assert!(matches!(
            urgent.join(&cx).await,
            Outcome::Ok(TypedRemoteOutcome::Success(42))
        ));
        assert!(matches!(
            queued.join(&cx).await,
            Outcome::Ok(TypedRemoteOutcome::Success(21))
        ));
        assert_eq!(*order.lock().unwrap(), ["urgent", "queued"]);
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 2);
        assert_eq!(DESERIALIZATIONS.load(Ordering::SeqCst), 2);
        assert_eq!(admission.usage(), RemoteAdmissionUsage::default());
        assert_eq!(admission.queue_usage(), RemoteQueueUsage::default());

        // A healthy execution still publishes the typed envelope. Its retained
        // V3 terminal can be replayed even after new execution admission closes.
        let prepared = PreparedTypedRemoteCall::<AdmittedAdd>::encode(&CountedInput(19, 23), limits())
            .unwrap();
        let request = SpawnRequest {
            remote_task_id: RemoteTaskId::next(),
            computation: ComputationName::new(AdmittedAdd::NAME),
            input: RemoteInput::new(prepared.encoded_input().to_vec()),
            lease: LEASE,
            idempotency_key: IdempotencyKey::from_raw(0x5459_5045_4144_4D49),
            budget: None,
            origin_node: NodeId::new("origin"),
            origin_region: cx.region_id(),
            origin_task: cx.task_id(),
        };
        let wire = RemoteServiceWireRequest::from_spawn_request(
            fixture.route.hello().clone(),
            &request,
        )
        .unwrap();
        let first = fixture.route.client().call(&cx, &wire).await.unwrap();
        assert!(matches!(
            &first,
            RemoteServiceWireResponse::Outcome {
                outcome: RemoteServiceWireOutcome::Success(_),
                ..
            }
        ));
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 3);
        assert_eq!(DESERIALIZATIONS.load(Ordering::SeqCst), 3);
        assert!(admission.close_admission());
        let replay = fixture.route.client().call(&cx, &wire).await.unwrap();
        assert_eq!(first, replay);
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 3);
        assert_eq!(DESERIALIZATIONS.load(Ordering::SeqCst), 3);
        let mut closed =
            spawn_remote_typed::<AdmittedAdd>(&remote, node, &CountedInput(2, 3), limits()).unwrap();
        assert!(matches!(
            closed.join(&cx).await,
            Outcome::Ok(TypedRemoteOutcome::Failed(message))
                if message == "remote service admission refused: remote executor admission is closed"
        ));
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 3);
        assert_eq!(DESERIALIZATIONS.load(Ordering::SeqCst), 3);
        assert_eq!(*order.lock().unwrap(), ["urgent", "queued", "immediate"]);
        assert_eq!(admission.usage(), RemoteAdmissionUsage::default());
        assert_eq!(admission.queue_usage(), RemoteQueueUsage::default());
        assert_eq!(
            admission.peer_usage(&NodeId::new("origin")),
            Some(RemoteAdmissionUsage::default())
        );
        drop(remote);
        fixture.finish(&cx).await;
    });
}
