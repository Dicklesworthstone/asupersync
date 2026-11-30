//! Real-file restart and native-runtime journeys for typed durable execution.
//! Registry sessions here exercise the authenticated-peer boundary; these local
//! policy fixtures do not claim to establish a new network/TLS handshake.

use super::super::{PreparedTypedRemoteCall, Signature, TypedRemoteStage, decode_value};
use super::*;
use crate::distributed::remote_owned::{
    RemoteAdmissionLimits, RemoteAdmissionUsage, RemotePeerLimits,
};
use crate::distributed::{HasSchema, SchemaDescriptor};
use crate::remote::{
    ComputationName, IdempotencyKey, NodeId, RemoteComputationDispatchError, RemoteError,
    RemoteInput, RemotePeerAdmissionPolicy, RemoteProtocolVersion, RemoteTaskId, SpawnRequest,
};
use crate::runtime::{RootDrainOutcome, Runtime, RuntimeBuilder};
use crate::sync::Notify;
use serde::{Deserialize, Serialize};
use std::future::poll_fn;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const VERSION: [u8; 32] = [19; 32];
const PEER: &str = "typed-durable-peer";
static REPLAY_DECODES: AtomicUsize = AtomicUsize::new(0);
static DRAIN_DECODES: AtomicUsize = AtomicUsize::new(0);

#[derive(Serialize)]
struct Input(u64);
impl HasSchema for Input {
    fn schema() -> SchemaDescriptor {
        u64::schema()
    }
}
impl<'de> Deserialize<'de> for Input {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        REPLAY_DECODES.fetch_add(1, Ordering::SeqCst);
        u64::deserialize(deserializer).map(Self)
    }
}
struct Work;
impl TypedRemoteComputation for Work {
    const NAME: &'static str = "typed.durable.work";
    type Input = Input;
    type Output = u64;
}
struct OtherName;
impl TypedRemoteComputation for OtherName {
    const NAME: &'static str = "typed.durable.other";
    type Input = Input;
    type Output = u64;
}
struct OtherSchema;
impl TypedRemoteComputation for OtherSchema {
    const NAME: &'static str = Work::NAME;
    type Input = Input;
    type Output = String;
}

fn codec_limits() -> TypedRemoteLimits {
    TypedRemoteLimits::new(4096, 4096)
}
fn journal_limits() -> DurableRemoteLimits {
    DurableRemoteLimits {
        max_entries: 8,
        max_peer_entries: 4,
        max_input_bytes: 4096,
        max_outcome_bytes: 16 * 1024,
        max_retained_bytes: 8 * 16 * 1024,
        max_journal_bytes: 1024 * 1024,
        retention_ms: 10_000,
    }
}

struct JournalFile {
    _directory: tempfile::TempDir,
    path: PathBuf,
}
#[cfg(test)]
impl JournalFile {
    fn create<C: TypedRemoteComputation>() -> (Self, DurableRemoteJournal) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let journal = DurableRemoteJournal::create_typed_json::<C>(
            file,
            VERSION,
            AuthKey::from_seed(99),
            journal_limits(),
        )
        .unwrap();
        (
            Self {
                _directory: directory,
                path,
            },
            journal,
        )
    }

    fn handle(&self) -> File {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .unwrap()
    }

    fn reopen<C: TypedRemoteComputation>(
        &self,
    ) -> Result<DurableRemoteJournal, DurableRemoteError> {
        DurableRemoteJournal::open_typed_json::<C>(
            self.handle(),
            VERSION,
            AuthKey::from_seed(99),
            journal_limits(),
        )
    }
}

fn runtime(workers: usize, sharded: bool) -> Runtime {
    let builder = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread().worker_threads(workers)
    };
    builder
        .thread_stack_size(32 * 1024 * 1024)
        .with_sharded_state(sharded)
        .blocking_threads(1, 1)
        .build()
        .unwrap()
}

fn matrix(case: impl Fn(usize, bool) + Send + 'static) {
    std::thread::Builder::new()
        .name("typed-durable-fixture".to_owned())
        .stack_size(32 * 1024 * 1024)
        .spawn(move || {
            for workers in [1, 2] {
                for sharded in [false, true] {
                    case(workers, sharded);
                }
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

fn run<F: Future>(runtime: &Runtime, future: F) -> F::Output {
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        crate::time::timeout(cx.now(), Duration::from_secs(15), future)
            .await
            .expect("typed durable workflow must finish and retire its owners")
    })
}

fn drained(runtime: &Runtime) {
    let report = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
    assert_eq!(report.live_tasks, 0);
    assert_eq!(report.live_regions, 0);
    assert_eq!(report.pending_spawns, 0);
    assert_eq!(report.pending_obligations, 0);
    assert_eq!(report.queued_finalizers, 0);
    assert!(!report.has_pending_obligation_posts);
}

async fn dispatch<C: TypedRemoteComputation>(
    cx: &Cx,
    registry: &RemoteComputationRegistry,
    peer: &str,
    key: u128,
    input: &[u8],
) -> Result<RemoteOutcome, RemoteComputationDispatchError> {
    let mut policy = RemotePeerAdmissionPolicy::new(
        RemoteProtocolVersion::V3,
        registry.schema_registry().clone(),
    );
    let peer = NodeId::new(peer);
    policy.grant_peer(peer.clone(), [C::NAME]).unwrap();
    let session = policy.admit(&policy.hello_for(peer)).unwrap();
    registry
        .dispatch(
            cx,
            &session,
            SpawnRequest {
                remote_task_id: RemoteTaskId::next(),
                computation: ComputationName::new(C::NAME),
                input: RemoteInput::new(input.to_vec()),
                lease: Duration::from_secs(30),
                idempotency_key: IdempotencyKey::from_raw(key),
                budget: None,
                // Neither admission nor durable identity may trust this label.
                origin_node: NodeId::new("untrusted-origin"),
                origin_region: cx.region_id(),
                origin_task: cx.task_id(),
            },
        )
        .await
}

fn success<C: TypedRemoteComputation<Output = u64>>(
    outcome: RemoteOutcome,
    expected: u64,
) -> Vec<u8> {
    let RemoteOutcome::Success(bytes) = outcome else {
        panic!("expected typed durable success, got {outcome:?}");
    };
    let value: u64 = decode_value(
        Signature::of::<C>().unwrap(),
        TypedRemoteStage::Response,
        &bytes,
        codec_limits(),
    )
    .unwrap();
    assert_eq!(value, expected);
    bytes
}

fn work_registry(
    owner: &Arc<DurableRemoteComputation>,
    calls: &Arc<AtomicUsize>,
) -> RemoteComputationRegistry {
    let mut registry = RemoteComputationRegistry::new();
    let calls = Arc::clone(calls);
    owner
        .register_typed_json::<Work, _, _>(&mut registry, codec_limits(), move |_, input| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move { TypedRemoteOutcome::Success(input.0) }
        })
        .unwrap();
    registry
}

#[test]
fn typed_journal_and_registration_pin_name_codec_schema_and_application_version() {
    let (file, journal) = JournalFile::create::<Work>();
    let fingerprint = journal.schema_fingerprint();
    let owner = Arc::new(DurableRemoteComputation::new(journal, || 1000));
    let mut registry = RemoteComputationRegistry::new();
    let wrong_name = owner.register_typed_json::<OtherName, _, _>(
        &mut registry,
        codec_limits(),
        |_, input| async move { TypedRemoteOutcome::Success(input.0) },
    );
    assert!(matches!(
        wrong_name,
        Err(TypedDurableRemoteError::Durable(
            DurableRemoteError::Configuration
        ))
    ));
    assert!(registry.is_empty());
    let wrong_schema = owner.register_typed_json::<OtherSchema, _, _>(
        &mut registry,
        codec_limits(),
        |_, _| async { TypedRemoteOutcome::Success(String::new()) },
    );
    assert!(matches!(
        wrong_schema,
        Err(TypedDurableRemoteError::Durable(
            DurableRemoteError::Configuration
        ))
    ));
    assert!(registry.is_empty());

    owner
        .register_typed_json::<Work, _, _>(&mut registry, codec_limits(), |_, input| async move {
            TypedRemoteOutcome::Success(input.0)
        })
        .unwrap();
    let mut ordinary = RemoteComputationRegistry::new();
    ordinary
        .register_typed_json::<Work, _, _>(codec_limits(), |_, input| async move {
            TypedRemoteOutcome::Success(input.0)
        })
        .unwrap();
    assert_eq!(registry.schema_registry().fingerprint(), fingerprint);
    assert_eq!(ordinary.schema_registry().fingerprint(), fingerprint);
    let duplicate =
        owner.register_typed_json::<Work, _, _>(&mut registry, codec_limits(), |_, _| async {
            panic!("duplicate registration cannot replace the handler")
        });
    assert!(duplicate.is_err());
    assert_eq!(registry.len(), 1);
    drop(registry);
    drop(owner);

    assert!(file.reopen::<OtherName>().is_err());
    assert!(file.reopen::<OtherSchema>().is_err());
    assert!(
        DurableRemoteJournal::open::<Input, u64>(
            file.handle(),
            Work::NAME,
            VERSION,
            AuthKey::from_seed(99),
            journal_limits(),
        )
        .is_err(),
        "the raw application schema cannot impersonate the codec schema"
    );
    assert!(
        DurableRemoteJournal::open_typed_json::<Work>(
            file.handle(),
            [20; 32],
            AuthKey::from_seed(99),
            journal_limits(),
        )
        .is_err()
    );
    let reopened = file.reopen::<Work>().unwrap();
    assert_eq!(
        reopened.records(),
        0,
        "registration performs no journal write"
    );
    assert_eq!(reopened.schema_fingerprint(), fingerprint);
}

#[test]
fn exact_typed_results_replay_after_restart_without_decoding_or_executing_again() {
    matrix(|workers, sharded| {
        REPLAY_DECODES.store(0, Ordering::SeqCst);
        let (file, journal) = JournalFile::create::<Work>();
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1000));
        let calls = Arc::new(AtomicUsize::new(0));
        let registry = work_registry(&owner, &calls);
        let input = PreparedTypedRemoteCall::<Work>::encode(&Input(42), codec_limits()).unwrap();
        let conflict = PreparedTypedRemoteCall::<Work>::encode(&Input(43), codec_limits()).unwrap();
        let native = runtime(workers, sharded);
        let original = run(&native, async {
            let cx = Cx::current().unwrap();
            let original = success::<Work>(
                dispatch::<Work>(&cx, &registry, PEER, 1, input.encoded_input())
                    .await
                    .unwrap(),
                42,
            );
            assert_eq!(
                success::<Work>(
                    dispatch::<Work>(&cx, &registry, PEER, 1, input.encoded_input())
                        .await
                        .unwrap(),
                    42,
                ),
                original,
            );
            let conflict =
                dispatch::<Work>(&cx, &registry, PEER, 1, conflict.encoded_input()).await;
            assert!(matches!(
                conflict,
                Err(RemoteComputationDispatchError::Execution(RemoteError::TransportError(message)))
                    if message.contains("conflicts")
            ));
            // The same key and bytes belong to a different authenticated peer.
            success::<Work>(
                dispatch::<Work>(&cx, &registry, "second-peer", 1, input.encoded_input())
                    .await
                    .unwrap(),
                42,
            );
            original
        });
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(REPLAY_DECODES.load(Ordering::SeqCst), 2);
        drop(registry);
        drop(owner);
        drained(&native);

        let journal = file.reopen::<Work>().unwrap();
        assert_eq!(
            journal.records(),
            4,
            "two peers each reserved and completed once"
        );
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1001));
        let registry = work_registry(&owner, &calls);
        let native = runtime(workers, sharded);
        run(&native, async {
            let cx = Cx::current().unwrap();
            for peer in [PEER, "second-peer"] {
                assert_eq!(
                    success::<Work>(
                        dispatch::<Work>(&cx, &registry, peer, 1, input.encoded_input())
                            .await
                            .unwrap(),
                        42,
                    ),
                    original,
                );
            }
        });
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(REPLAY_DECODES.load(Ordering::SeqCst), 2);
        drop(registry);
        drop(owner);
        drained(&native);
        assert_eq!(file.reopen::<Work>().unwrap().records(), 4);
    });
}

#[derive(Serialize)]
struct DrainInput(u64);
impl HasSchema for DrainInput {
    fn schema() -> SchemaDescriptor {
        u64::schema()
    }
}
impl<'de> Deserialize<'de> for DrainInput {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        DRAIN_DECODES.fetch_add(1, Ordering::SeqCst);
        u64::deserialize(deserializer).map(Self)
    }
}
struct Drain;
impl TypedRemoteComputation for Drain {
    const NAME: &'static str = "typed.durable.drain";
    type Input = DrainInput;
    type Output = u64;
}

#[derive(Default)]
struct Gate {
    started: AtomicBool,
    handler_returned: AtomicBool,
    draining: AtomicBool,
    release: AtomicBool,
    retired: AtomicBool,
    changed: Notify,
}
impl Gate {
    fn release(&self) {
        self.release.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }
}
struct Release(Arc<Gate>);
impl Drop for Release {
    fn drop(&mut self) {
        self.0.release();
    }
}
struct Retired(Arc<Gate>);
impl Drop for Retired {
    fn drop(&mut self) {
        self.0.retired.store(true, Ordering::Release);
        self.0.changed.notify_waiters();
    }
}

fn admission() -> RemoteServiceAdmission {
    RemoteServiceAdmission::new(
        RemoteAdmissionLimits {
            max_peers: 1,
            max_in_flight: 1,
            max_input_bytes: 4096,
        },
        [(
            NodeId::new(PEER),
            RemotePeerLimits {
                max_in_flight: 1,
                max_input_bytes: 4096,
                max_request_bytes: 4096,
            },
        )],
    )
    .unwrap()
}

#[test]
fn admitted_descendant_panic_is_persisted_after_drain_and_replays_when_admission_is_closed() {
    matrix(|workers, sharded| {
        DRAIN_DECODES.store(0, Ordering::SeqCst);
        let (file, journal) = JournalFile::create::<Drain>();
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1000));
        let admission = admission();
        let gates = Arc::new(Gate::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let body_calls = Arc::clone(&calls);
        let body_gates = Arc::clone(&gates);
        let mut registry = RemoteComputationRegistry::new();
        owner
            .register_typed_json_with_admission::<Drain, _, _>(
                &mut registry,
                &admission,
                ChildRegionSpec::inherit(),
                codec_limits(),
                move |body, input| {
                    let gates = Arc::clone(&body_gates);
                    body_calls.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let descendant = Arc::clone(&gates);
                        let _child = body
                            .spawn(move |child| async move {
                                let _retired = Retired(Arc::clone(&descendant));
                                let mut cancel = std::pin::pin!(child.cancelled());
                                poll_fn(|task| {
                                    let result = cancel.as_mut().poll(task);
                                    if result.is_pending()
                                        && !descendant.started.swap(true, Ordering::AcqRel)
                                    {
                                        descendant.changed.notify_waiters();
                                    }
                                    result
                                })
                                .await;
                                let _ = child.checkpoint();
                                descendant.draining.store(true, Ordering::Release);
                                descendant.changed.notify_waiters();
                                descendant
                                    .changed
                                    .wait_until(|| descendant.release.load(Ordering::Acquire))
                                    .await;
                                assert!(
                                    !descendant.release.load(Ordering::Acquire),
                                    "injected descendant cleanup panic after the body returned"
                                );
                            })
                            .unwrap();
                        gates
                            .changed
                            .wait_until(|| gates.started.load(Ordering::Acquire))
                            .await;
                        gates.handler_returned.store(true, Ordering::Release);
                        gates.changed.notify_waiters();
                        TypedRemoteOutcome::Success(input.0)
                    }
                },
            )
            .unwrap();
        let input =
            PreparedTypedRemoteCall::<Drain>::encode(&DrainInput(42), codec_limits()).unwrap();
        let native = runtime(workers, sharded);
        let _release = Release(Arc::clone(&gates));
        let terminal = run(&native, async {
            let cx = Cx::current().unwrap();
            let mut pending = Box::pin(dispatch::<Drain>(
                &cx,
                &registry,
                PEER,
                9,
                input.encoded_input(),
            ));
            let mut draining = Box::pin(
                gates
                    .changed
                    .wait_until(|| gates.draining.load(Ordering::Acquire)),
            );
            poll_fn(|task| {
                assert!(pending.as_mut().poll(task).is_pending());
                draining.as_mut().poll(task)
            })
            .await;
            drop(draining);
            assert!(gates.handler_returned.load(Ordering::Acquire));
            assert!(!gates.retired.load(Ordering::Acquire));
            assert!(owner.in_flight());
            assert_eq!(
                admission.usage(),
                RemoteAdmissionUsage {
                    in_flight: 1,
                    input_bytes: input.encoded_len()
                },
            );
            gates.release();
            let outcome = pending.await.unwrap();
            let RemoteOutcome::Panicked(message) = outcome else {
                panic!(
                    "post-body descendant panic must replace success before persistence: {outcome:?}"
                );
            };
            assert!(gates.retired.load(Ordering::Acquire));
            assert_eq!(admission.usage(), RemoteAdmissionUsage::default());
            message
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(DRAIN_DECODES.load(Ordering::SeqCst), 1);
        drop(registry);
        drop(owner);
        drained(&native);

        let journal = file.reopen::<Drain>().unwrap();
        assert_eq!(journal.records(), 2);
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1001));
        assert!(admission.close_admission());
        let mut registry = RemoteComputationRegistry::new();
        let replay_calls = Arc::clone(&calls);
        owner
            .register_typed_json_with_admission::<Drain, _, _>(
                &mut registry,
                &admission,
                ChildRegionSpec::inherit(),
                codec_limits(),
                move |_, input| {
                    replay_calls.fetch_add(1, Ordering::SeqCst);
                    async move { TypedRemoteOutcome::Success(input.0) }
                },
            )
            .unwrap();
        let native = runtime(workers, sharded);
        run(&native, async {
            let cx = Cx::current().unwrap();
            assert!(matches!(
                dispatch::<Drain>(&cx, &registry, PEER, 9, input.encoded_input()).await.unwrap(),
                RemoteOutcome::Panicked(message) if message == terminal
            ));
            assert_eq!(admission.usage(), RemoteAdmissionUsage::default());
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(DRAIN_DECODES.load(Ordering::SeqCst), 1);
        drop(registry);
        drop(owner);
        drained(&native);
        assert_eq!(file.reopen::<Drain>().unwrap().records(), 2);
    });
}

#[derive(Deserialize)]
struct Unencodable(u64);
impl HasSchema for Unencodable {
    fn schema() -> SchemaDescriptor {
        u64::schema()
    }
}
impl Serialize for Unencodable {
    fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
        let _ = self.0;
        Err(serde::ser::Error::custom("output serializer sentinel"))
    }
}
struct Refused;
impl TypedRemoteComputation for Refused {
    const NAME: &'static str = "typed.durable.refused";
    type Input = u64;
    type Output = Unencodable;
}

fn refused_registry(
    owner: &Arc<DurableRemoteComputation>,
    calls: &Arc<AtomicUsize>,
) -> RemoteComputationRegistry {
    let mut registry = RemoteComputationRegistry::new();
    let calls = Arc::clone(calls);
    owner
        .register_typed_json::<Refused, _, _>(&mut registry, codec_limits(), move |_, input| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move { TypedRemoteOutcome::Success(Unencodable(input)) }
        })
        .unwrap();
    registry
}

#[test]
fn request_and_response_codec_failures_are_retained_across_restart() {
    matrix(|workers, sharded| {
        let (file, journal) = JournalFile::create::<Refused>();
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1000));
        let calls = Arc::new(AtomicUsize::new(0));
        let registry = refused_registry(&owner, &calls);
        let input = PreparedTypedRemoteCall::<Refused>::encode(&42, codec_limits()).unwrap();
        let native = runtime(workers, sharded);
        let failures = run(&native, async {
            let cx = Cx::current().unwrap();
            let malformed = dispatch::<Refused>(&cx, &registry, PEER, 1, b"{}")
                .await
                .unwrap();
            let RemoteOutcome::Failed(request_failure) = malformed else {
                panic!("malformed typed input must produce a retained failed terminal");
            };
            assert!(request_failure.contains("typed durable remote execution refused"));
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            let response = dispatch::<Refused>(&cx, &registry, PEER, 2, input.encoded_input())
                .await
                .unwrap();
            let RemoteOutcome::Failed(response_failure) = response else {
                panic!("failed typed output encoding must produce a retained failed terminal");
            };
            assert!(response_failure.contains("output serializer sentinel"));
            (request_failure, response_failure)
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(registry);
        drop(owner);
        drained(&native);

        let journal = file.reopen::<Refused>().unwrap();
        assert_eq!(journal.records(), 4);
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1001));
        let registry = refused_registry(&owner, &calls);
        let native = runtime(workers, sharded);
        run(&native, async {
            let cx = Cx::current().unwrap();
            for (key, bytes, expected) in [
                (1, b"{}".as_slice(), &failures.0),
                (2, input.encoded_input(), &failures.1),
            ] {
                assert!(matches!(
                    dispatch::<Refused>(&cx, &registry, PEER, key, bytes).await.unwrap(),
                    RemoteOutcome::Failed(message) if &message == expected
                ));
            }
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(registry);
        drop(owner);
        drained(&native);
        assert_eq!(file.reopen::<Refused>().unwrap().records(), 4);
    });
}

mod recovery;
