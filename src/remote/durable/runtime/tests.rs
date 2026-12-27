//! Native ownership and restart journeys for the opt-in execution adapter.

use super::*;
use crate::channel::oneshot;
use crate::cx::ChildRegionSpec;
use crate::distributed::SchemaDescriptor;
use crate::obligation::eprocess::MonitorConfig;
use crate::observability::TaskInspectorConfig;
use crate::remote::{
    ComputationName, IdempotencyKey, NodeId, RemoteInput, RemotePeerAdmissionPolicy,
    RemoteProtocolVersion, RemoteTaskId, SpawnRequest,
};
use crate::runtime::config::ObligationLeakResponse;
use crate::runtime::{RootDrainOutcome, Runtime, RuntimeBuilder};
use crate::security::AuthKey;
use crate::sync::Notify;
use crate::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use crate::types::{Budget, CancelKind, CancelReason};
use std::future::poll_fn;
use std::path::PathBuf;
use std::sync::{Condvar, Mutex as StdMutex};
use std::task::Poll;
use std::time::Duration;

mod recovery;

const NAME: &str = "durable-native";
const PEER: &str = "authenticated-peer";
const VERSION: [u8; 32] = [7; 32];
const INPUT: &[u8] = b"one application effect";

struct Input;
struct Output;
struct OtherInput;

impl HasSchema for Input {
    fn schema() -> SchemaDescriptor {
        SchemaDescriptor::primitive("durable-native.input.v1")
    }
}

impl HasSchema for Output {
    fn schema() -> SchemaDescriptor {
        SchemaDescriptor::primitive("durable-native.output.v1")
    }
}

impl HasSchema for OtherInput {
    fn schema() -> SchemaDescriptor {
        SchemaDescriptor::primitive("durable-native.other-input.v1")
    }
}

fn limits() -> DurableRemoteLimits {
    DurableRemoteLimits {
        max_entries: 8,
        max_peer_entries: 4,
        max_input_bytes: 128,
        max_outcome_bytes: 512,
        max_retained_bytes: 4096,
        max_journal_bytes: 64 * 1024,
        retention_ms: 10_000,
    }
}

struct JournalFile {
    _directory: tempfile::TempDir,
    path: PathBuf,
}

// File provisioning is test-only even when the source audit reads this module
// without seeing its parent's `#[cfg(test)] mod tests` declaration.
#[cfg(test)]
impl JournalFile {
    fn create() -> (Self, DurableRemoteJournal) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let journal = DurableRemoteJournal::create::<Input, Output>(
            file,
            NAME,
            VERSION,
            AuthKey::from_seed(99),
            limits(),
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

    fn reopen(&self) -> Result<DurableRemoteJournal, DurableRemoteError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .unwrap();
        DurableRemoteJournal::open::<Input, Output>(
            file,
            NAME,
            VERSION,
            AuthKey::from_seed(99),
            limits(),
        )
    }
}

fn run<F: Future>(runtime: &Runtime, future: F) -> F::Output {
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        crate::time::timeout(cx.now(), Duration::from_secs(10), future)
            .await
            .expect("durable adapter workflow must terminate and retire its owners")
    })
}

fn native_runtime(workers: usize, blocking: bool) -> Runtime {
    let builder = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread().worker_threads(workers)
    };
    builder
        .blocking_threads(usize::from(blocking), usize::from(blocking))
        .build()
        .unwrap()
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

fn request(cx: &Cx, key: u128) -> SpawnRequest {
    SpawnRequest {
        remote_task_id: RemoteTaskId::next(),
        computation: ComputationName::new(NAME),
        input: RemoteInput::new(INPUT.to_vec()),
        lease: Duration::from_secs(20),
        idempotency_key: IdempotencyKey::from_raw(key),
        budget: None,
        origin_node: NodeId::new("untrusted-origin-metadata"),
        origin_region: cx.region_id(),
        origin_task: cx.task_id(),
    }
}

// This module is below remote's admission boundary. Only the fixture constructs
// the private invocation directly; the registered journey uses a real session.
fn invocation(cx: &Cx, key: u128) -> RemoteComputationInvocation {
    RemoteComputationInvocation {
        peer_node: NodeId::new(PEER),
        request: request(cx, key),
    }
}

fn records(owner: &DurableRemoteComputation) -> u64 {
    owner
        .journal
        .lock()
        .as_ref()
        .expect("journal returned to its owner")
        .records()
}

fn success(outcome: RemoteOutcome, expected: &[u8]) {
    match outcome {
        RemoteOutcome::Success(bytes) => assert_eq!(bytes, expected),
        other => panic!("expected exact durable success, got {other:?}"),
    }
}

#[derive(Default)]
struct WorkerGate {
    entered: AtomicBool,
    changed: Notify,
    released: StdMutex<bool>,
    release_changed: Condvar,
}

impl WorkerGate {
    fn block(&self) {
        self.entered.store(true, Ordering::Release);
        self.changed.notify_waiters();
        let released = self.released.lock().unwrap();
        let (released, _) = self
            .release_changed
            .wait_timeout_while(released, Duration::from_secs(15), |released| !*released)
            .unwrap();
        assert!(*released, "test must release the actual blocking worker");
    }

    fn release(&self) {
        *self
            .released
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
        self.release_changed.notify_all();
    }

    async fn entered(&self) {
        self.changed
            .wait_until(|| self.entered.load(Ordering::Acquire))
            .await;
    }
}

struct ReleaseOnDrop(Arc<WorkerGate>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct Retired(Arc<AtomicUsize>);

impl Drop for Retired {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
#[cfg(unix)]
fn native_compaction_retains_publication_and_file_ownership_after_waiter_drop() {
    for workers in [1, 2] {
        let (file, journal) = JournalFile::create();
        let replacement_path = file.path.with_file_name("replacement");
        let replacement = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&replacement_path)
            .unwrap();
        let now = Arc::new(AtomicU64::new(1000));
        let clock = Arc::clone(&now);
        let owner = Arc::new(DurableRemoteComputation::new(journal, move || {
            clock.load(Ordering::Acquire)
        }));
        let runtime = native_runtime(workers, true);
        let gate = Arc::new(WorkerGate::default());
        let _release_on_unwind = ReleaseOnDrop(Arc::clone(&gate));
        let published = Arc::new(AtomicUsize::new(0));
        let publish_count = Arc::clone(&published);
        let publish_gate = Arc::clone(&gate);
        let publish_path = file.path.clone();

        run(&runtime, async {
            let cx = Cx::current().unwrap();
            for (key, timestamp) in [(1, 1000), (2, 20_000)] {
                now.store(timestamp, Ordering::Release);
                success(
                    owner
                        .call(&cx, invocation(&cx, key), |_, _| async {
                            RemoteOutcome::Success(INPUT.to_vec())
                        })
                        .await
                        .unwrap(),
                    INPUT,
                );
            }
            let old_bytes = owner.journal.lock().as_ref().unwrap().committed_bytes();
            now.store(21_000, Ordering::Release);
            let region = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let mut compacting = Box::pin(owner.compact(region.cx(), replacement, move || {
                // This witness occurs after the entire candidate was synced and
                // before either the pathname or active owner can be replaced.
                publish_gate.block();
                std::fs::rename(&replacement_path, &publish_path)?;
                File::open(publish_path.parent().unwrap())?.sync_all()?;
                publish_count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }));
            let mut entered = Box::pin(gate.entered());
            poll_fn(|task| {
                assert!(compacting.as_mut().poll(task).is_pending());
                entered.as_mut().poll(task)
            })
            .await;
            drop(compacting);
            assert!(owner.in_flight());
            assert_eq!(owner.journal_status(), None);
            assert_eq!(published.load(Ordering::SeqCst), 0);
            assert!(matches!(file.reopen(), Err(DurableRemoteError::Locked)));
            assert!(matches!(
                owner
                    .call(&cx, invocation(&cx, 2), |_, _| async {
                        panic!("compaction owns the only invocation slot")
                    })
                    .await,
                Err(DurableRemoteError::Busy)
            ));
            let mut closing = Box::pin(region.close());
            poll_fn(|task| {
                assert!(
                    closing.as_mut().poll(task).is_pending(),
                    "the region must retain the actual publication worker"
                );
                Poll::Ready(())
            })
            .await;
            gate.release();
            closing.await.unwrap();
            assert!(!owner.in_flight());
            assert_eq!(published.load(Ordering::SeqCst), 1);
            assert_eq!(
                owner.journal_status(),
                Some(DurableRemoteJournalStatus::Writable)
            );
            assert!(owner.journal.lock().as_ref().unwrap().committed_bytes() < old_bytes);
            assert_eq!(records(&owner), 3, "one retained pair and the clock floor");
            success(
                owner
                    .call(&cx, invocation(&cx, 2), |_, _| async {
                        panic!("retained completion must survive publication")
                    })
                    .await
                    .unwrap(),
                INPUT,
            );
        });
        drop(owner);
        drained(&runtime);
        let mut restored = file.reopen().unwrap();
        assert!(matches!(
            restored.admit(
                &NodeId::new(PEER),
                IdempotencyKey::from_raw(2),
                INPUT,
                20_999
            ),
            Err(DurableRemoteError::ClockRegression)
        ));
        match restored
            .admit(
                &NodeId::new(PEER),
                IdempotencyKey::from_raw(2),
                INPUT,
                21_000,
            )
            .unwrap()
        {
            DurableRemoteAdmission::Replay(outcome) => success(outcome, INPUT),
            DurableRemoteAdmission::Execute(_) => {
                panic!("reopen must not re-execute retained work")
            }
        }
    }
}

#[test]
fn queued_compaction_cancellation_leaves_both_files_unchanged_and_drains() {
    for workers in [1, 2] {
        let (file, journal) = JournalFile::create();
        let source_bytes = journal.committed_bytes();
        let replacement_path = file.path.with_file_name("replacement");
        let replacement = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&replacement_path)
            .unwrap();
        let clocks = Arc::new(AtomicUsize::new(0));
        let clock_count = Arc::clone(&clocks);
        let owner = Arc::new(DurableRemoteComputation::new(journal, move || {
            clock_count.fetch_add(1, Ordering::SeqCst);
            1000
        }));
        let runtime = native_runtime(workers, true);
        let pool = runtime.blocking_handle().unwrap();
        let gate = Arc::new(WorkerGate::default());
        let _release_on_unwind = ReleaseOnDrop(Arc::clone(&gate));
        let worker_gate = Arc::clone(&gate);
        let blocker = pool.spawn(move || worker_gate.block());
        run(&runtime, async {
            let cx = Cx::current().unwrap();
            gate.entered().await;
            let region = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let mut compacting = Box::pin(owner.compact(region.cx(), replacement, || {
                panic!("a cancelled queued compaction cannot publish")
            }));
            poll_fn(|task| {
                assert!(compacting.as_mut().poll(task).is_pending());
                if pool.pending_count() == 1 {
                    Poll::Ready(())
                } else {
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            drop(compacting);
            assert!(owner.in_flight());
            let mut closing = Box::pin(region.close());
            poll_fn(|task| {
                assert!(closing.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            gate.release();
            closing.await.unwrap();
            assert!(!owner.in_flight());
            assert_eq!(
                owner.journal_status(),
                Some(DurableRemoteJournalStatus::Writable)
            );
        });
        assert!(blocker.wait_timeout(Duration::from_secs(5)));
        assert_eq!(clocks.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::metadata(&file.path).unwrap().len(), source_bytes);
        assert_eq!(std::fs::metadata(&replacement_path).unwrap().len(), 0);
        drop(owner);
        assert_eq!(file.reopen().unwrap().records(), 0);
        drained(&runtime);
    }
}

#[test]
fn registration_rejects_mismatched_schema_and_duplicate_without_replacing_handler() {
    let (_file, journal) = JournalFile::create();
    let fingerprint = journal.schema_fingerprint();
    let owner = Arc::new(DurableRemoteComputation::new(journal, || 1000));
    let mut registry = RemoteComputationRegistry::new();
    let wrong = owner.register::<OtherInput, Output, _, _>(&mut registry, |_, _| async {
        RemoteOutcome::Success(Vec::new())
    });
    assert!(matches!(wrong, Err(DurableRemoteError::Configuration)));
    assert!(registry.is_empty());
    owner
        .register::<Input, Output, _, _>(&mut registry, |_, _| async {
            RemoteOutcome::Success(INPUT.to_vec())
        })
        .unwrap();
    assert_eq!(registry.schema_registry().fingerprint(), fingerprint);
    let duplicate = owner.register::<Input, Output, _, _>(&mut registry, |_, _| async {
        panic!("duplicate registration must not replace the first handler")
    });
    assert!(matches!(duplicate, Err(DurableRemoteError::Configuration)));
    assert_eq!(registry.len(), 1);
    assert_eq!(records(&owner), 0, "registration performs no reservation");
    assert!(!owner.in_flight());

    let runtime = native_runtime(1, true);
    run(&runtime, async {
        let cx = Cx::current().unwrap();
        let mut policy = RemotePeerAdmissionPolicy::new(
            RemoteProtocolVersion::V3,
            registry.schema_registry().clone(),
        );
        policy.grant_peer(NodeId::new(PEER), [NAME]).unwrap();
        let session = policy.admit(&policy.hello_for(NodeId::new(PEER))).unwrap();
        success(
            registry
                .dispatch(&cx, &session, request(&cx, 1))
                .await
                .unwrap(),
            INPUT,
        );
    });
    assert_eq!(records(&owner), 2);
    drained(&runtime);
}

#[test]
fn missing_blocking_pool_refuses_before_reservation_or_handler() {
    for workers in [1, 2] {
        let (_file, journal) = JournalFile::create();
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1000));
        let runtime = native_runtime(workers, false);
        run(&runtime, async {
            let cx = Cx::current().unwrap();
            assert!(cx.blocking_pool_handle().is_none());
            let result = owner
                .call(&cx, invocation(&cx, 2), |_, _| async {
                    panic!("a missing blocking capability cannot fall back to handler execution")
                })
                .await;
            assert!(matches!(result, Err(DurableRemoteError::Unavailable)));
            assert!(!owner.in_flight());
            assert_eq!(
                owner.journal_status(),
                Some(DurableRemoteJournalStatus::Writable)
            );
            assert_eq!(records(&owner), 0);
        });
        drained(&runtime);
    }
}

#[test]
fn registered_native_execution_persists_before_return_and_replays_after_restart() {
    for workers in [1, 2] {
        let (file, journal) = JournalFile::create();
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1000));
        let calls = Arc::new(AtomicUsize::new(0));
        let (release, release_rx) = oneshot::channel::<()>();
        let release_rx = Arc::new(Mutex::new(Some(release_rx)));
        let (parked, mut parked_rx) = oneshot::channel();
        let parked = Arc::new(Mutex::new(Some(parked)));
        let mut registry = RemoteComputationRegistry::new();
        let handler_calls = Arc::clone(&calls);
        owner
            .register::<Input, Output, _, _>(&mut registry, move |body, invocation| {
                handler_calls.fetch_add(1, Ordering::SeqCst);
                let mut release = release_rx.lock().take().expect("one execution");
                let mut parked = parked.lock().take();
                async move {
                    assert_eq!(invocation.peer_node(), &NodeId::new(PEER));
                    assert_ne!(invocation.peer_node(), &invocation.request().origin_node);
                    poll_fn(|task| {
                        let poll = release.poll_recv_uninterruptible(task);
                        if poll.is_pending()
                            && let Some(parked) = parked.take()
                        {
                            parked.send_blocking(body.clone()).unwrap();
                        }
                        poll
                    })
                    .await
                    .unwrap();
                    RemoteOutcome::Success(invocation.into_request().input.into_data())
                }
            })
            .unwrap();
        let runtime = native_runtime(workers, true);
        run(&runtime, async {
            let cx = Cx::current().unwrap();
            let mut policy = RemotePeerAdmissionPolicy::new(
                RemoteProtocolVersion::V3,
                registry.schema_registry().clone(),
            );
            policy.grant_peer(NodeId::new(PEER), [NAME]).unwrap();
            let session = policy.admit(&policy.hello_for(NodeId::new(PEER))).unwrap();
            let task_registry = registry.clone();
            let task_session = session.clone();
            let first = request(&cx, 3);
            let mut running = cx
                .spawn(move |body| async move {
                    task_registry.dispatch(&body, &task_session, first).await
                })
                .unwrap();
            let body: Cx = parked_rx.recv(&cx).await.unwrap();
            assert!(!body.is_cancel_requested());
            assert!(!running.is_finished());
            assert!(owner.in_flight());
            assert_eq!(owner.journal_status(), None);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let busy = owner
                .call(&cx, invocation(&cx, 4), |_, _| async {
                    panic!("the one journal slot cannot admit concurrent effects")
                })
                .await;
            assert!(matches!(busy, Err(DurableRemoteError::Busy)));
            release.send(&cx, ()).unwrap();
            success(running.join(&cx).await.unwrap().unwrap(), INPUT);
            assert!(!owner.in_flight());
            assert_eq!(
                records(&owner),
                2,
                "reservation and terminal precede the receipt"
            );

            let mut retry = request(&cx, 3);
            retry.origin_node = NodeId::new("changed-untrusted-origin");
            retry.lease = Duration::from_secs(1);
            retry.budget = Some(Budget::INFINITE.with_poll_quota(1));
            success(
                registry.dispatch(&cx, &session, retry).await.unwrap(),
                INPUT,
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                records(&owner),
                2,
                "an exact retry writes no second reservation"
            );
        });
        drop(registry);
        drop(owner);
        drained(&runtime);

        let journal = file.reopen().unwrap();
        assert_eq!(journal.records(), 2);
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1001));
        let restarted = native_runtime(workers, true);
        run(&restarted, async {
            let cx = Cx::current().unwrap();
            success(
                owner
                    .call(&cx, invocation(&cx, 3), |_, _| async {
                        panic!("a recovered terminal result must not execute the handler")
                    })
                    .await
                    .unwrap(),
                INPUT,
            );
            assert_eq!(records(&owner), 2);
        });
        drained(&restarted);
    }
}

#[test]
#[allow(clippy::async_yields_async)]
fn queued_admission_drop_retains_journal_and_file_lock_until_worker_retirement() {
    for workers in [1, 2] {
        let (file, journal) = JournalFile::create();
        let header_bytes = journal.committed_bytes();
        let clocks = Arc::new(AtomicUsize::new(0));
        let clock_calls = Arc::clone(&clocks);
        let owner = Arc::new(DurableRemoteComputation::new(journal, move || {
            clock_calls.fetch_add(1, Ordering::SeqCst);
            1000
        }));
        let retained = Arc::downgrade(&owner);
        let runtime = native_runtime(workers, true);
        let pool = runtime.blocking_handle().unwrap();
        let gate = Arc::new(WorkerGate::default());
        let _release_on_unwind = ReleaseOnDrop(Arc::clone(&gate));
        let worker_gate = Arc::clone(&gate);
        let blocker = pool.spawn(move || worker_gate.block());
        let closing = run(&runtime, async {
            let cx = Cx::current().unwrap();
            gate.entered().await;
            let region = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let mut call = Box::pin(owner.call(
                region.cx(),
                invocation(region.cx(), 5),
                |_, _| async { panic!("cancelled queued admission must never invoke the handler") },
            ));
            poll_fn(|task| {
                assert!(
                    call.as_mut().poll(task).is_pending(),
                    "the disk worker is occupied"
                );
                if pool.pending_count() == 1 {
                    Poll::Ready(())
                } else {
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            drop(call);
            assert!(owner.in_flight());
            assert_eq!(owner.journal_status(), None);
            drop(owner);
            let mut closing = Box::pin(region.close());
            poll_fn(|task| {
                assert!(
                    closing.as_mut().poll(task).is_pending(),
                    "region close must retain the cancelled pool envelope"
                );
                Poll::Ready(())
            })
            .await;
            closing
        });
        assert!(
            retained
                .upgrade()
                .expect("only queued work owns this Arc")
                .in_flight()
        );
        assert!(matches!(file.reopen(), Err(DurableRemoteError::Locked)));
        assert_eq!(std::fs::metadata(&file.path).unwrap().len(), header_bytes);
        assert_eq!(clocks.load(Ordering::SeqCst), 0);
        assert_eq!(pool.pending_count(), 1);
        assert!(
            !runtime
                .task_inspector(Default::default())
                .list_active_tasks()
                .is_empty()
        );

        gate.release();
        assert!(blocker.wait_timeout(Duration::from_secs(5)));
        run(&runtime, closing).unwrap();
        assert!(
            retained.upgrade().is_none(),
            "retired captures release the final file owner"
        );
        assert_eq!(
            clocks.load(Ordering::SeqCst),
            0,
            "the queued claim was fenced"
        );
        assert_eq!(file.reopen().unwrap().records(), 0);
        drained(&runtime);
    }
}

#[test]
fn dropping_a_reserved_pending_handler_fences_reexecution_across_restart_and_ttl() {
    for workers in [1, 2] {
        let (file, journal) = JournalFile::create();
        let now = Arc::new(AtomicU64::new(1000));
        let clock = Arc::clone(&now);
        let owner = Arc::new(DurableRemoteComputation::new(journal, move || {
            clock.load(Ordering::Acquire)
        }));
        let effects = Arc::new(AtomicUsize::new(0));
        let retired = Arc::new(AtomicUsize::new(0));
        let runtime = native_runtime(workers, true);
        run(&runtime, async {
            let cx = Cx::current().unwrap();
            let (parked, mut parked_rx) = oneshot::channel();
            let handler_effects = Arc::clone(&effects);
            let handler_retired = Arc::clone(&retired);
            let mut call = Box::pin(owner.call(&cx, invocation(&cx, 6), move |_, _| async move {
                let _retired = Retired(handler_retired);
                handler_effects.fetch_add(1, Ordering::SeqCst);
                let mut parked = Some(parked);
                let mut pending = std::pin::pin!(std::future::pending::<RemoteOutcome>());
                poll_fn(|task| {
                    let poll = pending.as_mut().poll(task);
                    if poll.is_pending()
                        && let Some(parked) = parked.take()
                    {
                        parked.send_blocking(()).unwrap();
                    }
                    poll
                })
                .await
            }));
            poll_fn(|task| {
                assert!(call.as_mut().poll(task).is_pending());
                parked_rx.poll_recv_uninterruptible(task)
            })
            .await
            .unwrap();
            assert_eq!(effects.load(Ordering::SeqCst), 1);
            assert_eq!(retired.load(Ordering::SeqCst), 0);
            drop(call);
            assert_eq!(
                retired.load(Ordering::SeqCst),
                1,
                "dropping the call drops its actual handler"
            );
            assert!(!owner.in_flight());
            assert_eq!(
                records(&owner),
                1,
                "the effect began after a durable reservation"
            );
            now.store(1_000_000, Ordering::Release);
            let retry = owner
                .call(&cx, invocation(&cx, 6), |_, _| async {
                    panic!("uncertain effects never receive automatic execution permission")
                })
                .await;
            assert!(matches!(retry, Err(DurableRemoteError::InDoubt)));
            assert_eq!(records(&owner), 1);
        });
        drop(owner);
        drained(&runtime);
        let journal = file.reopen().unwrap();
        assert_eq!(journal.records(), 1);
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 2_000_000));
        let restarted = native_runtime(workers, true);
        run(&restarted, async {
            let cx = Cx::current().unwrap();
            let retry = owner
                .call(&cx, invocation(&cx, 6), |_, _| async {
                    panic!("restart and many terminal TTLs do not clear an in-doubt fence")
                })
                .await;
            assert!(matches!(retry, Err(DurableRemoteError::InDoubt)));
            assert_eq!(records(&owner), 1);
            assert_eq!(effects.load(Ordering::SeqCst), 1);
            assert_eq!(retired.load(Ordering::SeqCst), 1);
        });
        drained(&restarted);
    }
}

#[test]
fn real_spawned_task_preserves_durable_completion_and_replay_after_late_cancellation() {
    for workers in [1, 2] {
        for replay in [false, true] {
            let (file, mut journal) = JournalFile::create();
            if replay {
                let reservation = match journal
                    .admit(&NodeId::new(PEER), IdempotencyKey::from_raw(7), INPUT, 1000)
                    .unwrap()
                {
                    DurableRemoteAdmission::Execute(reservation) => reservation,
                    DurableRemoteAdmission::Replay(_) => panic!("fresh journal has no terminal"),
                };
                journal
                    .complete(reservation, RemoteOutcome::Success(INPUT.to_vec()), 1000)
                    .unwrap();
            }
            let gate = Arc::new(WorkerGate::default());
            let clock_gate = Arc::clone(&gate);
            let clocks = AtomicUsize::new(0);
            let owner = Arc::new(DurableRemoteComputation::new(journal, move || {
                let call = clocks.fetch_add(1, Ordering::SeqCst);
                // Replay blocks its admission read; a fresh execution
                // blocks the terminal write after the handler returned.
                if call == usize::from(!replay) {
                    clock_gate.block();
                }
                1000
            }));
            let effects = Arc::new(AtomicUsize::new(0));
            let runtime = native_runtime(workers, true);
            let _release_on_unwind = ReleaseOnDrop(Arc::clone(&gate));
            run(&runtime, async {
                let cx = Cx::current().unwrap();
                let task_owner = Arc::clone(&owner);
                let task_gate = Arc::clone(&gate);
                let handler_effects = Arc::clone(&effects);
                let (parked, mut parked_rx) = oneshot::channel();
                let mut task = cx
                    .spawn(move |body| async move {
                        let mut call = Box::pin(task_owner.call(
                            &body,
                            invocation(&body, 7),
                            move |_, request| async move {
                                handler_effects.fetch_add(1, Ordering::SeqCst);
                                RemoteOutcome::Success(request.into_request().input.into_data())
                            },
                        ));
                        let mut entered = Box::pin(task_gate.entered());
                        let mut parked = Some(parked);
                        poll_fn(|task| {
                            let poll = call.as_mut().poll(task);
                            if poll.is_pending()
                                && parked.is_some()
                                && entered.as_mut().poll(task).is_ready()
                            {
                                parked.take().unwrap().send_blocking(body.clone()).unwrap();
                            }
                            // Do not acknowledge cancellation here: this
                            // witness must test the adapter's receipt boundary.
                            poll
                        })
                        .await
                    })
                    .unwrap();
                let body: Cx = parked_rx.recv(&cx).await.unwrap();
                assert!(!task.is_finished());
                assert!(owner.in_flight());
                assert_eq!(effects.load(Ordering::SeqCst), usize::from(!replay));
                task.abort_with_reason(CancelReason::user("late durable receipt cancellation"));
                // Abort publication may cross the scheduler mailbox.
                // This observer waits for visibility without acknowledging
                // the target task's cancellation on the adapter's behalf.
                body.cancelled().await;
                assert!(body.is_cancel_requested());
                let mut joining = Box::pin(task.join(&cx));
                poll_fn(|task| {
                    assert!(
                        joining.as_mut().poll(task).is_pending(),
                        "the actual disk job has not retired"
                    );
                    Poll::Ready(())
                })
                .await;
                gate.release();
                success(
                    joining
                        .await
                        .expect("task-level cancellation must preserve its durable receipt")
                        .unwrap(),
                    INPUT,
                );
                assert!(!owner.in_flight());
                assert_eq!(records(&owner), 2);
            });
            drop(owner);
            drained(&runtime);
            let mut journal = file.reopen().unwrap();
            assert_eq!(journal.records(), 2);
            match journal
                .admit(&NodeId::new(PEER), IdempotencyKey::from_raw(7), INPUT, 1001)
                .unwrap()
            {
                DurableRemoteAdmission::Replay(outcome) => success(outcome, INPUT),
                DurableRemoteAdmission::Execute(_) => {
                    panic!("a published receipt must survive reopening")
                }
            }
            assert_eq!(effects.load(Ordering::SeqCst), usize::from(!replay));
        }
    }
}

#[test]
fn parked_reconciliation_cancellation_drains_the_resolver_and_preserves_uncertainty() {
    for workers in [1, 2] {
        let (_file, mut journal) = JournalFile::create();
        let original = match journal
            .admit(
                &NodeId::new(PEER),
                IdempotencyKey::from_raw(81),
                INPUT,
                1000,
            )
            .unwrap()
        {
            DurableRemoteAdmission::Execute(reservation) => reservation,
            DurableRemoteAdmission::Replay(_) => panic!("new request"),
        };
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1000));
        let retired = Arc::new(AtomicUsize::new(0));
        let runtime = native_runtime(workers, true);
        run(&runtime, async {
            let cx = Cx::current().unwrap();
            assert!(matches!(
                owner
                    .reconcile(&cx, invocation(&cx, 81), |_, _| async {
                        panic!("live original token forbids recovery")
                    })
                    .await,
                Err(DurableRemoteError::Busy)
            ));
            drop(original);
            let mut wrong = invocation(&cx, 81);
            wrong.request.input = RemoteInput::new(b"substituted input".to_vec());
            assert!(matches!(
                owner
                    .reconcile(&cx, wrong, |_, _| async {
                        panic!("input mismatch must refuse before resolver")
                    })
                    .await,
                Err(DurableRemoteError::Conflict)
            ));
            assert!(matches!(
                owner
                    .reconcile(&cx, invocation(&cx, 999), |_, _| async {
                        panic!("reconciliation cannot admit a new operation")
                    })
                    .await,
                Err(DurableRemoteError::InvalidReservation)
            ));
            assert!(matches!(
                owner
                    .reconcile(&cx, invocation(&cx, 81), |_, _| async { None })
                    .await,
                Err(DurableRemoteError::InDoubt)
            ));
            assert_eq!(records(&owner), 1);

            let (_unsent, mut never) = oneshot::channel::<()>();
            let (parked, mut parked_rx) = oneshot::channel();
            let (cleaning, mut cleaning_rx) = oneshot::channel();
            let (release, mut cleanup) = oneshot::channel();
            let task_owner = Arc::clone(&owner);
            let resolver_retired = Arc::clone(&retired);
            let mut task = cx
                .spawn(move |body| async move {
                    task_owner
                        .reconcile(&body, invocation(&body, 81), move |body, _| async move {
                            let _retired = Retired(resolver_retired);
                            let mut wait = std::pin::pin!(never.recv(&body));
                            let mut parked = Some(parked);
                            let result = poll_fn(|task| {
                                let poll = wait.as_mut().poll(task);
                                if poll.is_pending()
                                    && let Some(parked) = parked.take()
                                {
                                    parked.send_blocking(()).unwrap();
                                }
                                poll
                            })
                            .await;
                            assert!(matches!(result, Err(oneshot::RecvError::Cancelled)));
                            cleaning.send_blocking(()).unwrap();
                            poll_fn(|task| cleanup.poll_recv_uninterruptible(task))
                                .await
                                .unwrap();
                            None
                        })
                        .await
                })
                .unwrap();
            parked_rx.recv(&cx).await.unwrap();
            assert!(owner.in_flight());
            assert!(matches!(
                owner
                    .reconcile(&cx, invocation(&cx, 81), |_, _| async {
                        panic!("an active resolver retains the exclusive journal owner")
                    })
                    .await,
                Err(DurableRemoteError::Busy)
            ));
            task.abort_with_reason(CancelReason::user("cancel parked effect lookup"));
            cleaning_rx.recv(&cx).await.unwrap();
            let mut joining = Box::pin(task.join(&cx));
            poll_fn(|task| {
                assert!(joining.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(retired.load(Ordering::SeqCst), 0);
            assert!(owner.in_flight());
            release.send_blocking(()).unwrap();
            assert!(matches!(
                joining.await.unwrap(),
                Err(DurableRemoteError::InDoubt)
            ));
            assert_eq!(retired.load(Ordering::SeqCst), 1);
            assert!(!owner.in_flight());
            assert_eq!(records(&owner), 1);
            assert!(matches!(
                owner
                    .call(&cx, invocation(&cx, 81), |_, _| async {
                        panic!("cancellation cannot authorize repeating the original effect")
                    })
                    .await,
                Err(DurableRemoteError::InDoubt)
            ));
            success(
                owner
                    .reconcile(&cx, invocation(&cx, 81), |_, _| async {
                        Some(RemoteOutcome::Success(INPUT.to_vec()))
                    })
                    .await
                    .unwrap(),
                INPUT,
            );
            success(
                owner
                    .reconcile(&cx, invocation(&cx, 81), |_, _| async {
                        panic!("saved reconciliation must replay without another lookup")
                    })
                    .await
                    .unwrap(),
                INPUT,
            );
            assert_eq!(records(&owner), 2);
        });
        drained(&runtime);
    }
}

#[test]
fn reconciled_terminal_and_replay_survive_late_native_task_cancellation() {
    for workers in [1, 2] {
        for replay in [false, true] {
            let (file, mut journal) = JournalFile::create();
            let reservation = match journal
                .admit(
                    &NodeId::new(PEER),
                    IdempotencyKey::from_raw(82),
                    INPUT,
                    1000,
                )
                .unwrap()
            {
                DurableRemoteAdmission::Execute(reservation) => reservation,
                DurableRemoteAdmission::Replay(_) => panic!("fresh request"),
            };
            if replay {
                journal
                    .complete(reservation, RemoteOutcome::Success(INPUT.to_vec()), 1000)
                    .unwrap();
            } else {
                drop(reservation);
            }
            let gate = Arc::new(WorkerGate::default());
            let _release_on_unwind = ReleaseOnDrop(Arc::clone(&gate));
            let clock_gate = Arc::clone(&gate);
            let clocks = AtomicUsize::new(0);
            let owner = Arc::new(DurableRemoteComputation::new(journal, move || {
                if clocks.fetch_add(1, Ordering::SeqCst) == usize::from(!replay) {
                    clock_gate.block();
                }
                1000
            }));
            let lookups = Arc::new(AtomicUsize::new(0));
            let runtime = native_runtime(workers, true);
            run(&runtime, async {
                let cx = Cx::current().unwrap();
                let task_owner = Arc::clone(&owner);
                let task_gate = Arc::clone(&gate);
                let resolver_lookups = Arc::clone(&lookups);
                let (parked, mut parked_rx) = oneshot::channel();
                let mut task = cx
                    .spawn(move |body| async move {
                        let mut recovery = Box::pin(task_owner.reconcile(
                            &body,
                            invocation(&body, 82),
                            move |_, request| async move {
                                resolver_lookups.fetch_add(1, Ordering::SeqCst);
                                Some(RemoteOutcome::Success(
                                    request.into_request().input.into_data(),
                                ))
                            },
                        ));
                        let mut entered = Box::pin(task_gate.entered());
                        let mut parked = Some(parked);
                        poll_fn(|task| {
                            let poll = recovery.as_mut().poll(task);
                            if poll.is_pending()
                                && parked.is_some()
                                && entered.as_mut().poll(task).is_ready()
                            {
                                parked.take().unwrap().send_blocking(body.clone()).unwrap();
                            }
                            poll
                        })
                        .await
                    })
                    .unwrap();
                let body: Cx = parked_rx.recv(&cx).await.unwrap();
                assert!(owner.in_flight());
                task.abort_with_reason(CancelReason::user("late reconciled outcome cancellation"));
                body.cancelled().await;
                let mut joining = Box::pin(task.join(&cx));
                poll_fn(|task| {
                    assert!(joining.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                gate.release();
                success(
                    joining
                        .await
                        .expect("durable recovery receipt survives task cancellation")
                        .unwrap(),
                    INPUT,
                );
                assert_eq!(records(&owner), 2);
                assert_eq!(lookups.load(Ordering::SeqCst), usize::from(!replay));
            });
            drop(owner);
            drained(&runtime);
            let mut reopened = file.reopen().unwrap();
            match reopened
                .admit(
                    &NodeId::new(PEER),
                    IdempotencyKey::from_raw(82),
                    INPUT,
                    1001,
                )
                .unwrap()
            {
                DurableRemoteAdmission::Replay(outcome) => success(outcome, INPUT),
                DurableRemoteAdmission::Execute(_) => {
                    panic!("saved reconciliation cannot execute twice")
                }
            }
        }
    }
}

#[test]
fn abandoned_queued_reconciliation_commit_keeps_file_owner_until_actual_worker_retirement() {
    for workers in [1, 2] {
        let (file, mut journal) = JournalFile::create();
        let reservation = match journal
            .admit(
                &NodeId::new(PEER),
                IdempotencyKey::from_raw(83),
                INPUT,
                1000,
            )
            .unwrap()
        {
            DurableRemoteAdmission::Execute(reservation) => reservation,
            DurableRemoteAdmission::Replay(_) => panic!("fresh request"),
        };
        drop(reservation);
        let pending_bytes = journal.committed_bytes();
        let clocks = Arc::new(AtomicUsize::new(0));
        let clock_calls = Arc::clone(&clocks);
        let owner = Arc::new(DurableRemoteComputation::new(journal, move || {
            clock_calls.fetch_add(1, Ordering::SeqCst);
            1000
        }));
        let gate = Arc::new(WorkerGate::default());
        let _release_on_unwind = ReleaseOnDrop(Arc::clone(&gate));
        let runtime = native_runtime(workers, true);
        let pool = runtime.blocking_handle().unwrap();
        run(&runtime, async {
            let cx = Cx::current().unwrap();
            let region = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let resolver_pool = pool.clone();
            let resolver_gate = Arc::clone(&gate);
            let blocker = Arc::new(Mutex::new(None));
            let blocker_slot = Arc::clone(&blocker);
            let mut recovery = Box::pin(owner.reconcile(
                region.cx(),
                invocation(region.cx(), 83),
                move |_, _| async move {
                    let worker_gate = Arc::clone(&resolver_gate);
                    *blocker_slot.lock() = Some(resolver_pool.spawn(move || worker_gate.block()));
                    resolver_gate.entered().await;
                    Some(RemoteOutcome::Success(INPUT.to_vec()))
                },
            ));
            poll_fn(|task| {
                assert!(recovery.as_mut().poll(task).is_pending());
                if gate.entered.load(Ordering::Acquire) && pool.pending_count() == 1 {
                    Poll::Ready(())
                } else {
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            assert_eq!(
                clocks.load(Ordering::SeqCst),
                1,
                "terminal job has not started"
            );
            drop(recovery);
            assert!(owner.in_flight());
            assert!(matches!(file.reopen(), Err(DurableRemoteError::Locked)));
            assert_eq!(std::fs::metadata(&file.path).unwrap().len(), pending_bytes);
            let mut closing = Box::pin(region.close());
            poll_fn(|task| {
                assert!(closing.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            gate.release();
            assert!(
                blocker
                    .lock()
                    .take()
                    .unwrap()
                    .wait_timeout(Duration::from_secs(5))
            );
            closing.await.unwrap();
            assert!(!owner.in_flight());
            assert_eq!(
                clocks.load(Ordering::SeqCst),
                1,
                "cancelled queued worker never starts its terminal append"
            );
            assert_eq!(records(&owner), 1);
            assert!(matches!(
                owner
                    .call(&cx, invocation(&cx, 83), |_, _| async {
                        panic!("the original effect must not be re-executed")
                    })
                    .await,
                Err(DurableRemoteError::InDoubt)
            ));
            success(
                owner
                    .reconcile(&cx, invocation(&cx, 83), |_, _| async {
                        Some(RemoteOutcome::Success(INPUT.to_vec()))
                    })
                    .await
                    .unwrap(),
                INPUT,
            );
            assert_eq!(records(&owner), 2);
        });
        drained(&runtime);
    }
}


async fn park_concurrent_handler(
    mut release: oneshot::Receiver<()>,
    parked: oneshot::Sender<()>,
) {
    let mut parked = Some(parked);
    poll_fn(|task| {
        let result = release.poll_recv_uninterruptible(task);
        if result.is_pending()
            && let Some(parked) = parked.take()
        {
            parked.send_blocking(()).unwrap();
        }
        result
    })
    .await
    .unwrap();
}

#[test]
fn concurrent_handlers_are_bounded_and_replay_independently_after_restart() {
    for workers in [1, 2] {
        let (file, journal) = JournalFile::create();
        let replacement = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(file.path.with_file_name("concurrent-compaction"))
            .unwrap();
        let recovery = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(file.path.with_file_name("concurrent-recovery"))
            .unwrap();
        let owner = Arc::new(
            DurableRemoteComputation::new(journal, || 1000)
                .with_concurrency_limit(NonZeroUsize::new(2).unwrap()),
        );
        // One blocking worker deliberately serves both overlapping handlers.
        let runtime = native_runtime(workers, true);
        run(&runtime, async {
            let cx = Cx::current().unwrap();
            let (release_first, first_gate) = oneshot::channel();
            let (first_parked, mut first_witness) = oneshot::channel();
            let first_owner = Arc::clone(&owner);
            let mut first = cx
                .spawn(move |body| async move {
                    first_owner
                        .call(&body, invocation(&body, 101), move |_, _| async move {
                            park_concurrent_handler(first_gate, first_parked).await;
                            RemoteOutcome::Success(b"first".to_vec())
                        })
                        .await
                })
                .unwrap();
            first_witness.recv(&cx).await.unwrap();

            let (release_second, second_gate) = oneshot::channel();
            let (second_parked, mut second_witness) = oneshot::channel();
            let second_owner = Arc::clone(&owner);
            let mut second = cx
                .spawn(move |body| async move {
                    second_owner
                        .call(&body, invocation(&body, 102), move |_, _| async move {
                            park_concurrent_handler(second_gate, second_parked).await;
                            RemoteOutcome::Success(b"second".to_vec())
                        })
                        .await
                })
                .unwrap();
            second_witness.recv(&cx).await.unwrap();
            assert!(owner.in_flight());
            assert_eq!(owner.journal_status(), None);
            assert_eq!(records(&owner), 2, "both reservations precede the handlers");
            assert!(matches!(
                owner.pending_page(None, 1),
                Err(DurableRemoteError::Busy)
            ));
            assert!(matches!(
                owner
                    .call(&cx, invocation(&cx, 103), |_, _| async {
                        panic!("capacity refusal must precede handler entry")
                    })
                    .await,
                Err(DurableRemoteError::Busy)
            ));
            assert!(matches!(
                owner
                    .reconcile(&cx, invocation(&cx, 101), |_, _| async {
                        panic!("a live handler cannot be reconciled")
                    })
                    .await,
                Err(DurableRemoteError::Busy)
            ));
            assert!(matches!(
                owner
                    .compact(&cx, replacement, || {
                        panic!("compaction cannot publish across live handlers")
                    })
                    .await,
                Err(DurableRemoteError::Busy)
            ));
            assert!(matches!(
                owner
                    .recover_tail(&cx, recovery, || {
                        panic!("tail recovery cannot replace a live journal")
                    })
                    .await,
                Err(DurableRemoteError::Busy)
            ));

            // Complete in reverse admission order. The first handler must not
            // own the journal while the independent second key commits.
            release_second.send_blocking(()).unwrap();
            success(second.join(&cx).await.unwrap().unwrap(), b"second");
            assert!(owner.in_flight());
            assert_eq!(records(&owner), 3);
            assert!(matches!(
                owner.pending_page(None, 1),
                Err(DurableRemoteError::Busy)
            ));
            assert!(matches!(
                owner
                    .call(&cx, invocation(&cx, 101), |_, _| async {
                        panic!("a pending key never starts a second handler")
                    })
                    .await,
                Err(DurableRemoteError::InDoubt)
            ));
            let mut conflict = invocation(&cx, 101);
            conflict.request.input = RemoteInput::new(b"changed input".to_vec());
            assert!(matches!(
                owner
                    .call(&cx, conflict, |_, _| async {
                        panic!("a conflicting key never executes")
                    })
                    .await,
                Err(DurableRemoteError::Conflict)
            ));
            success(
                owner
                    .call(&cx, invocation(&cx, 102), |_, _| async {
                        panic!("the independent completed key must replay")
                    })
                    .await
                    .unwrap(),
                b"second",
            );
            assert_eq!(records(&owner), 3, "refusals and replay do not append");
            release_first.send_blocking(()).unwrap();
            success(first.join(&cx).await.unwrap().unwrap(), b"first");
            assert!(!owner.in_flight());
            assert_eq!(
                owner.journal_status(),
                Some(DurableRemoteJournalStatus::Writable)
            );
            assert_eq!(records(&owner), 4);
        });
        drop(owner);
        drained(&runtime);
        let mut restored = file.reopen().unwrap();
        for (key, expected) in [(101, b"first".as_slice()), (102, b"second".as_slice())] {
            match restored
                .admit(
                    &NodeId::new(PEER),
                    IdempotencyKey::from_raw(key),
                    INPUT,
                    1001,
                )
                .unwrap()
            {
                DurableRemoteAdmission::Replay(outcome) => success(outcome, expected),
                DurableRemoteAdmission::Execute(_) => panic!("both terminal records must survive"),
            }
        }
        assert_eq!(restored.records(), 4);
    }
}

#[test]
fn concurrent_terminal_contention_waits_without_stranding_a_blocking_worker() {
    for workers in [1, 2] {
        for cancel_waiter in [false, true] {
            let (file, journal) = JournalFile::create();
            let terminal_gate = Arc::new(WorkerGate::default());
            let _release_on_unwind = ReleaseOnDrop(Arc::clone(&terminal_gate));
            let clock_gate = Arc::clone(&terminal_gate);
            let clocks = AtomicUsize::new(0);
            let owner = Arc::new(
                DurableRemoteComputation::new(journal, move || {
                    // Two admissions occur before either handler is released.
                    // Hold the first terminal mutation before its append.
                    if clocks.fetch_add(1, Ordering::SeqCst) == 2 {
                        clock_gate.block();
                    }
                    1000
                })
                .with_concurrency_limit(NonZeroUsize::new(2).unwrap()),
            );
            let runtime = native_runtime(workers, true);
            run(&runtime, async {
                let cx = Cx::current().unwrap();
                let (release_first, first_gate) = oneshot::channel();
                let (first_parked, mut first_witness) = oneshot::channel();
                let first_owner = Arc::clone(&owner);
                let first_terminal_gate = Arc::clone(&terminal_gate);
                let (terminal_owned, mut terminal_owner_witness) = oneshot::channel();
                let mut first = cx
                    .spawn(move |body| async move {
                        let mut call = Box::pin(first_owner.call(
                            &body,
                            invocation(&body, 201),
                            move |_, _| async move {
                                park_concurrent_handler(first_gate, first_parked).await;
                                RemoteOutcome::Success(b"first".to_vec())
                            },
                        ));
                        let mut entered = Box::pin(first_terminal_gate.entered());
                        let mut terminal_owned = Some(terminal_owned);
                        poll_fn(|task| {
                            let result = call.as_mut().poll(task);
                            if result.is_pending()
                                && terminal_owned.is_some()
                                && entered.as_mut().poll(task).is_ready()
                            {
                                terminal_owned
                                    .take()
                                    .unwrap()
                                    .send_blocking(body.clone())
                                    .unwrap();
                            }
                            result
                        })
                        .await
                    })
                    .unwrap();
                first_witness.recv(&cx).await.unwrap();

                let (release_second, second_gate) = oneshot::channel();
                let (second_parked, mut second_witness) = oneshot::channel();
                let (terminal_pending, mut terminal_witness) = oneshot::channel();
                let second_owner = Arc::clone(&owner);
                let mut second = cx
                    .spawn(move |body| async move {
                        let returned = Arc::new(AtomicBool::new(false));
                        let handler_returned = Arc::clone(&returned);
                        let mut call = Box::pin(second_owner.call(
                            &body,
                            invocation(&body, 202),
                            move |_, _| async move {
                                park_concurrent_handler(second_gate, second_parked).await;
                                handler_returned.store(true, Ordering::Release);
                                RemoteOutcome::Success(b"second".to_vec())
                            },
                        ));
                        let mut terminal_pending = Some(terminal_pending);
                        poll_fn(|task| {
                            let result = call.as_mut().poll(task);
                            if result.is_pending()
                                && returned.load(Ordering::Acquire)
                                && let Some(pending) = terminal_pending.take()
                            {
                                pending.send_blocking(()).unwrap();
                            }
                            result
                        })
                        .await
                    })
                    .unwrap();
                second_witness.recv(&cx).await.unwrap();
                release_first.send_blocking(()).unwrap();
                let first_body: Cx = terminal_owner_witness.recv(&cx).await.unwrap();
                release_second.send_blocking(()).unwrap();
                // This witness follows a Pending poll of the actual call after
                // its handler returned, while the first disk job owns the journal.
                terminal_witness.recv(&cx).await.unwrap();
                assert_eq!(runtime.blocking_handle().unwrap().pending_count(), 0);
                assert!(owner.in_flight());
                if cancel_waiter {
                    second.abort();
                    assert!(matches!(
                        second.join(&cx).await.unwrap(),
                        Err(DurableRemoteError::Unavailable)
                    ));
                    assert!(owner.in_flight(), "the first terminal worker is still held");
                    first.abort_with_reason(CancelReason::user("late concurrent commit"));
                    // Observe cancellation without acknowledging it for the
                    // adapter; the already claimed terminal write must win.
                    first_body.cancelled().await;
                    assert!(!first.is_finished(), "the terminal worker has not retired");
                }
                terminal_gate.release();
                success(first.join(&cx).await.unwrap().unwrap(), b"first");
                if !cancel_waiter {
                    success(second.join(&cx).await.unwrap().unwrap(), b"second");
                }
                assert!(!owner.in_flight());
                let retried = owner
                    .call(&cx, invocation(&cx, 202), |_, _| async {
                        panic!("a committed or uncertain effect cannot execute again")
                    })
                    .await;
                if cancel_waiter {
                    assert!(matches!(retried, Err(DurableRemoteError::InDoubt)));
                    assert_eq!(records(&owner), 3);
                } else {
                    success(retried.unwrap(), b"second");
                    assert_eq!(records(&owner), 4);
                }
            });
            drop(owner);
            drained(&runtime);
            let mut restored = file.reopen().unwrap();
            let result = restored.admit(
                &NodeId::new(PEER),
                IdempotencyKey::from_raw(202),
                INPUT,
                1001,
            );
            if cancel_waiter {
                assert!(matches!(result, Err(DurableRemoteError::InDoubt)));
            } else {
                match result.unwrap() {
                    DurableRemoteAdmission::Replay(outcome) => success(outcome, b"second"),
                    DurableRemoteAdmission::Execute(_) => panic!("terminal persistence was lost"),
                }
            }
        }
    }
}

#[test]
fn concurrent_queued_admission_keeps_maintenance_out_until_actual_worker_retirement() {
    for workers in [1, 2] {
        let (file, journal) = JournalFile::create();
        let initial_bytes = journal.committed_bytes();
        let clocks = Arc::new(AtomicUsize::new(0));
        let clock_count = Arc::clone(&clocks);
        let owner = Arc::new(
            DurableRemoteComputation::new(journal, move || {
                clock_count.fetch_add(1, Ordering::SeqCst);
                1000
            })
            .with_concurrency_limit(NonZeroUsize::new(2).unwrap()),
        );
        let runtime = native_runtime(workers, true);
        let pool = runtime.blocking_handle().unwrap();
        let gate = Arc::new(WorkerGate::default());
        let _release_on_unwind = ReleaseOnDrop(Arc::clone(&gate));
        let worker_gate = Arc::clone(&gate);
        let blocker = pool.spawn(move || worker_gate.block());
        run(&runtime, async {
            let cx = Cx::current().unwrap();
            gate.entered().await;
            let region = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let mut first = Box::pin(owner.call(
                region.cx(),
                invocation(region.cx(), 301),
                |_, _| async { panic!("an abandoned queued reservation cannot execute") },
            ));
            poll_fn(|task| {
                assert!(first.as_mut().poll(task).is_pending());
                if pool.pending_count() == 1 {
                    Poll::Ready(())
                } else {
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            let mut second = Box::pin(owner.call(
                region.cx(),
                invocation(region.cx(), 302),
                |_, _| async { panic!("a dropped mutation waiter cannot execute") },
            ));
            poll_fn(|task| {
                assert!(second.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            assert!(matches!(
                owner.pending_page(None, 1),
                Err(DurableRemoteError::Busy)
            ));
            drop(first);
            assert!(matches!(
                owner
                    .call(&cx, invocation(&cx, 303), |_, _| async {
                        panic!("both invocation slots are still owned")
                    })
                    .await,
                Err(DurableRemoteError::Busy)
            ));
            drop(second);
            assert!(owner.in_flight(), "the abandoned disk job still owns a slot");
            assert_eq!(owner.journal_status(), None);
            assert!(matches!(
                owner.pending_page(None, 1),
                Err(DurableRemoteError::Busy)
            ));
            assert!(matches!(
                owner
                    .reconcile(&cx, invocation(&cx, 301), |_, _| async {
                        panic!("maintenance cannot race a queued reservation")
                    })
                    .await,
                Err(DurableRemoteError::Busy)
            ));
            let mut closing = Box::pin(region.close());
            poll_fn(|task| {
                assert!(closing.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            gate.release();
            closing.await.unwrap();
            assert!(!owner.in_flight());
            assert_eq!(records(&owner), 0);
            assert_eq!(clocks.load(Ordering::SeqCst), 0);
            let recovered_page = owner.pending_page(None, 1).unwrap();
            assert!(recovered_page.entries.is_empty());
            assert!(recovered_page.next.is_none());
            assert_eq!(recovered_page.scanned, 0);
            assert_eq!(clocks.load(Ordering::SeqCst), 0);
            // The abandoned mutation waiter must also have released its baton;
            // a new invocation can now reserve and commit through the same pool.
            success(
                owner
                    .call(&cx, invocation(&cx, 303), |_, _| async {
                        RemoteOutcome::Success(INPUT.to_vec())
                    })
                    .await
                    .unwrap(),
                INPUT,
            );
            assert_eq!(records(&owner), 2);
        });
        assert!(blocker.wait_timeout(Duration::from_secs(5)));
        assert!(std::fs::metadata(&file.path).unwrap().len() > initial_bytes);
        drop(owner);
        drained(&runtime);
        let mut restored = file.reopen().unwrap();
        assert_eq!(restored.records(), 2);
        match restored
            .admit(
                &NodeId::new(PEER),
                IdempotencyKey::from_raw(303),
                INPUT,
                1001,
            )
            .unwrap()
        {
            DurableRemoteAdmission::Replay(outcome) => success(outcome, INPUT),
            DurableRemoteAdmission::Execute(_) => panic!("fresh work must have persisted"),
        }
    }
}

/// The slots of a queued disk job belong to that job. Booked on the calling
/// task, they were its obligation leak as soon as it ended before the job,
/// which panics the runtime under the default policy. This test only logs
/// leaks, so that the runtime survives one, and reads the monitor, whose alarm
/// lasts.
#[test]
fn a_caller_may_end_while_its_abandoned_disk_job_is_still_queued() {
    for workers in [1, 2] {
        for reconciles in [false, true] {
            let (_file, journal) = JournalFile::create();
            let owner = Arc::new(
                DurableRemoteComputation::new(journal, || 1000)
                    .with_concurrency_limit(NonZeroUsize::new(2).unwrap()),
            );
            let builder = if workers == 1 {
                RuntimeBuilder::current_thread()
            } else {
                RuntimeBuilder::multi_thread().worker_threads(workers)
            };
            let runtime = builder
                .blocking_threads(1, 1)
                .obligation_leak_response(ObligationLeakResponse::Log)
                .build()
                .unwrap();
            // No obligation here lives long enough for an alarm by its age.
            runtime.enable_obligation_leak_monitor(
                MonitorConfig {
                    expected_lifetime_ns: 10_000_000_000,
                    ..MonitorConfig::default()
                },
                1_000_000,
            );
            let pool = runtime.blocking_handle().unwrap();
            let gate = Arc::new(WorkerGate::default());
            let _release_on_unwind = ReleaseOnDrop(Arc::clone(&gate));
            let worker_gate = Arc::clone(&gate);
            let blocker = pool.spawn(move || worker_gate.block());
            run(&runtime, async {
                let cx = Cx::current().unwrap();
                gate.entered().await;
                let called = Arc::clone(&owner);
                let queue = pool.clone();
                let mut caller = cx
                    .spawn(move |cx| async move {
                        let mut queued: std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> =
                            if reconciles {
                                Box::pin(async {
                                    let _ = called
                                        .reconcile(&cx, invocation(&cx, 304), |_, _| async {
                                            panic!("an abandoned claim check cannot resolve")
                                        })
                                        .await;
                                })
                            } else {
                                Box::pin(async {
                                    let _ = called
                                        .call(&cx, invocation(&cx, 304), |_, _| async {
                                            panic!("an abandoned reservation cannot execute")
                                        })
                                        .await;
                                })
                            };
                        poll_fn(|task| {
                            assert!(queued.as_mut().poll(task).is_pending());
                            if queue.pending_count() == 1 {
                                Poll::Ready(())
                            } else {
                                task.waker().wake_by_ref();
                                Poll::Pending
                            }
                        })
                        .await;
                        drop(queued);
                    })
                    .unwrap();
                caller.join(&cx).await.unwrap();
                // The result arrives before the audit of the ended task. Its
                // record goes after the audit.
                let tasks = runtime.task_inspector(TaskInspectorConfig::default());
                while tasks.inspect_task(caller.task_id()).is_some() {
                    crate::time::sleep(cx.now(), Duration::from_millis(1)).await;
                }
                assert!(
                    owner.in_flight(),
                    "the abandoned disk job still owns its slots"
                );
                gate.release();
                while owner.in_flight() {
                    crate::time::sleep(cx.now(), Duration::from_millis(1)).await;
                }
                assert_eq!(records(&owner), 0);
            });
            assert!(blocker.wait_timeout(Duration::from_secs(5)));
            drop(owner);
            drained(&runtime);
            let monitor = runtime.obligation_leak_monitor_snapshot().unwrap();
            assert_eq!(
                monitor.alert_count, 0,
                "the ended task owed the slots of the queued job \
                 (workers={workers}, reconciles={reconciles}): {monitor}"
            );
        }
    }
}

/// The context of a call need not belong to the task that polls it. Its
/// cancellation used to reach a call waiting for the journal only with the
/// next unrelated wake of that task.
#[test]
fn a_cancelled_context_ends_the_wait_for_the_journal_of_another_task() {
    let (_file, journal) = JournalFile::create();
    let owner = Arc::new(
        DurableRemoteComputation::new(journal, || 1000)
            .with_concurrency_limit(NonZeroUsize::new(2).unwrap()),
    );
    let runtime = native_runtime(2, true);
    run(&runtime, async {
        let cx = Cx::current().unwrap();
        let region = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        let journal_turn = &owner.concurrency.as_ref().unwrap().mutation;
        let held = OwnedSemaphorePermit::try_acquire_gate(journal_turn, 1).unwrap();
        let called = Arc::clone(&owner);
        let context = region.cx().clone();
        let mut waiting = cx
            .spawn(move |_| async move {
                called
                    .call(&context, invocation(&context, 305), |_, _| async {
                        panic!("a cancelled wait cannot reserve")
                    })
                    .await
            })
            .unwrap();
        while journal_turn.telemetry_snapshot(0).waiter_count == 0 {
            crate::time::sleep(cx.now(), Duration::from_millis(1)).await;
        }
        region.cx().cancel_with(CancelKind::User, None);
        assert!(matches!(
            waiting.join(&cx).await.unwrap(),
            Err(DurableRemoteError::Unavailable)
        ));
        drop(held);
        assert!(!owner.in_flight());
        region.close().await.unwrap();
    });
    drop(owner);
    drained(&runtime);
}

#[test]
fn concurrent_abandoned_or_panicking_handlers_leave_only_their_own_keys_in_doubt() {
    for workers in [1, 2] {
        let (file, journal) = JournalFile::create();
        let owner = Arc::new(
            DurableRemoteComputation::new(journal, || 1000)
                .with_concurrency_limit(NonZeroUsize::new(2).unwrap()),
        );
        let runtime = native_runtime(workers, true);
        run(&runtime, async {
            let cx = Cx::current().unwrap();
            let retired = Arc::new(AtomicUsize::new(0));
            for (index, panic_after_release) in [false, true].into_iter().enumerate() {
                let (release, gate) = oneshot::channel();
                let (parked, mut parked_rx) = oneshot::channel();
                let handler_retired = Arc::clone(&retired);
                let mut call = Box::pin(owner.call(
                    &cx,
                    invocation(&cx, 401 + index as u128),
                    move |_, _| async move {
                        let _retired = Retired(handler_retired);
                        park_concurrent_handler(gate, parked).await;
                        assert!(!panic_after_release, "injected application panic");
                        RemoteOutcome::Success(INPUT.to_vec())
                    },
                ));
                let mut witness = Box::pin(parked_rx.recv(&cx));
                poll_fn(|task| {
                    assert!(call.as_mut().poll(task).is_pending());
                    witness.as_mut().poll(task)
                })
                .await
                .unwrap();
                drop(witness);
                assert!(owner.in_flight());
                assert_eq!(records(&owner), index as u64 + 1);
                if panic_after_release {
                    release.send_blocking(()).unwrap();
                    let panicked = poll_fn(|task| {
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            call.as_mut().poll(task)
                        })) {
                            Err(_) => Poll::Ready(true),
                            Ok(Poll::Pending) => Poll::Pending,
                            Ok(Poll::Ready(_)) => Poll::Ready(false),
                        }
                    })
                    .await;
                    assert!(panicked, "the real application future must unwind");
                }
                drop(call);
                assert_eq!(retired.load(Ordering::SeqCst), index + 1);
                assert!(!owner.in_flight());
            }
            for key in [401, 402] {
                assert!(matches!(
                    owner
                        .call(&cx, invocation(&cx, key), |_, _| async {
                            panic!("abandoned effects cannot execute again")
                        })
                        .await,
                    Err(DurableRemoteError::InDoubt)
                ));
            }
            success(
                owner
                    .call(&cx, invocation(&cx, 403), |_, _| async {
                        RemoteOutcome::Success(b"independent".to_vec())
                    })
                    .await
                    .unwrap(),
                b"independent",
            );
            assert_eq!(records(&owner), 4);
            assert!(!owner.in_flight());
        });
        drop(owner);
        drained(&runtime);
        let mut restored = file.reopen().unwrap();
        for key in [401, 402] {
            assert!(matches!(
                restored.admit(
                    &NodeId::new(PEER),
                    IdempotencyKey::from_raw(key),
                    INPUT,
                    100_000,
                ),
                Err(DurableRemoteError::InDoubt)
            ));
        }
        assert_eq!(restored.records(), 4);
    }
}


#[test]
fn pending_discovery_composes_with_owned_reconciliation_after_restart() {
    for workers in [1, 2] {
        let (file, mut journal) = JournalFile::create();
        for key in [71, 72, 73] {
            let DurableRemoteAdmission::Execute(token) = journal
                .admit(&NodeId::new(PEER), IdempotencyKey::from_raw(key), INPUT, 1000)
                .unwrap()
            else {
                panic!("a fresh key must reserve exactly once");
            };
            if key == 73 {
                journal
                    .complete(token, RemoteOutcome::Success(INPUT.to_vec()), 1000)
                    .unwrap();
            } else {
                drop(token);
            }
        }
        drop(journal);

        let clocks = Arc::new(AtomicUsize::new(0));
        let clock_count = Arc::clone(&clocks);
        let mut computation =
            DurableRemoteComputation::new(file.reopen().unwrap(), move || {
                clock_count.fetch_add(1, Ordering::SeqCst);
                1000
            });
        if workers == 2 {
            computation = computation.with_concurrency_limit(NonZeroUsize::new(2).unwrap());
        }
        let owner = Arc::new(computation);
        // Discovery needs neither a running runtime nor a blocking capability.
        let first = owner.pending_page(None, 1).unwrap();
        assert_eq!(first.scanned, 1);
        assert_eq!(first.entries.len(), 1);
        let pending = first.entries[0].clone();
        assert_eq!(pending.peer, NodeId::new(PEER));
        assert_eq!(pending.key.raw(), 71);
        assert_eq!(pending.input_len, INPUT.len() as u64);
        let cursor = first.next.unwrap();
        assert_eq!(clocks.load(Ordering::SeqCst), 0);
        {
            let _contended_slot = owner.journal.lock();
            assert!(matches!(
                owner.pending_page(None, 1),
                Err(DurableRemoteError::Busy)
            ));
        }
        assert!(!owner.in_flight(), "a refused scan must release every permit");

        let runtime = native_runtime(workers, true);
        run(&runtime, async {
            let cx = Cx::current().unwrap();
            // The application supplies its original input and independently
            // reconciles the effect. A cursor cannot count as a live executor.
            success(
                owner
                    .reconcile(
                        &cx,
                        invocation(&cx, pending.key.raw()),
                        |_, invocation| async move {
                            assert_eq!(invocation.peer_node(), &NodeId::new(PEER));
                            Some(RemoteOutcome::Success(INPUT.to_vec()))
                        },
                    )
                    .await
                    .unwrap(),
                INPUT,
            );
            assert!(matches!(
                owner.pending_page(Some(&cursor), 1),
                Err(DurableRemoteError::InvalidCursor)
            ));
            let terminal_page = owner.pending_page(None, 1).unwrap();
            assert!(terminal_page.entries.is_empty());
            assert_eq!(terminal_page.scanned, 1);
            let remaining = owner
                .pending_page(terminal_page.next.as_ref(), 2)
                .unwrap();
            assert_eq!(remaining.scanned, 2);
            assert_eq!(remaining.entries.len(), 1);
            assert_eq!(remaining.entries[0].key.raw(), 72);
            assert!(remaining.next.is_none());
            assert_eq!(
                clocks.load(Ordering::SeqCst),
                2,
                "only reconciliation preparation and completion sample time"
            );
            success(
                owner
                    .call(&cx, invocation(&cx, 71), |_, _| async {
                        panic!("a reconciled effect must never execute again")
                    })
                    .await
                    .unwrap(),
                INPUT,
            );
        });
        drop(owner);
        drained(&runtime);

        let mut restored = file.reopen().unwrap();
        match restored
            .admit(&NodeId::new(PEER), IdempotencyKey::from_raw(71), INPUT, 1001)
            .unwrap()
        {
            DurableRemoteAdmission::Replay(outcome) => success(outcome, INPUT),
            DurableRemoteAdmission::Execute(_) => panic!("reconciliation must survive restart"),
        }
        assert!(matches!(
            restored.admit(&NodeId::new(PEER), IdempotencyKey::from_raw(72), INPUT, 1001),
            Err(DurableRemoteError::InDoubt)
        ));
    }
}
