//! Native continuation factories across permanent-claim concurrency and restart.
//! Bead: asupersync-bi2462.49. Rust/RCH execution is required for proof.

use super::*;
use super::super::{
    ContinuationFuture, ContinuationLimits, StateCodecError, checkpoint_workload, prepare_workload,
};
use crate::channel::oneshot;
use crate::distributed::RegionSnapshot;
use crate::distributed::membership::authority::{
    MembershipControllerLimits, MembershipFloor, MembershipUpdate,
};
use crate::distributed::membership::durable::{MembershipJournal, MembershipJournalConfig};
use crate::distributed::membership::{MembershipEvent, MembershipKind};
use crate::runtime::{JoinError, RootDrainOutcome, Runtime, RuntimeBuilder};
use crate::sync::Notify;
use crate::types::{CancelReason, RegionId};
use std::future::poll_fn;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex as StdMutex};
use std::task::Poll;

#[derive(Default)]
struct Workload {
    calls: AtomicUsize,
    effects: AtomicUsize,
    entered: Notify,
    started: AtomicBool,
    release: Mutex<Option<oneshot::Receiver<()>>>,
    panic_after_effect: bool,
}

impl RestorableWorkload for Workload {
    const NAME: &'static str = "tests.fenced-continuation";
    const REVISION: u32 = 1;
    const STATE_SCHEMA: [u8; 32] = [7; 32];
    type State = u64;
    type Output = u64;

    fn encode_state(&self, state: &u64) -> Result<Vec<u8>, StateCodecError> {
        Ok(state.to_le_bytes().to_vec())
    }

    fn decode_state(&self, bytes: &[u8]) -> Result<u64, StateCodecError> {
        let bytes = bytes.try_into().map_err(|_| StateCodecError::Invalid)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn resume(self: Arc<Self>, cx: Cx, state: u64) -> ContinuationFuture<u64> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let release = self.release.lock().take();
        Box::pin(async move {
            self.effects.fetch_add(1, Ordering::SeqCst);
            self.started.store(true, Ordering::Release);
            self.entered.notify_waiters();
            if let Some(mut release) = release {
                let _ = release.recv(&cx).await;
            }
            assert!(!self.panic_after_effect, "application failed after its effect");
            state
        })
    }
}

impl Workload {
    fn parked() -> (Arc<Self>, oneshot::Sender<()>) {
        let (release, wait) = oneshot::channel();
        (
            Arc::new(Self {
                release: Mutex::new(Some(wait)),
                ..Self::default()
            }),
            release,
        )
    }

    async fn entered(&self) {
        self.entered
            .wait_until(|| self.started.load(Ordering::Acquire))
            .await;
    }
}

fn limits() -> FencedContinuationLimits {
    FencedContinuationLimits {
        max_claims: 8,
        max_journal_bytes: 16 * 1024,
        max_in_flight: 2,
    }
}

struct JournalFile {
    _directory: tempfile::TempDir,
    path: PathBuf,
    limits: FencedContinuationLimits,
}

#[cfg(test)]
impl JournalFile {
    fn create(limits: FencedContinuationLimits) -> (Self, FencedContinuationAuthority<Workload>) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("continuation-journal");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let authority =
            FencedContinuationAuthority::create(file, AuthKey::from_seed(97), limits).unwrap();
        (
            Self {
                _directory: directory,
                path,
                limits,
            },
            authority,
        )
    }

    fn file(&self) -> File {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .unwrap()
    }

    fn reopen(&self) -> Result<FencedContinuationAuthority<Workload>, FencedContinuationError> {
        FencedContinuationAuthority::open(self.file(), AuthKey::from_seed(97), self.limits)
    }
}

fn runtime(workers: usize, blocking: bool) -> Runtime {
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

fn run<F: Future>(runtime: &Runtime, future: F) -> F::Output {
    runtime.block_on(Box::pin(async {
        let cx = Cx::current().unwrap();
        crate::time::timeout(cx.now(), Duration::from_secs(10), future)
            .await
            .expect("fenced continuation journey must drain")
    }))
}

fn drained(runtime: &Runtime) {
    let report = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
    assert_eq!(report.live_tasks, 0);
    assert_eq!(report.live_regions, 0);
    assert_eq!(report.pending_obligations, 0);
    assert_eq!(report.queued_finalizers, 0);
    assert!(!report.has_pending_obligation_posts);
}

fn prepare(workload: Arc<Workload>, sequence: u64, state: u64) -> PreparedContinuation<Workload> {
    let mut snapshot = RegionSnapshot::empty(RegionId::new_for_test(110, 7));
    snapshot.origin_id = 5;
    snapshot.epoch = 3;
    snapshot.sequence = sequence;
    let limits = ContinuationLimits {
        max_snapshot_bytes: 4096,
        max_state_bytes: 64,
    };
    let expected = SnapshotIdentity {
        region_id: snapshot.region_id,
        origin_id: snapshot.origin_id,
        epoch: snapshot.epoch,
        sequence,
    };
    let key = AuthKey::from_seed(91);
    let snapshot = checkpoint_workload(snapshot, workload.as_ref(), &state, &key, limits).unwrap();
    prepare_workload(&snapshot.to_bytes(), expected, &key, limits, workload).unwrap()
}

fn membership(cx: &Cx, kind: MembershipKind) -> OwnedMembershipController {
    let authority = NodeId::new("membership-authority");
    let node = NodeId::new("worker");
    let owner = OwnedMembershipController::new(
        authority.clone(),
        8,
        AuthKey::from_seed(33),
        vec![MembershipFloor {
            node: node.clone(),
            incarnation: 0,
            sequence: 0,
        }],
        MembershipControllerLimits {
            max_members: 1,
            max_lease_ids: 32,
        },
        cx.timer_driver().unwrap(),
    )
    .unwrap();
    let bytes = MembershipUpdate {
        event: MembershipEvent {
            node,
            incarnation: 2,
            kind,
        },
        sequence: 1,
    }
    .authenticated_bytes(&authority, 8, &AuthKey::from_seed(33))
    .unwrap();
    owner.apply_authenticated(&authority, &bytes).unwrap();
    owner
}

async fn execute(
    prepared: PreparedContinuation<Workload>,
    authority: &FencedContinuationAuthority<Workload>,
    owner: &OwnedMembershipController,
    cx: &Cx,
) -> FencedContinuationReport<u64> {
    prepared
        .run_fenced(
            authority,
            owner,
            cx,
            &NodeId::new("worker"),
            2,
            Duration::from_secs(5),
            ChildRegionSpec::inherit(),
        )
        .await
}

fn assert_committed(report: &FencedContinuationReport<u64>) {
    assert!(matches!(
        &report.receipt,
        Ok(receipt) if receipt.completion == FencedContinuationCompletion::Committed
    ), "{report:?}");
}

fn assert_in_doubt(report: &FencedContinuationReport<u64>) {
    assert!(matches!(
        &report.receipt,
        Err(FencedContinuationError::Durable(DurableRemoteError::InDoubt))
    ), "{report:?}");
    assert!(report.attempt.is_none());
}

#[test]
fn native_concurrent_and_reopened_restores_invoke_one_factory_and_replay_the_receipt() {
    for workers in [1, 2] {
        let (file, authority) = JournalFile::create(limits());
        let (workload, release) = Workload::parked();
        let native = runtime(workers, true);
        run(&native, async {
            let cx = Cx::current().unwrap();
            let owner = membership(&cx, MembershipKind::Alive);
            let first = prepare(Arc::clone(&workload), 19, 42);
            let first_authority = authority.clone();
            let first_owner = owner.clone();
            let mut first = cx
                .spawn(move |cx| async move {
                    execute(first, &first_authority, &first_owner, &cx).await
                })
                .unwrap();
            workload.entered().await;
            let duplicate = execute(
                prepare(Arc::clone(&workload), 19, 42),
                &authority,
                &owner,
                &cx,
            )
            .await;
            assert_in_doubt(&duplicate);
            assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
            assert!(authority.in_flight());
            assert_eq!(owner.live_leases(), 1);
            release.send(&cx, ()).unwrap();
            let finished = first.join(&cx).await.unwrap();
            assert_committed(&finished);
            let attempt = finished.attempt.unwrap().unwrap();
            assert!(attempt.is_success());
            assert_eq!(attempt.task.unwrap(), 42);
            let replay = execute(
                prepare(Arc::clone(&workload), 19, 42),
                &authority,
                &owner,
                &cx,
            )
            .await;
            assert_committed(&replay);
            assert!(replay.is_replay());
            assert_eq!(owner.live_leases(), 0);
            owner.close();
        });
        drop(authority);
        let authority = file.reopen().unwrap();
        run(&native, async {
            let cx = Cx::current().unwrap();
            // A saved receipt is observation, not fresh membership admission.
            let owner = membership(&cx, MembershipKind::Dead);
            let replay = execute(
                prepare(Arc::clone(&workload), 19, 42),
                &authority,
                &owner,
                &cx,
            )
            .await;
            assert_committed(&replay);
            assert!(replay.is_replay());
            assert_eq!(owner.live_leases(), 0);
            owner.close();
        });
        assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
        assert_eq!(workload.effects.load(Ordering::SeqCst), 1);
        assert!(authority.pending_page(None, 8).unwrap().entries.is_empty());
        drop(authority);
        drained(&native);
    }
}

#[test]
fn completed_claims_permanently_consume_capacity_and_conflicting_state_never_executes() {
    let bounded = FencedContinuationLimits {
        max_claims: 1,
        ..limits()
    };
    let (file, authority) = JournalFile::create(bounded);
    let workload = Arc::new(Workload::default());
    let native = runtime(1, true);
    run(&native, async {
        let cx = Cx::current().unwrap();
        let owner = membership(&cx, MembershipKind::Alive);
        let first = execute(prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx).await;
        assert_committed(&first);
        owner.close();
    });
    drop(authority);
    let authority = file.reopen().unwrap();
    run(&native, async {
        let cx = Cx::current().unwrap();
        let owner = membership(&cx, MembershipKind::Alive);
        for (sequence, state, conflict) in [(19, 43, true), (20, 42, false)] {
            let refused = execute(
                prepare(Arc::clone(&workload), sequence, state),
                &authority,
                &owner,
                &cx,
            )
            .await;
            assert!(refused.attempt.is_none());
            match refused.receipt {
                Err(FencedContinuationError::Durable(DurableRemoteError::Conflict)) if conflict => {
                }
                Err(FencedContinuationError::Durable(DurableRemoteError::Limit)) if !conflict => {}
                other => panic!("expected identity/capacity refusal: {other:?}"),
            }
        }
        let replay = execute(prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx).await;
        assert_committed(&replay);
        assert!(replay.is_replay());
        assert_eq!(owner.live_leases(), 0);
        owner.close();
    });
    assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
    drop(authority);
    drained(&native);
}

#[test]
fn membership_refusal_and_panicking_effect_get_distinct_permanent_terminal_receipts() {
    for panic_after_effect in [false, true] {
        let (file, authority) = JournalFile::create(limits());
        let workload = Arc::new(Workload {
            panic_after_effect,
            ..Workload::default()
        });
        let native = runtime(1, true);
        let completion = if panic_after_effect {
            FencedContinuationCompletion::NotCommitted
        } else {
            FencedContinuationCompletion::AdmissionRefused
        };
        run(&native, async {
            let cx = Cx::current().unwrap();
            let owner = membership(
                &cx,
                if panic_after_effect { MembershipKind::Alive } else { MembershipKind::Dead },
            );
            let report = execute(
                prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
            ).await;
            assert_eq!(report.receipt.as_ref().unwrap().completion, completion);
            if panic_after_effect {
                let attempt = report.attempt.unwrap().unwrap();
                assert!(attempt.task.is_err());
                assert!(attempt.close.is_ok());
            } else {
                assert!(report.attempt.unwrap().is_err());
            }
            assert_eq!(owner.live_leases(), 0);
            owner.close();
        });
        drop(authority);
        let authority = file.reopen().unwrap();
        run(&native, async {
            let cx = Cx::current().unwrap();
            let owner = membership(&cx, MembershipKind::Alive);
            let replay = execute(
                prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
            ).await;
            assert!(replay.is_replay());
            assert_eq!(replay.receipt.unwrap().completion, completion);
            assert_eq!(owner.live_leases(), 0);
            owner.close();
        });
        assert_eq!(workload.calls.load(Ordering::SeqCst), usize::from(panic_after_effect));
        assert_eq!(workload.effects.load(Ordering::SeqCst), usize::from(panic_after_effect));
        drop(authority);
        drained(&native);
    }
}

#[test]
fn dropping_wait_after_effect_drains_the_child_but_leaves_a_restart_persistent_fence() {
    let (file, authority) = JournalFile::create(limits());
    let (workload, _release) = Workload::parked();
    let native = runtime(1, true);
    run(&native, async {
        let cx = Cx::current().unwrap();
        let region = cx.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
        // The membership lease needs a live holder; the region's own context
        // has none.
        let caller = region.register_context().await.unwrap();
        let owner = membership(caller.cx(), MembershipKind::Alive);
        let mut running = Box::pin(execute(
            prepare(Arc::clone(&workload), 19, 42),
            &authority,
            &owner,
            caller.cx(),
        ));
        poll_fn(|task| {
            assert!(running.as_mut().poll(task).is_pending());
            if workload.started.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                task.waker().wake_by_ref();
                Poll::Pending
            }
        }).await;
        drop(running);
        drop(caller);
        region.close().await.unwrap();
        assert_eq!(owner.live_leases(), 0);
        owner.close();
        assert!(!authority.in_flight());
        assert_eq!(authority.pending_page(None, 8).unwrap().entries.len(), 1);
    });
    drop(authority);
    let authority = file.reopen().unwrap();
    run(&native, async {
        let cx = Cx::current().unwrap();
        let owner = membership(&cx, MembershipKind::Alive);
        let refused = execute(
            prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
        ).await;
        assert_in_doubt(&refused);
        assert_eq!(owner.live_leases(), 0);
        owner.close();
    });
    assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
    assert_eq!(workload.effects.load(Ordering::SeqCst), 1);
    drop(authority);
    drained(&native);
}

#[derive(Default)]
struct WorkerGate {
    entered: AtomicBool,
    changed: Notify,
    released: StdMutex<bool>,
    changed_release: Condvar,
}

impl WorkerGate {
    fn block(&self) {
        self.entered.store(true, Ordering::Release);
        self.changed.notify_waiters();
        let released = self.released.lock().unwrap();
        let (released, _) = self.changed_release
            .wait_timeout_while(released, Duration::from_secs(15), |released| !*released)
            .unwrap();
        assert!(*released, "fixture must release its blocking worker");
    }

    fn release(&self) {
        *self.released.lock().unwrap_or_else(|error| error.into_inner()) = true;
        self.changed_release.notify_all();
    }

    async fn entered(&self) {
        self.changed.wait_until(|| self.entered.load(Ordering::Acquire)).await;
    }
}

struct ReleaseWorker(Arc<WorkerGate>);
impl Drop for ReleaseWorker {
    fn drop(&mut self) { self.0.release(); }
}

#[test]
fn synced_reservation_abandoned_before_factory_is_in_doubt_after_reopen() {
    let (file, authority) = JournalFile::create(limits());
    let workload = Arc::new(Workload::default());
    let native = runtime(1, true);
    let pool = native.blocking_handle().unwrap();
    let gate = Arc::new(WorkerGate::default());
    let _release_on_unwind = ReleaseWorker(Arc::clone(&gate));
    run(&native, async {
        let cx = Cx::current().unwrap();
        let owner = membership(&cx, MembershipKind::Alive);
        let blocking_gate = Arc::clone(&gate);
        let mut blocker = cx.spawn_blocking_drained(move |_| blocking_gate.block()).unwrap();
        gate.entered().await;
        let mut running = Box::pin(execute(
            prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
        ));
        poll_fn(|task| {
            assert!(running.as_mut().poll(task).is_pending());
            if pool.pending_count() == 1 {
                Poll::Ready(())
            } else {
                task.waker().wake_by_ref();
                Poll::Pending
            }
        }).await;
        gate.release();
        blocker.join().await.unwrap();
        // The one-worker FIFO crosses the reservation job, but the run future
        // is deliberately not polled again. Its factory cannot have started.
        let mut barrier = cx.spawn_blocking_drained(|_| ()).unwrap();
        barrier.join().await.unwrap();
        assert_eq!(workload.calls.load(Ordering::SeqCst), 0);
        drop(running);
        assert!(!authority.in_flight());
        assert_eq!(authority.pending_page(None, 8).unwrap().entries.len(), 1);
        assert_eq!(owner.live_leases(), 0);
        owner.close();
    });
    drop(authority);
    let authority = file.reopen().unwrap();
    run(&native, async {
        let cx = Cx::current().unwrap();
        let owner = membership(&cx, MembershipKind::Alive);
        assert_in_doubt(&execute(
            prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
        ).await);
        owner.close();
    });
    assert_eq!(workload.calls.load(Ordering::SeqCst), 0);
    assert_eq!(workload.effects.load(Ordering::SeqCst), 0);
    drop(authority);
    drop(pool);
    drained(&native);
}

#[test]
#[allow(clippy::async_yields_async)]
fn cancellation_before_queued_reservation_performs_no_write_and_allows_a_fresh_attempt() {
    let (file, authority) = JournalFile::create(limits());
    let initial_bytes = std::fs::metadata(&file.path).unwrap().len();
    let workload = Arc::new(Workload::default());
    let native = runtime(1, true);
    let pool = native.blocking_handle().unwrap();
    let gate = Arc::new(WorkerGate::default());
    let _release_on_unwind = ReleaseWorker(Arc::clone(&gate));
    let blocking_gate = Arc::clone(&gate);
    let blocker = pool.spawn(move || blocking_gate.block());
    let closing = run(&native, async {
        let cx = Cx::current().unwrap();
        let owner = membership(&cx, MembershipKind::Alive);
        gate.entered().await;
        let region = cx.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
        let mut running = Box::pin(execute(
            prepare(Arc::clone(&workload), 19, 42), &authority, &owner, region.cx(),
        ));
        poll_fn(|task| {
            assert!(running.as_mut().poll(task).is_pending());
            if pool.pending_count() == 1 {
                Poll::Ready(())
            } else {
                task.waker().wake_by_ref();
                Poll::Pending
            }
        }).await;
        drop(running);
        owner.close();
        let mut closing = Box::pin(region.close());
        poll_fn(|task| {
            assert!(closing.as_mut().poll(task).is_pending());
            Poll::Ready(())
        }).await;
        closing
    });
    assert!(authority.in_flight());
    assert_eq!(std::fs::metadata(&file.path).unwrap().len(), initial_bytes);
    gate.release();
    assert!(blocker.wait_timeout(Duration::from_secs(5)));
    run(&native, closing).unwrap();
    run(&native, async {
        let cx = Cx::current().unwrap();
        let owner = membership(&cx, MembershipKind::Alive);
        assert!(authority.pending_page(None, 8).unwrap().entries.is_empty());
        assert_eq!(std::fs::metadata(&file.path).unwrap().len(), initial_bytes);
        assert_eq!(workload.calls.load(Ordering::SeqCst), 0);
        let first = execute(prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx).await;
        assert_committed(&first);
        assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
        owner.close();
    });
    drop(authority);
    drop(pool);
    drained(&native);
}

#[test]
fn missing_blocking_authority_refuses_before_factory_or_persistent_claim() {
    let (file, authority) = JournalFile::create(limits());
    let initial_bytes = std::fs::metadata(&file.path).unwrap().len();
    let workload = Arc::new(Workload::default());
    let native = runtime(1, false);
    run(&native, async {
        let cx = Cx::current().unwrap();
        let owner = membership(&cx, MembershipKind::Alive);
        let report = execute(prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx).await;
        assert!(matches!(
            report.receipt,
            Err(FencedContinuationError::Durable(DurableRemoteError::Unavailable))
        ));
        assert!(report.attempt.is_none());
        assert_eq!(owner.live_leases(), 0);
        owner.close();
    });
    assert_eq!(std::fs::metadata(&file.path).unwrap().len(), initial_bytes);
    assert_eq!(workload.calls.load(Ordering::SeqCst), 0);
    assert!(authority.pending_page(None, 8).unwrap().entries.is_empty());
    drop(authority);
    drained(&native);
}

fn membership_config() -> MembershipJournalConfig {
    MembershipJournalConfig {
        authority: NodeId::new("membership-authority"),
        epoch: 8,
        statement_key: AuthKey::from_seed(33),
        journal_key: AuthKey::from_seed(34),
        floors: vec![MembershipFloor {
            node: NodeId::new("worker"),
            incarnation: 0,
            sequence: 0,
        }],
        controller_limits: MembershipControllerLimits {
            max_members: 1,
            max_lease_ids: 16,
        },
        max_journal_bytes: 16 * 1024,
    }
}

#[test]
fn permanent_resume_fence_composes_with_reopened_persistent_membership_and_real_duration_checks() {
    let (file, authority) = JournalFile::create(limits());
    let membership_path = file.path.with_file_name("membership-journal");
    let membership_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&membership_path)
        .unwrap();
    let mut journal = MembershipJournal::create(membership_file, membership_config()).unwrap();
    let statement = MembershipUpdate {
        event: MembershipEvent {
            node: NodeId::new("worker"),
            incarnation: 2,
            kind: MembershipKind::Alive,
        },
        sequence: 1,
    }
    .authenticated_bytes(&NodeId::new("membership-authority"), 8, &AuthKey::from_seed(33))
    .unwrap();
    journal.append(&statement).unwrap();
    drop(journal);
    let workload = Arc::new(Workload::default());
    let native = runtime(1, true);
    let clock = native.block_on(async { Cx::current().unwrap().timer_driver().unwrap() });
    let mut authority = Some(authority);
    for replay in [false, true] {
        let journal = MembershipJournal::open(
            std::fs::OpenOptions::new().read(true).write(true).open(&membership_path).unwrap(),
            membership_config(),
        ).unwrap();
        let owner = Arc::new(PersistentMembershipController::new(journal, clock.clone()).unwrap());
        let current = authority.take().unwrap_or_else(|| file.reopen().unwrap());
        run(&native, async {
            let cx = Cx::current().unwrap();
            let result = prepare(Arc::clone(&workload), 19, 42)
                .run_persistent_fenced(
                    &current, &owner, &cx, &NodeId::new("worker"), 2,
                    Duration::from_secs(5), ChildRegionSpec::inherit(),
                ).await;
            assert_committed(&result);
            assert_eq!(result.is_replay(), replay);
            assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
            assert_eq!(owner.live_leases(), 0);
            if replay {
                // Logical journal time 0 cannot turn a zero-duration lease
                // into admission. A new source is retained as refused.
                let refused = prepare(Arc::clone(&workload), 20, 42)
                    .run_persistent_fenced(
                        &current, &owner, &cx, &NodeId::new("worker"), 2,
                        Duration::ZERO, ChildRegionSpec::inherit(),
                    ).await;
                assert_eq!(
                    refused.receipt.unwrap().completion,
                    FencedContinuationCompletion::AdmissionRefused,
                );
                assert!(refused.attempt.unwrap().is_err());
                assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
            }
            owner.close();
        });
        drop(owner);
        drop(current);
    }
    assert_eq!(workload.effects.load(Ordering::SeqCst), 1);
    drained(&native);
}

#[test]
fn failed_terminal_write_preserves_actual_work_and_reopened_in_doubt_claim() {
    let (file, authority) = JournalFile::create(limits());
    let (workload, release) = Workload::parked();
    let native = runtime(1, true);
    run(&native, async {
        let cx = Cx::current().unwrap();
        let owner = membership(&cx, MembershipKind::Alive);
        let first_authority = authority.clone();
        let first_owner = owner.clone();
        let prepared = prepare(Arc::clone(&workload), 19, 42);
        let mut first = cx.spawn(move |cx| async move {
            execute(prepared, &first_authority, &first_owner, &cx).await
        }).unwrap();
        workload.entered().await;
        // Fault injection: an uncooperative external writer violates the
        // exclusive-owner contract. The journal must refuse its terminal append
        // without erasing the already returned application result or its fence.
        let path = file.path.clone();
        let mut fault = cx.spawn_blocking_drained(move |_| {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
            file.write_all(&[0x11]).unwrap();
            file.sync_all().unwrap();
        }).unwrap();
        fault.join().await.unwrap();
        release.send(&cx, ()).unwrap();
        let report = first.join(&cx).await.unwrap();
        assert!(matches!(
            report.receipt,
            Err(FencedContinuationError::Durable(DurableRemoteError::Changed))
        ));
        let attempt = report.attempt.unwrap().unwrap();
        assert!(attempt.is_success());
        assert_eq!(attempt.task.unwrap(), 42);
        assert_eq!(authority.journal_status(), Some(DurableRemoteJournalStatus::Poisoned));
        assert_eq!(owner.live_leases(), 0);
        owner.close();
    });
    drop(authority);
    let authority = file.reopen().unwrap();
    assert_eq!(authority.journal_status(), Some(DurableRemoteJournalStatus::ReadOnlyTail));
    assert_eq!(authority.pending_page(None, 8).unwrap().entries.len(), 1);
    run(&native, async {
        let cx = Cx::current().unwrap();
        let owner = membership(&cx, MembershipKind::Alive);
        assert_in_doubt(&execute(
            prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
        ).await);
        let new_identity = execute(
            prepare(Arc::clone(&workload), 20, 42), &authority, &owner, &cx,
        ).await;
        assert!(matches!(
            new_identity.receipt,
            Err(FencedContinuationError::Durable(DurableRemoteError::NotWritable(
                DurableRemoteJournalStatus::ReadOnlyTail,
            )))
        ));
        assert!(new_identity.attempt.is_none());
        assert_eq!(owner.live_leases(), 0);
        owner.close();
    });
    assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
    assert_eq!(workload.effects.load(Ordering::SeqCst), 1);
    drop(authority);
    drained(&native);
}

// Establish real application progress and actual child drain before a test
// supplies NotCommitted evidence. No synthetic journal reservation stands in
// for a continuation attempt at this boundary.
async fn abandoned_attempt(
    authority: &FencedContinuationAuthority<Workload>,
    workload: &Arc<Workload>,
    cx: &Cx,
    sequence: u64,
) -> (SnapshotIdentity, [u8; 32]) {
    let region = cx.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
    // The membership lease needs a live holder; the region's own context has
    // none.
    let caller = region.register_context().await.unwrap();
    let owner = membership(caller.cx(), MembershipKind::Alive);
    let prepared = prepare(Arc::clone(workload), sequence, 42);
    let source = prepared.source();
    let digest = prepared.state_digest();
    let mut running = Box::pin(execute(prepared, authority, &owner, caller.cx()));
    let mut entered = Box::pin(workload.entered());
    poll_fn(|task| {
        assert!(running.as_mut().poll(task).is_pending());
        entered.as_mut().poll(task)
    }).await;
    assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
    assert_eq!(workload.effects.load(Ordering::SeqCst), 1);
    assert_eq!(owner.live_leases(), 1);
    assert!(matches!(
        authority.reconcile(cx, source, digest, |_| async {
            panic!("a live continuation cannot be reconciled")
        }).await,
        Err(FencedContinuationError::Durable(DurableRemoteError::Busy))
    ));
    drop(running);
    // Abandoning the membership runner aborts its uncommitted lease; closing
    // its actual ancestor proves the child and its finalizers have drained.
    drop(caller);
    region.close().await.unwrap();
    assert_eq!(owner.live_leases(), 0);
    owner.close();
    assert!(!authority.in_flight());
    (source, digest)
}

#[test]
fn explicit_reconciliation_checks_identity_and_retains_permanent_receipts_after_reopen() {
    for workers in [1, 2] {
        let (file, authority) = JournalFile::create(FencedContinuationLimits {
            max_claims: 1,
            ..limits()
        });
        let (workload, _release) = Workload::parked();
        let native = runtime(workers, true);
        let (source, digest) = run(&native, async {
            abandoned_attempt(&authority, &workload, &Cx::current().unwrap(), 19).await
        });
        drop(authority);
        let authority = file.reopen().unwrap();
        let pending_bytes = std::fs::metadata(&file.path).unwrap().len();
        run(&native, async {
            let cx = Cx::current().unwrap();
            let mut missing = source;
            missing.sequence += 1;
            let mut changed = digest;
            changed[0] ^= 1;
            assert!(matches!(
                authority.reconcile(&cx, missing, digest, |_| async {
                    panic!("reconciliation cannot insert a missing claim")
                }).await,
                Err(FencedContinuationError::Durable(DurableRemoteError::InvalidReservation))
            ));
            assert!(matches!(
                authority.reconcile(&cx, source, changed, |_| async {
                    panic!("state identity must match before consulting evidence")
                }).await,
                Err(FencedContinuationError::Durable(DurableRemoteError::Conflict))
            ));
            assert!(matches!(
                authority.reconcile(&cx, source, digest, |_| async { None }).await,
                Err(FencedContinuationError::Durable(DurableRemoteError::InDoubt))
            ));
            assert_eq!(std::fs::metadata(&file.path).unwrap().len(), pending_bytes);
            assert_eq!(authority.pending_page(None, 8).unwrap().entries.len(), 1);
            let owner = membership(&cx, MembershipKind::Alive);
            assert_in_doubt(&execute(
                prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
            ).await);
            let receipt = authority.reconcile(&cx, source, digest, |_| async {
                Some(FencedContinuationCompletion::NotCommitted)
            }).await.unwrap();
            assert_eq!(receipt.source, source);
            assert_eq!(receipt.state_digest, digest);
            assert_eq!(receipt.completion, FencedContinuationCompletion::NotCommitted);
            let replay = execute(
                prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
            ).await;
            assert!(replay.is_replay());
            assert_eq!(replay.receipt.unwrap(), receipt);
            assert!(authority.pending_page(None, 8).unwrap().entries.is_empty());
            let excess = execute(
                prepare(Arc::clone(&workload), 20, 42), &authority, &owner, &cx,
            ).await;
            assert!(matches!(
                excess.receipt,
                Err(FencedContinuationError::Durable(DurableRemoteError::Limit))
            ));
            assert!(excess.attempt.is_none());
            assert_eq!(owner.live_leases(), 0);
            owner.close();
        });
        drop(authority);
        let authority = file.reopen().unwrap();
        run(&native, async {
            let cx = Cx::current().unwrap();
            let receipt = authority.reconcile(&cx, source, digest, |_| async {
                panic!("a saved terminal skips the resolver even after restart")
            }).await.unwrap();
            assert_eq!(receipt.completion, FencedContinuationCompletion::NotCommitted);
            let owner = membership(&cx, MembershipKind::Dead);
            let replay = execute(
                prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
            ).await;
            assert!(replay.is_replay());
            assert_eq!(replay.receipt.unwrap(), receipt);
            owner.close();
        });
        assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
        assert_eq!(workload.effects.load(Ordering::SeqCst), 1);
        drop(authority);
        drained(&native);
    }
}

struct ResolverRetired(Arc<AtomicUsize>);

impl Drop for ResolverRetired {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn cancelled_reconciliation_drains_owned_evidence_work_before_releasing_the_fence() {
    for workers in [1, 2] {
        let (file, authority) = JournalFile::create(limits());
        let (workload, _release) = Workload::parked();
        let native = runtime(workers, true);
        let retired = Arc::new(AtomicUsize::new(0));
        run(&native, async {
            let cx = Cx::current().unwrap();
            let (source, digest) = abandoned_attempt(&authority, &workload, &cx, 19).await;
            let pending_bytes = std::fs::metadata(&file.path).unwrap().len();
            let (_unsent, mut never) = oneshot::channel::<()>();
            let (parked, mut parked_rx) = oneshot::channel();
            let (cleaning, mut cleaning_rx) = oneshot::channel();
            let (release, mut cleanup) = oneshot::channel();
            let recovering = authority.clone();
            let resolver_retired = Arc::clone(&retired);
            let mut task = cx.spawn(move |body| async move {
                recovering.reconcile(&body, source, digest, move |body| async move {
                    let _retired = ResolverRetired(resolver_retired);
                    let mut wait = std::pin::pin!(never.recv(&body));
                    let mut parked = Some(parked);
                    let result = poll_fn(|task| {
                        let poll = wait.as_mut().poll(task);
                        if poll.is_pending() && let Some(parked) = parked.take() {
                            parked.send_blocking(()).unwrap();
                        }
                        poll
                    }).await;
                    assert!(matches!(result, Err(oneshot::RecvError::Cancelled)));
                    cleaning.send_blocking(()).unwrap();
                    poll_fn(|task| cleanup.poll_recv_uninterruptible(task)).await.unwrap();
                    // Even an otherwise valid supplied value cannot cross a
                    // cancellation observed before terminal-job admission.
                    Some(FencedContinuationCompletion::NotCommitted)
                }).await
            }).unwrap();
            parked_rx.recv(&cx).await.unwrap();
            assert!(authority.in_flight());
            assert!(matches!(authority.pending_page(None, 8), Err(DurableRemoteError::Busy)));
            assert!(matches!(
                authority.reconcile(&cx, source, digest, |_| async {
                    panic!("a second resolver cannot overlap the first")
                }).await,
                Err(FencedContinuationError::Durable(DurableRemoteError::Busy))
            ));
            let owner = membership(&cx, MembershipKind::Alive);
            let blocked = execute(
                prepare(Arc::clone(&workload), 20, 42), &authority, &owner, &cx,
            ).await;
            assert!(matches!(
                blocked.receipt,
                Err(FencedContinuationError::Durable(DurableRemoteError::Busy))
            ));
            assert!(blocked.attempt.is_none());
            task.abort_with_reason(CancelReason::user("cancel parked continuation evidence lookup"));
            cleaning_rx.recv(&cx).await.unwrap();
            let mut joining = Box::pin(task.join(&cx));
            poll_fn(|task| {
                assert!(joining.as_mut().poll(task).is_pending());
                Poll::Ready(())
            }).await;
            assert!(authority.in_flight());
            assert_eq!(retired.load(Ordering::SeqCst), 0);
            release.send_blocking(()).unwrap();
            assert!(matches!(
                joining.await.unwrap(),
                Err(FencedContinuationError::Durable(DurableRemoteError::Unavailable))
            ));
            assert_eq!(retired.load(Ordering::SeqCst), 1);
            assert!(!authority.in_flight());
            assert_eq!(std::fs::metadata(&file.path).unwrap().len(), pending_bytes);
            assert_in_doubt(&execute(
                prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
            ).await);
            assert_eq!(owner.live_leases(), 0);
            owner.close();
        });
        drop(authority);
        let authority = file.reopen().unwrap();
        assert_eq!(authority.pending_page(None, 8).unwrap().entries.len(), 1);
        assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
        assert_eq!(workload.effects.load(Ordering::SeqCst), 1);
        drop(authority);
        drained(&native);
    }
}

#[test]
fn panicking_and_abandoned_resolvers_preserve_the_reopened_pending_claim() {
    let (file, authority) = JournalFile::create(limits());
    let (workload, _release) = Workload::parked();
    let native = runtime(2, true);
    let retired = Arc::new(AtomicUsize::new(0));
    let (source, digest) = run(&native, async {
        let cx = Cx::current().unwrap();
        let (source, digest) = abandoned_attempt(&authority, &workload, &cx, 19).await;
        let pending_bytes = std::fs::metadata(&file.path).unwrap().len();
        for (index, panic_in_factory) in [true, false].into_iter().enumerate() {
            let recovering = authority.clone();
            let guard = ResolverRetired(Arc::clone(&retired));
            let mut task = cx.spawn(move |body| async move {
                recovering.reconcile(&body, source, digest, move |_| {
                    assert!(!panic_in_factory, "resolver factory failed");
                    async move {
                        let _guard = guard;
                        panic!("resolver future failed")
                    }
                }).await
            }).unwrap();
            assert!(matches!(task.join(&cx).await, Err(JoinError::Panicked(_))));
            assert_eq!(retired.load(Ordering::SeqCst), index + 1);
            assert!(!authority.in_flight());
            assert_eq!(authority.pending_page(None, 8).unwrap().entries.len(), 1);
            assert_eq!(std::fs::metadata(&file.path).unwrap().len(), pending_bytes);
        }
        let entered = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&entered);
        let guard = ResolverRetired(Arc::clone(&retired));
        let mut resolving = Box::pin(authority.reconcile(&cx, source, digest, move |_| async move {
            let _guard = guard;
            observed.store(true, Ordering::Release);
            std::future::pending::<Option<FencedContinuationCompletion>>().await
        }));
        poll_fn(|task| {
            assert!(resolving.as_mut().poll(task).is_pending());
            if entered.load(Ordering::Acquire) { Poll::Ready(()) } else { Poll::Pending }
        }).await;
        assert!(authority.in_flight());
        drop(resolving);
        assert_eq!(retired.load(Ordering::SeqCst), 3);
        assert!(!authority.in_flight());
        assert_eq!(std::fs::metadata(&file.path).unwrap().len(), pending_bytes);
        (source, digest)
    });
    drop(authority);
    let authority = file.reopen().unwrap();
    assert_eq!(authority.pending_page(None, 8).unwrap().entries.len(), 1);
    run(&native, async {
        let cx = Cx::current().unwrap();
        let owner = membership(&cx, MembershipKind::Alive);
        assert_in_doubt(&execute(
            prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
        ).await);
        let receipt = authority.reconcile(&cx, source, digest, |_| async {
            Some(FencedContinuationCompletion::NotCommitted)
        }).await.unwrap();
        assert_eq!(receipt.completion, FencedContinuationCompletion::NotCommitted);
        assert_eq!(owner.live_leases(), 0);
        owner.close();
    });
    assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
    assert_eq!(workload.effects.load(Ordering::SeqCst), 1);
    drop(authority);
    drained(&native);
}

#[cfg(unix)]
const TORN_CONTINUATION_BYTES: &[u8] = &[0x19, 0x72, 0xa4];

#[cfg(unix)]
fn append_incomplete_tail(file: &JournalFile) -> u64 {
    use std::io::Write;
    let committed_bytes = std::fs::metadata(&file.path).unwrap().len();
    let mut append = std::fs::OpenOptions::new().append(true).open(&file.path).unwrap();
    append.write_all(TORN_CONTINUATION_BYTES).unwrap();
    append.sync_all().unwrap();
    committed_bytes
}

#[cfg(unix)]
fn replacement_file(file: &JournalFile) -> (PathBuf, File) {
    let path = file.path.with_file_name("continuation-recovery");
    let replacement = std::fs::OpenOptions::new()
        .read(true).write(true).create_new(true).open(&path).unwrap();
    (path, replacement)
}

#[cfg(unix)]
fn publish_replacement(replacement: &std::path::Path, authoritative: &std::path::Path) -> io::Result<()> {
    std::fs::rename(replacement, authoritative)?;
    File::open(authoritative.parent().unwrap())?.sync_all()
}

#[test]
#[cfg(unix)]
fn authenticated_tail_recovery_retains_claims_through_cancelled_or_dropped_publication_waits() {
    for workers in [1, 2] {
        for abandon_waiter in [false, true] {
            let (file, authority) = JournalFile::create(FencedContinuationLimits {
                max_claims: 3,
                ..limits()
            });
            let completed = Arc::new(Workload::default());
            let (uncertain, _release) = Workload::parked();
            let subsequent = Arc::new(Workload::default());
            let native = runtime(workers, true);
            let (source, digest) = run(&native, async {
                let cx = Cx::current().unwrap();
                let owner = membership(&cx, MembershipKind::Alive);
                assert_committed(&execute(
                    prepare(Arc::clone(&completed), 19, 42), &authority, &owner, &cx,
                ).await);
                owner.close();
                abandoned_attempt(&authority, &uncertain, &cx, 20).await
            });
            drop(authority);
            let committed_bytes = append_incomplete_tail(&file);
            let authority = file.reopen().unwrap();
            assert_eq!(authority.journal_status(), Some(DurableRemoteJournalStatus::ReadOnlyTail));
            let (replacement_path, replacement) = replacement_file(&file);
            let publish_path = file.path.clone();
            let gate = Arc::new(WorkerGate::default());
            let _release_on_unwind = ReleaseWorker(Arc::clone(&gate));
            let publication_gate = Arc::clone(&gate);
            let publications = Arc::new(AtomicUsize::new(0));
            let published = Arc::clone(&publications);
            run(&native, async {
                let cx = Cx::current().unwrap();
                assert!(matches!(
                    authority.reconcile(&cx, source, digest, |_| async {
                        panic!("read-only storage cannot consult the resolver")
                    }).await,
                    Err(FencedContinuationError::Durable(DurableRemoteError::NotWritable(
                        DurableRemoteJournalStatus::ReadOnlyTail,
                    )))
                ));
                let region = cx.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
                let mut recovery = Box::pin(authority.recover_tail(region.cx(), replacement, move || {
                    publication_gate.block();
                    publish_replacement(&replacement_path, &publish_path)?;
                    published.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }));
                let mut entered = Box::pin(gate.entered());
                poll_fn(|task| {
                    assert!(recovery.as_mut().poll(task).is_pending());
                    entered.as_mut().poll(task)
                }).await;
                assert!(authority.in_flight());
                assert_eq!(authority.journal_status(), None);
                assert!(matches!(
                    file.reopen(),
                    Err(FencedContinuationError::Durable(DurableRemoteError::Locked))
                ));
                assert!(matches!(
                    authority.reconcile(&cx, source, digest, |_| async {
                        panic!("publication owns every invocation slot")
                    }).await,
                    Err(FencedContinuationError::Durable(DurableRemoteError::Busy))
                ));
                if abandon_waiter {
                    drop(recovery);
                    let mut closing = Box::pin(region.close());
                    poll_fn(|task| {
                        assert!(closing.as_mut().poll(task).is_pending());
                        Poll::Ready(())
                    }).await;
                    assert!(authority.in_flight());
                    assert_eq!(publications.load(Ordering::SeqCst), 0);
                    gate.release();
                    closing.await.unwrap();
                } else {
                    region.cancel(CancelReason::user("late continuation recovery cancellation")).unwrap();
                    gate.release();
                    let report = recovery.await.unwrap();
                    assert_eq!(report.source_bytes, committed_bytes + TORN_CONTINUATION_BYTES.len() as u64);
                    assert_eq!(report.committed_bytes, committed_bytes);
                    assert_eq!(report.discarded_tail_bytes, TORN_CONTINUATION_BYTES.len() as u64);
                    assert_eq!(report.records, 3);
                    assert_eq!(report.retained_entries, 2);
                    region.close().await.unwrap();
                }
                assert_eq!(publications.load(Ordering::SeqCst), 1);
                assert!(!authority.in_flight());
                assert_eq!(authority.journal_status(), Some(DurableRemoteJournalStatus::Writable));
                assert_eq!(authority.pending_page(None, 8).unwrap().entries.len(), 1);
                let owner = membership(&cx, MembershipKind::Alive);
                assert_in_doubt(&execute(
                    prepare(Arc::clone(&uncertain), 20, 42), &authority, &owner, &cx,
                ).await);
                let replay = execute(
                    prepare(Arc::clone(&completed), 19, 42), &authority, &owner, &cx,
                ).await;
                assert_committed(&replay);
                assert!(replay.is_replay());
                assert_eq!(authority.reconcile(&cx, source, digest, |_| async {
                    Some(FencedContinuationCompletion::NotCommitted)
                }).await.unwrap().completion, FencedContinuationCompletion::NotCommitted);
                assert_committed(&execute(
                    prepare(Arc::clone(&subsequent), 21, 42), &authority, &owner, &cx,
                ).await);
                let excess = execute(
                    prepare(Arc::clone(&subsequent), 22, 42), &authority, &owner, &cx,
                ).await;
                assert!(matches!(
                    excess.receipt,
                    Err(FencedContinuationError::Durable(DurableRemoteError::Limit))
                ));
                assert!(excess.attempt.is_none());
                assert_eq!(owner.live_leases(), 0);
                owner.close();
            });
            drop(authority);
            let authority = file.reopen().unwrap();
            assert_eq!(authority.journal_status(), Some(DurableRemoteJournalStatus::Writable));
            assert!(authority.pending_page(None, 8).unwrap().entries.is_empty());
            run(&native, async {
                let cx = Cx::current().unwrap();
                for (sequence, expected) in [
                    (19, FencedContinuationCompletion::Committed),
                    (20, FencedContinuationCompletion::NotCommitted),
                    (21, FencedContinuationCompletion::Committed),
                ] {
                    let prepared = prepare(Arc::clone(&completed), sequence, 42);
                    let receipt = authority.reconcile(
                        &cx, prepared.source(), prepared.state_digest(), |_| async {
                            panic!("replacement and reopen must retain every terminal")
                        },
                    ).await.unwrap();
                    assert_eq!(receipt.completion, expected);
                }
            });
            for workload in [&completed, &uncertain, &subsequent] {
                assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
                assert_eq!(workload.effects.load(Ordering::SeqCst), 1);
            }
            drop(authority);
            drained(&native);
        }
    }
}

#[test]
#[cfg(unix)]
fn failed_or_panicking_tail_publication_requires_reopen_and_preserves_uncertainty() {
    for panic_in_publish in [false, true] {
        let (file, authority) = JournalFile::create(limits());
        let (workload, _release) = Workload::parked();
        let native = runtime(1, true);
        run(&native, async {
            abandoned_attempt(&authority, &workload, &Cx::current().unwrap(), 19).await;
        });
        drop(authority);
        let committed_bytes = append_incomplete_tail(&file);
        let source_bytes = committed_bytes + TORN_CONTINUATION_BYTES.len() as u64;
        let authority = file.reopen().unwrap();
        let (_replacement_path, replacement) = replacement_file(&file);
        let publications = Arc::new(AtomicUsize::new(0));
        let published = Arc::clone(&publications);
        run(&native, async {
            let cx = Cx::current().unwrap();
            let result = authority.recover_tail(&cx, replacement, move || {
                published.fetch_add(1, Ordering::SeqCst);
                assert!(!panic_in_publish, "publication callback failed");
                Err(io::Error::other("publication refused before rename"))
            }).await;
            match result {
                Err(FencedContinuationError::Durable(DurableRemoteError::Unavailable))
                    if panic_in_publish => {}
                Err(FencedContinuationError::Durable(DurableRemoteError::Io(_)))
                    if !panic_in_publish => {}
                other => panic!("expected exact publication failure: {other:?}"),
            }
            assert_eq!(publications.load(Ordering::SeqCst), 1);
            assert_eq!(authority.journal_status(), Some(DurableRemoteJournalStatus::Poisoned));
            assert!(!authority.in_flight());
            assert_eq!(std::fs::metadata(&file.path).unwrap().len(), source_bytes);
        });
        drop(authority);
        let authority = file.reopen().unwrap();
        assert_eq!(authority.journal_status(), Some(DurableRemoteJournalStatus::ReadOnlyTail));
        assert_eq!(authority.pending_page(None, 8).unwrap().entries.len(), 1);
        run(&native, async {
            let cx = Cx::current().unwrap();
            let owner = membership(&cx, MembershipKind::Alive);
            assert_in_doubt(&execute(
                prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
            ).await);
            assert_eq!(owner.live_leases(), 0);
            owner.close();
        });
        assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
        assert_eq!(workload.effects.load(Ordering::SeqCst), 1);
        drop(authority);
        drained(&native);
    }
}

#[test]
fn caller_cancellation_fences_a_queued_reconciliation_write_and_waits_for_retirement() {
    for workers in [1, 2] {
        let (file, authority) = JournalFile::create(limits());
        let (workload, _release) = Workload::parked();
        let native = runtime(workers, true);
        let pool = native.blocking_handle().unwrap();
        let gate = Arc::new(WorkerGate::default());
        let _release_on_unwind = ReleaseWorker(Arc::clone(&gate));
        run(&native, async {
            let cx = Cx::current().unwrap();
            let (source, digest) = abandoned_attempt(&authority, &workload, &cx, 19).await;
            let pending_bytes = std::fs::metadata(&file.path).unwrap().len();
            let recovering = authority.clone();
            let resolver_gate = Arc::clone(&gate);
            let resolver_pool = pool.clone();
            let blocker = Arc::new(Mutex::new(None));
            let blocker_slot = Arc::clone(&blocker);
            let (cancel_observed, mut cancel_observed_rx) = oneshot::channel();
            let mut task = cx.spawn(move |body| async move {
                let mut recovery = Box::pin(recovering.reconcile(
                    &body, source, digest, move |_| async move {
                        let worker_gate = Arc::clone(&resolver_gate);
                        *blocker_slot.lock() = Some(resolver_pool.spawn(move || worker_gate.block()));
                        resolver_gate.entered().await;
                        Some(FencedContinuationCompletion::NotCommitted)
                    },
                ));
                let mut observed = Some(cancel_observed);
                poll_fn(|task| {
                    let result = recovery.as_mut().poll(task);
                    let acknowledged = body.inner.read().cancel_acknowledged;
                    // The whole recovery poll has returned Pending AFTER
                    // acknowledging caller cancellation. Its queued claim gate
                    // is now closed, and its second join is draining the worker.
                    if result.is_pending()
                        && acknowledged
                        && let Some(observed) = observed.take()
                    {
                        observed.send_blocking(()).unwrap();
                    }
                    result
                }).await
            }).unwrap();
            poll_fn(|task| {
                if gate.entered.load(Ordering::Acquire) && pool.pending_count() == 1 {
                    Poll::Ready(())
                } else {
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
            }).await;
            assert_eq!(std::fs::metadata(&file.path).unwrap().len(), pending_bytes);
            assert!(authority.in_flight());
            task.abort_with_reason(CancelReason::user("cancel queued continuation terminal write"));
            cancel_observed_rx.recv(&cx).await.unwrap();
            let mut joining = Box::pin(task.join(&cx));
            poll_fn(|task| {
                assert!(joining.as_mut().poll(task).is_pending());
                Poll::Ready(())
            }).await;
            assert!(authority.in_flight());
            assert!(matches!(
                file.reopen(),
                Err(FencedContinuationError::Durable(DurableRemoteError::Locked))
            ));
            assert_eq!(std::fs::metadata(&file.path).unwrap().len(), pending_bytes);
            gate.release();
            assert!(blocker.lock().take().unwrap().wait_timeout(Duration::from_secs(5)));
            assert!(matches!(
                joining.await.unwrap(),
                Err(FencedContinuationError::Durable(DurableRemoteError::Unavailable))
            ));
            assert!(!authority.in_flight());
            assert_eq!(std::fs::metadata(&file.path).unwrap().len(), pending_bytes);
            assert_eq!(authority.pending_page(None, 8).unwrap().entries.len(), 1);
            let owner = membership(&cx, MembershipKind::Alive);
            assert_in_doubt(&execute(
                prepare(Arc::clone(&workload), 19, 42), &authority, &owner, &cx,
            ).await);
            assert_eq!(authority.reconcile(&cx, source, digest, |_| async {
                Some(FencedContinuationCompletion::NotCommitted)
            }).await.unwrap().completion, FencedContinuationCompletion::NotCommitted);
            assert_eq!(owner.live_leases(), 0);
            owner.close();
        });
        drop(authority);
        let authority = file.reopen().unwrap();
        assert!(authority.pending_page(None, 8).unwrap().entries.is_empty());
        assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
        assert_eq!(workload.effects.load(Ordering::SeqCst), 1);
        drop(authority);
        drop(pool);
        drained(&native);
    }
}

#[test]
#[cfg(unix)]
fn caller_cancellation_of_queued_tail_recovery_leaves_both_files_unchanged() {
    for workers in [1, 2] {
        let (file, authority) = JournalFile::create(limits());
        let (workload, _release) = Workload::parked();
        let native = runtime(workers, true);
        run(&native, async {
            let cx = Cx::current().unwrap();
            abandoned_attempt(&authority, &workload, &cx, 19).await;
        });
        drop(authority);
        append_incomplete_tail(&file);
        let original = std::fs::read(&file.path).unwrap();
        let authority = file.reopen().unwrap();
        let (replacement_path, replacement) = replacement_file(&file);
        let pool = native.blocking_handle().unwrap();
        let gate = Arc::new(WorkerGate::default());
        let _release_on_unwind = ReleaseWorker(Arc::clone(&gate));
        let blocking_gate = Arc::clone(&gate);
        let blocker = pool.spawn(move || blocking_gate.block());
        run(&native, async {
            let cx = Cx::current().unwrap();
            gate.entered().await;
            let recovering = authority.clone();
            let (cancel_observed, mut cancel_observed_rx) = oneshot::channel();
            let mut task = cx.spawn(move |body| async move {
                let mut recovery = Box::pin(recovering.recover_tail(&body, replacement, || {
                    panic!("a queued cancelled recovery cannot publish")
                }));
                let mut observed = Some(cancel_observed);
                poll_fn(|task| {
                    let result = recovery.as_mut().poll(task);
                    let acknowledged = body.inner.read().cancel_acknowledged;
                    if result.is_pending()
                        && acknowledged
                        && let Some(observed) = observed.take()
                    {
                        observed.send_blocking(()).unwrap();
                    }
                    result
                }).await
            }).unwrap();
            poll_fn(|task| {
                if pool.pending_count() == 1 {
                    Poll::Ready(())
                } else {
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
            }).await;
            task.abort_with_reason(CancelReason::user("cancel queued continuation journal recovery"));
            cancel_observed_rx.recv(&cx).await.unwrap();
            let mut joining = Box::pin(task.join(&cx));
            poll_fn(|task| {
                assert!(joining.as_mut().poll(task).is_pending());
                Poll::Ready(())
            }).await;
            assert!(authority.in_flight());
            assert_eq!(std::fs::read(&file.path).unwrap(), original);
            assert_eq!(std::fs::metadata(&replacement_path).unwrap().len(), 0);
            gate.release();
            assert!(matches!(
                joining.await.unwrap(),
                Err(FencedContinuationError::Durable(DurableRemoteError::Unavailable))
            ));
            assert!(!authority.in_flight());
            assert_eq!(authority.journal_status(), Some(DurableRemoteJournalStatus::ReadOnlyTail));
            assert_eq!(authority.pending_page(None, 8).unwrap().entries.len(), 1);
        });
        assert!(blocker.wait_timeout(Duration::from_secs(5)));
        assert_eq!(std::fs::read(&file.path).unwrap(), original);
        assert_eq!(std::fs::metadata(&replacement_path).unwrap().len(), 0);
        assert_eq!(workload.calls.load(Ordering::SeqCst), 1);
        assert_eq!(workload.effects.load(Ordering::SeqCst), 1);
        drop(authority);
        drop(pool);
        drained(&native);
    }
}
