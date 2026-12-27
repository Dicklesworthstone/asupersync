//! Public byte-charged filesystem operations on native blocking pools.
//! Gates hold execution or capture disposal; capacity assertions use retained
//! allocations and real file contents rather than the adapter's return alone.
#![cfg(all(not(target_arch = "wasm32"), feature = "full-runtime"))]

use asupersync::cx::{CapSet, ChargedScopedFsError, ChildRegionSpec, Cx, NoCaps, ScopedFsError};
use asupersync::observability::TaskInspectorConfig;
use asupersync::runtime::{
    BlockingAdmissionPolicy, BlockingSpawnErrorKind, DrainedBlockingSubmitError, JoinError,
    RootDrainOutcome, Runtime, RuntimeBuilder, SpawnError, yield_now,
};
use asupersync::types::CancelKind;
use std::future::{Future, poll_fn};
use std::io;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

const WATCHDOG: Duration = Duration::from_secs(10);
const BYTE_LIMIT: usize = 65_536;

fn bounded(test: impl FnOnce() + Send + 'static) {
    let (send, receive) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(test));
        let _ = send.send(result);
    });
    let result = receive
        .recv_timeout(Duration::from_secs(45))
        .expect("charged scoped filesystem scenario must terminate");
    worker.join().unwrap();
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

fn runtime(workers: usize) -> Runtime {
    let builder = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::new().worker_threads(workers)
    };
    builder
        .blocking_threads(1, 1)
        .blocking_admission_policy(BlockingAdmissionPolicy::BoundedBytes {
            max_queued: NonZeroUsize::new(2).unwrap(),
            max_live_bytes: NonZeroUsize::new(BYTE_LIMIT).unwrap(),
        })
        .build()
        .unwrap()
}

fn drained(runtime: &Runtime) {
    let report = runtime.shutdown_drained(WATCHDOG);
    assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
    assert_eq!(report.live_tasks, 0);
    assert_eq!(report.pending_spawns, 0);
    assert_eq!(report.pending_obligations, 0);
}

#[test]
fn charged_file_operations_work_where_uncharged_scoped_io_is_refused() {
    bounded(|| {
        for workers in [1, 2] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("charged-write");
            let refused = directory.path().join("uncharged-write");
            let runtime = runtime(workers);
            let pool = runtime.blocking_handle().unwrap();
            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let fs = cx.scoped_fs();
                assert!(matches!(
                    fs.write(refused.clone(), b"must not run".to_vec()).await,
                    Err(ScopedFsError::Join(JoinError::Cancelled(_)))
                ));
                assert!(!refused.exists(), "uncharged entry is a failing control");

                fs.write_charged(path.clone(), b"charged file bytes\n".to_vec())
                    .await
                    .unwrap();
                assert_eq!(std::fs::read(&path).unwrap(), b"charged file bytes\n");
                let expected_region = cx.region_id();
                let target = path.clone();
                let read = fs
                    .run_io_charged(target.capacity(), move |child| {
                        assert_eq!(child.region_id(), expected_region);
                        assert_eq!(Cx::current().unwrap().task_id(), child.task_id());
                        std::fs::read(target)
                    })
                    .await
                    .unwrap();
                assert_eq!(read, b"charged file bytes\n");

                let missing = directory.path().join("missing");
                assert!(matches!(
                    fs.run_io_charged(missing.capacity(), move |_| std::fs::read(missing))
                        .await,
                    Err(ChargedScopedFsError::Fs(ScopedFsError::Io(error)))
                        if error.kind() == io::ErrorKind::NotFound
                ));
                assert_eq!(pool.charged_bytes(), 0);
                assert_eq!(pool.quarantined_bytes(), 0);
            });
            drained(&runtime);
        }
    });
}

#[test]
fn queued_write_charges_retained_path_and_buffer_capacity_until_retirement() {
    bounded(|| {
        for workers in [1, 2] {
            let directory = tempfile::tempdir().unwrap();
            let mut path = directory.path().join("queued-write");
            path.reserve(4096);
            let mut bytes = Vec::with_capacity(8192);
            bytes.extend_from_slice(b"short contents");
            let expected_charge = path.capacity() + bytes.capacity();
            assert!(expected_charge > path.as_os_str().len() + bytes.len());
            let observation = path.clone();
            let runtime = runtime(workers);
            let pool = runtime.blocking_handle().unwrap();
            let (occupied, wait_occupied) = mpsc::channel();
            let (release_pool, pool_gate) = mpsc::channel();
            let occupying = pool
                .try_spawn_charged(
                    move || {
                        occupied.send(()).unwrap();
                        pool_gate.recv_timeout(WATCHDOG).unwrap();
                    },
                    0,
                )
                .unwrap();
            wait_occupied.recv_timeout(WATCHDOG).unwrap();

            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let fs = cx.scoped_fs();
                let mut work = Box::pin(fs.write_charged(path, bytes));
                poll_fn(|task| {
                    assert!(work.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                let deadline = Instant::now() + WATCHDOG;
                while pool.pending_count() != 1 {
                    assert!(Instant::now() < deadline, "write reaches the held pool queue");
                    yield_now().await;
                }
                assert_eq!(pool.charged_declared_bytes(), expected_charge);
                assert!(pool.charged_storage_bytes() > 0);
                assert!(!observation.exists());
                drop(work);
            });

            let report = runtime.shutdown_drained(Duration::from_millis(5));
            assert_eq!(report.outcome, RootDrainOutcome::TimedOut, "{report:?}");
            assert!(report.live_tasks > 0);
            assert_eq!(pool.charged_declared_bytes(), expected_charge);
            assert!(!observation.exists());
            release_pool.send(()).unwrap();
            drained(&runtime);
            assert!(occupying.wait_timeout(WATCHDOG));
            assert!(!observation.exists(), "abandoned queued write must never execute");
            assert_eq!(pool.charged_bytes(), 0);
            assert_eq!(pool.quarantined_bytes(), 0);
        }
    });
}

#[test]
fn cancelling_byte_saturated_admission_keeps_the_region_owned_until_disposal() {
    bounded(|| {
        for workers in [1, 2] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("cancelled-before-admission");
            let runtime = runtime(workers);
            let pool = runtime.blocking_handle().unwrap();
            let (occupied, wait_occupied) = mpsc::channel();
            let (release_pool, pool_gate) = mpsc::channel();
            let occupying_bytes = vec![0_u8; 50_000];
            let occupying = pool
                .try_spawn_charged(
                    move || {
                        occupied.send(()).unwrap();
                        pool_gate.recv_timeout(WATCHDOG).unwrap();
                        drop(occupying_bytes);
                    },
                    50_000,
                )
                .unwrap();
            wait_occupied.recv_timeout(WATCHDOG).unwrap();
            let initial_charge = pool.charged_bytes();

            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let region = cx
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                let caller = region.cx();
                let fs = caller.scoped_fs();
                let mut work = Box::pin(fs.write_charged(path.clone(), vec![7; 20_000]));
                poll_fn(|task| {
                    assert!(work.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                let inspector = runtime.task_inspector(TaskInspectorConfig::default());
                let deadline = Instant::now() + WATCHDOG;
                while !inspector
                    .by_region(region.region_id())
                    .iter()
                    .any(|task| task.poll_count > 0)
                {
                    assert!(Instant::now() < deadline, "controller reaches byte admission");
                    yield_now().await;
                }
                assert_eq!(pool.pending_count(), 0, "queue has room; bytes do not");
                assert_eq!(pool.charged_bytes(), initial_charge);
                caller.cancel_with(CancelKind::User, Some("cancel filesystem admission"));
                assert!(matches!(
                    work.await,
                    Err(ChargedScopedFsError::Admission(DrainedBlockingSubmitError::Task(
                        JoinError::Cancelled(_)
                    )))
                ));
                assert!(!path.exists());

                let mut closing = Box::pin(region.close());
                poll_fn(|task| {
                    assert!(closing.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                assert_eq!(pool.charged_bytes(), initial_charge);
                release_pool.send(()).unwrap();
                closing.await.unwrap();
                assert!(!path.exists(), "cancelled admission never executes the write");
                assert_eq!(pool.charged_bytes(), 0);
                assert_eq!(pool.quarantined_bytes(), 0);
            });
            assert!(occupying.wait_timeout(WATCHDOG));
            drained(&runtime);
        }
    });
}

#[test]
fn write_charged_refuses_oversized_retained_capacity_without_touching_paths() {
    bounded(|| {
        let directory = tempfile::tempdir().unwrap();
        let runtime = runtime(1);
        let pool = runtime.blocking_handle().unwrap();
        runtime.block_on(async {
            let fs = Cx::current().unwrap().scoped_fs();
            let buffer_target = directory.path().join("oversized-buffer");
            let mut bytes = Vec::with_capacity(BYTE_LIMIT * 2);
            bytes.push(1);
            assert!(matches!(
                fs.write_charged(buffer_target.clone(), bytes).await,
                Err(ChargedScopedFsError::Admission(DrainedBlockingSubmitError::Admission(
                    BlockingSpawnErrorKind::ChargeTooLarge
                )))
            ));
            assert!(!buffer_target.exists());

            let mut path_target = directory.path().join("oversized-path");
            path_target.reserve(BYTE_LIMIT * 2);
            let observation = path_target.clone();
            assert!(matches!(
                fs.write_charged(path_target, vec![1]).await,
                Err(ChargedScopedFsError::Admission(DrainedBlockingSubmitError::Admission(
                    BlockingSpawnErrorKind::ChargeTooLarge
                )))
            ));
            assert!(!observation.exists());
            assert_eq!(pool.charged_bytes(), 0);
            assert_eq!(pool.quarantined_bytes(), 0);
        });
        drained(&runtime);
    });
}

#[test]
fn charged_filesystem_never_falls_back_after_pool_refusal() {
    bounded(|| {
        let directory = tempfile::tempdir().unwrap();
        let forbidden = directory.path().join("forbidden");
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(1, 1)
            .blocking_admission_policy(BlockingAdmissionPolicy::Forbidden)
            .build()
            .unwrap();
        runtime.block_on(async {
            let result = Cx::current()
                .unwrap()
                .scoped_fs()
                .write_charged(forbidden.clone(), vec![1])
                .await;
            assert!(matches!(
                result,
                Err(ChargedScopedFsError::Admission(DrainedBlockingSubmitError::Admission(
                    BlockingSpawnErrorKind::Forbidden
                )))
            ));
            assert!(!forbidden.exists());
        });
        drained(&runtime);

        let unavailable = directory.path().join("missing-pool");
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .build()
            .unwrap();
        runtime.block_on(async {
            let result = Cx::current()
                .unwrap()
                .scoped_fs()
                .write_charged(unavailable.clone(), vec![1])
                .await;
            assert!(matches!(
                result,
                Err(ChargedScopedFsError::Admission(DrainedBlockingSubmitError::Spawn(
                    SpawnError::RuntimeUnavailable
                )))
            ));
            assert!(!unavailable.exists());
        });
        drained(&runtime);
    });
}

#[test]
fn charged_filesystem_honors_erased_capabilities_and_prior_cancellation() {
    bounded(|| {
        let directory = tempfile::tempdir().unwrap();
        let runtime = runtime(2);
        let pool = runtime.blocking_handle().unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let denied_io = {
                let _restricted = cx.restrict::<NoCaps>().set_current_restricted();
                Cx::current().unwrap()
            };
            let io_target = directory.path().join("no-io-authority");
            assert!(matches!(
                denied_io
                    .scoped_fs()
                    .write_charged(io_target.clone(), vec![1])
                    .await,
                Err(ChargedScopedFsError::Fs(ScopedFsError::CapabilityDenied))
            ));
            assert!(!io_target.exists());

            let denied_spawn = {
                let _restricted = cx
                    .restrict::<CapSet<false, true, true, true, true>>()
                    .set_current_restricted();
                Cx::current().unwrap()
            };
            let spawn_target = directory.path().join("no-spawn-authority");
            assert!(matches!(
                denied_spawn
                    .scoped_fs()
                    .write_charged(spawn_target.clone(), vec![1])
                    .await,
                Err(ChargedScopedFsError::Admission(DrainedBlockingSubmitError::Spawn(
                    SpawnError::RuntimeUnavailable
                )))
            ));
            assert!(!spawn_target.exists());

            let region = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let caller = region.cx();
            caller.cancel_with(CancelKind::User, Some("before charged dispatch"));
            let cancelled_target = directory.path().join("already-cancelled");
            assert!(matches!(
                caller
                    .scoped_fs()
                    .write_charged(cancelled_target.clone(), vec![1])
                    .await,
                Err(ChargedScopedFsError::Fs(ScopedFsError::Checkpoint(_)))
            ));
            assert!(!cancelled_target.exists());
            region.close().await.unwrap();
            assert_eq!(pool.charged_bytes(), 0);
        });
        drained(&runtime);
    });
}

fn pump_until(runtime: &Runtime, mut finished: impl FnMut() -> bool) {
    let deadline = Instant::now() + WATCHDOG;
    while !finished() {
        assert!(Instant::now() < deadline, "bounded host turns make progress");
        let report = runtime.pump(8).expect("caller-driven host turn");
        assert!(report.steps <= 8);
        std::thread::yield_now();
    }
}

fn pump_receive<T>(runtime: &Runtime, receiver: &mpsc::Receiver<T>) -> T {
    let mut received = None;
    pump_until(runtime, || match receiver.try_recv() {
        Ok(value) => {
            received = Some(value);
            true
        }
        Err(mpsc::TryRecvError::Empty) => false,
        Err(mpsc::TryRecvError::Disconnected) => panic!("worker dropped its observation"),
    });
    received.unwrap()
}

struct CaptureGate {
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
    retired: Arc<AtomicUsize>,
}

impl Drop for CaptureGate {
    fn drop(&mut self) {
        self.entered.send(()).unwrap();
        self.release.recv_timeout(WATCHDOG).unwrap();
        self.retired.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn host_root_drain_keeps_charged_io_owned_through_capture_retirement() {
    bounded(|| {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("host-drained-write");
        let target = path.clone();
        let mut bytes = Vec::with_capacity(4096);
        bytes.extend_from_slice(b"file effect survives cancellation");
        let expected = bytes.clone();
        let declared = target.capacity() + bytes.capacity();
        let runtime = RuntimeBuilder::caller_driven()
            .blocking_threads(1, 1)
            .blocking_admission_policy(BlockingAdmissionPolicy::BoundedBytes {
                max_queued: NonZeroUsize::new(2).unwrap(),
                max_live_bytes: NonZeroUsize::new(BYTE_LIMIT).unwrap(),
            })
            .build()
            .unwrap();
        let pool = runtime.blocking_handle().unwrap();
        let retired = Arc::new(AtomicUsize::new(0));
        let returned = Arc::new(AtomicUsize::new(0));
        let polls = Arc::new(AtomicUsize::new(0));
        let (started, wait_started) = mpsc::channel();
        let (release_io, io_gate) = mpsc::channel();
        let (entered, wait_entered) = mpsc::channel();
        let (release_drop, drop_gate) = mpsc::channel();
        let (owner_wake, wait_owner_wake) = mpsc::channel();
        let capture = CaptureGate {
            entered,
            release: drop_gate,
            retired: Arc::clone(&retired),
        };
        let task_returned = Arc::clone(&returned);
        let task_polls = Arc::clone(&polls);
        let task = runtime.handle().spawn(async move {
            let fs = Cx::current().unwrap().scoped_fs();
            let mut work = Box::pin(fs.run_io_charged(declared, move |child| {
                let _capture = capture;
                started.send(child.clone()).unwrap();
                io_gate.recv_timeout(WATCHDOG).unwrap();
                assert_eq!(child.cancel_reason().unwrap().kind, CancelKind::Shutdown);
                std::fs::write(target, &bytes)?;
                Ok(bytes.len())
            }));
            let mut owner_wake = Some(owner_wake);
            let result = poll_fn(|poll_cx| {
                let result = work.as_mut().poll(poll_cx);
                task_polls.fetch_add(1, Ordering::SeqCst);
                if let Some(sender) = owner_wake.take() {
                    sender.send(poll_cx.waker().clone()).unwrap();
                }
                result
            })
            .await;
            task_returned.fetch_add(1, Ordering::SeqCst);
            result
        });

        let worker = pump_receive(&runtime, &wait_started);
        // The operation has started, so its admission receipt is available.
        // Force and observe one more caller poll before requesting shutdown:
        // this exercises the admitted retirement phase, not interrupted admission.
        let before = polls.load(Ordering::SeqCst);
        wait_owner_wake.try_recv().unwrap().wake();
        pump_until(&runtime, || polls.load(Ordering::SeqCst) > before);
        assert_eq!(pool.charged_declared_bytes(), declared);
        assert_eq!(returned.load(Ordering::SeqCst), 0);
        runtime.request_root_drain().unwrap();
        assert!(!runtime.root_drain_progress().is_quiescent());
        pump_until(&runtime, || worker.is_cancel_requested());
        assert!(!task.is_finished());
        assert_eq!(pool.charged_declared_bytes(), declared);

        release_io.send(()).unwrap();
        pump_receive(&runtime, &wait_entered);
        assert_eq!(std::fs::read(&path).unwrap(), expected);
        assert_eq!(retired.load(Ordering::SeqCst), 0);
        assert_eq!(returned.load(Ordering::SeqCst), 0);
        let progress = runtime.root_drain_progress();
        assert!(!progress.is_quiescent(), "{progress:?}");
        assert!(progress.live_tasks > 0);
        assert_eq!(pool.charged_declared_bytes(), declared);
        assert!(!task.is_finished());

        release_drop.send(()).unwrap();
        pump_until(&runtime, || {
            runtime.root_drain_progress().is_quiescent() && task.is_finished()
        });
        assert_eq!(retired.load(Ordering::SeqCst), 1);
        assert_eq!(returned.load(Ordering::SeqCst), 1);
        assert_eq!(pool.charged_bytes(), 0);
        assert_eq!(pool.quarantined_bytes(), 0);
        let mut task = std::pin::pin!(task);
        let mut poll_cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            task.as_mut().poll(&mut poll_cx),
            Poll::Ready(Ok(written)) if written == expected.len()
        ));
        assert_eq!(std::fs::read(&path).unwrap(), expected);
    });
}
