//! Cancellation of the ordinary blocking wrapper releases its join while the
//! pool owns a running closure. Gates establish running and queued states.
//! The drained-blocking suite separately enforces actual closure retirement.
#![cfg(not(target_arch = "wasm32"))]

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::cx::ChildRegionSpec;
use asupersync::runtime::{JoinError, RootDrainOutcome, Runtime, RuntimeBuilder, yield_now};
use asupersync::types::CancelReason;
use std::future::{Future, poll_fn};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::Poll;
use std::time::{Duration, Instant};

struct DropCount(Arc<AtomicUsize>);

impl Drop for DropCount {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn runtime(workers: usize) -> Runtime {
    let builder = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::new().worker_threads(workers)
    };
    builder.blocking_threads(1, 1).build().unwrap()
}

fn bounded(test: impl FnOnce() + Send + 'static) {
    let (send, receive) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(test));
        let _ = send.send(result);
    });
    let result = receive
        .recv_timeout(Duration::from_secs(45))
        .expect("soft blocking cancellation must finish");
    worker.join().unwrap();
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

#[test]
fn region_cancellation_releases_ordinary_join_before_running_closure_finishes() {
    bounded(|| {
        for workers in [1, 2] {
            for targeted in [false, true] {
                let runtime = runtime(workers);
                runtime.block_on(async {
                    let root = Cx::current().unwrap();
                    let region = root
                        .open_child_region(ChildRegionSpec::inherit())
                        .await
                        .unwrap();
                    let expected_region = region.region_id();
                    let (started, mut start) = oneshot::channel();
                    let (release, wait_release) = mpsc::channel();
                    let occupied = Arc::new(AtomicBool::new(false));
                    let result_drops = Arc::new(AtomicUsize::new(0));
                    let capture_drops = Arc::new(AtomicUsize::new(0));
                    let running = Arc::clone(&occupied);
                    let returned = Arc::clone(&result_drops);
                    let capture = DropCount(Arc::clone(&capture_drops));
                    let work = move |child: Cx| {
                        let _capture = capture;
                        assert_eq!(child.region_id(), expected_region);
                        running.store(true, Ordering::Release);
                        started.send_blocking(child.clone()).unwrap();
                        // Dropping release during a failed assertion also frees
                        // the worker, so failure cannot strand runtime teardown.
                        let _ = wait_release.recv();
                        assert!(child.is_cancel_requested());
                        running.store(false, Ordering::Release);
                        DropCount(returned)
                    };
                    let mut job = if targeted {
                        root.spawn_blocking_in(&region.cx().scope(), work)
                    } else {
                        region.cx().spawn_blocking(work)
                    }
                    .unwrap();
                    let actual = asupersync::time::timeout(
                        root.now(),
                        Duration::from_secs(5),
                        start.recv(&root),
                    )
                    .await
                    .expect("closure has started")
                    .unwrap();
                    let mut joining = Box::pin(job.join(region.cx()));
                    poll_fn(|task| {
                        assert!(joining.as_mut().poll(task).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    let reason = CancelReason::user("hung blocking endpoint");
                    region.cancel(reason.clone()).unwrap();
                    let result = asupersync::time::timeout(
                        root.now(),
                        Duration::from_secs(2),
                        joining,
                    )
                    .await
                    .expect("ordinary join releases before the closure returns");
                    assert!(matches!(result, Err(JoinError::Cancelled(ref r)) if r == &reason));
                    assert!(job.is_finished());
                    assert_eq!(actual.cancel_reason(), Some(reason));
                    assert!(occupied.load(Ordering::Acquire));
                    assert_eq!(capture_drops.load(Ordering::SeqCst), 0);
                    assert_eq!(result_drops.load(Ordering::SeqCst), 0);
                    asupersync::time::timeout(root.now(), Duration::from_secs(2), region.close())
                        .await
                        .expect("soft wrapper retirement releases its region")
                        .unwrap();
                    assert!(occupied.load(Ordering::Acquire));

                    release.send(()).unwrap();
                    let mut recovered = root.spawn_blocking(|_| 73_u8).unwrap();
                    assert_eq!(
                        asupersync::time::timeout(
                            root.now(),
                            Duration::from_secs(5),
                            recovered.join(&root),
                        )
                        .await
                        .expect("pool recovers after the endpoint releases")
                        .unwrap(),
                        73
                    );
                    assert!(!occupied.load(Ordering::Acquire));
                    assert_eq!(capture_drops.load(Ordering::SeqCst), 1);
                    assert_eq!(result_drops.load(Ordering::SeqCst), 1);
                });
                assert_eq!(
                    runtime.shutdown_drained(Duration::from_secs(5)).outcome,
                    RootDrainOutcome::Quiescent
                );
            }
        }
    });
}

#[test]
fn cancelling_queued_soft_blocking_work_releases_join_and_prevents_invocation() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = runtime(workers);
            let (started, start) = mpsc::channel();
            let (release, gate) = mpsc::channel();
            let occupied = runtime
                .spawn_blocking(move || {
                    started.send(()).unwrap();
                    let _ = gate.recv();
                })
                .unwrap();
            start.recv_timeout(Duration::from_secs(5)).unwrap();
            let pool = runtime.blocking_handle().unwrap();
            runtime.block_on(async {
                let root = Cx::current().unwrap();
                let region = root
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                let calls = Arc::new(AtomicUsize::new(0));
                let capture_drops = Arc::new(AtomicUsize::new(0));
                let called = Arc::clone(&calls);
                let capture = DropCount(Arc::clone(&capture_drops));
                let mut job = region
                    .cx()
                    .spawn_blocking(move |_| {
                        called.fetch_add(1, Ordering::SeqCst);
                        drop(capture);
                        9_u8
                    })
                    .unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while pool.pending_count() == 0 {
                    assert!(Instant::now() < deadline, "job must reach the pool queue");
                    yield_now().await;
                }
                let reason = CancelReason::user("queued blocking cancellation");
                region.cancel(reason.clone()).unwrap();
                assert_eq!(
                    asupersync::time::timeout(
                        root.now(),
                        Duration::from_secs(2),
                        job.join(region.cx()),
                    )
                    .await
                    .expect("queued wrapper releases while the pool is occupied"),
                    Err(JoinError::Cancelled(reason))
                );
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                release.send(()).unwrap();
                let mut recovered = root.spawn_blocking(|_| ()).unwrap();
                asupersync::time::timeout(
                    root.now(),
                    Duration::from_secs(5),
                    recovered.join(&root),
                )
                .await
                .expect("pool processes the cancelled envelope")
                .unwrap();
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                assert_eq!(capture_drops.load(Ordering::SeqCst), 1);
                region.close().await.unwrap();
            });
            assert!(occupied.wait_timeout(Duration::from_secs(5)));
            assert_eq!(
                runtime.shutdown_drained(Duration::from_secs(5)).outcome,
                RootDrainOutcome::Quiescent
            );
        }
    });
}
