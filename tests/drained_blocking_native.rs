//! Real blocking-pool ownership through cancellation, capture destruction and
//! abandoned return-value destruction. Gates establish the queued/running/Drop
//! states before each shutdown observation; deadlines only bound failed tests.
#![cfg(not(target_arch = "wasm32"))]

use asupersync::channel::oneshot;
use asupersync::cx::{ChildRegionSpec, Cx};
use asupersync::observability::TaskInspectorConfig;
use asupersync::runtime::blocking_pool::{BlockingAdmissionPolicy, BlockingSpawnErrorKind};
use asupersync::runtime::{
    DrainedBlockingSubmitError, JoinError, RootDrainOutcome, Runtime, RuntimeBuilder, yield_now,
};
use asupersync::types::{Budget, CancelKind, CancelReason};
use std::future::{Future, poll_fn};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::Poll;
use std::time::{Duration, Instant};

fn bounded(test: impl FnOnce() + Send + 'static) {
    let (send, receive) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(test));
        let _ = send.send(result);
    });
    let result = receive
        .recv_timeout(Duration::from_secs(45))
        .expect("native drained blocking scenario must terminate");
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
    builder.blocking_threads(1, 1).build().unwrap()
}

fn drained(runtime: &Runtime) {
    let report = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
    assert_eq!(report.live_tasks, 0);
    assert_eq!(report.live_regions, 0);
    assert_eq!(report.pending_obligations, 0);
    assert_eq!(report.pending_spawns, 0);
    assert_eq!(report.queued_finalizers, 0);
    assert!(!report.has_pending_obligation_posts);
}

fn assert_owned_timeout(runtime: &Runtime) {
    let report = runtime.shutdown_drained(Duration::from_millis(20));
    assert_eq!(report.outcome, RootDrainOutcome::TimedOut, "{report:?}");
    assert!(
        report.live_tasks > 0,
        "unfinished pool work must retain a real task: {report:?}"
    );
}

#[test]
fn running_work_retains_root_and_preserves_typed_cancellation() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = runtime(workers);
            let (started, mut start) = oneshot::channel();
            let (release, wait_release) = mpsc::channel();
            let handle = runtime.handle();
            let mut task = handle
                .spawn_blocking_drained(move |cx| {
                    started.send_blocking(cx.clone()).unwrap();
                    wait_release.recv_timeout(Duration::from_secs(10)).unwrap();
                    cx.checkpoint()
                        .expect_err("root close reaches the actual blocking context");
                    Err::<usize, _>(cx.cancel_reason().unwrap().kind)
                })
                .unwrap();
            drop(handle);
            let actual_cx = runtime.block_on(async {
                let cx = Cx::current().unwrap();
                start.recv(&cx).await.unwrap()
            });
            assert_eq!(actual_cx.task_id(), task.task_id());
            let inspector = runtime.task_inspector(TaskInspectorConfig::default());
            runtime.block_on(async {
                let deadline = Instant::now() + Duration::from_secs(5);
                while inspector.inspect_task(task.task_id()).unwrap().poll_count == 0 {
                    assert!(
                        Instant::now() < deadline,
                        "controller must reach its Pending wait"
                    );
                    yield_now().await;
                }
            });
            assert_owned_timeout(&runtime);
            assert_eq!(
                actual_cx.cancel_reason().unwrap().kind,
                CancelKind::Shutdown
            );
            assert!(!task.is_finished());
            let before = inspector.inspect_task(task.task_id()).unwrap().poll_count;
            assert_owned_timeout(&runtime);
            let after = inspector.inspect_task(task.task_id()).unwrap().poll_count;
            assert!(
                after.saturating_sub(before) <= 8,
                "acknowledged cancellation must park instead of self-repolling: {before} -> {after}"
            );
            release.send(()).unwrap();
            drained(&runtime);
            assert!(task.is_finished());
            assert_eq!(
                futures_lite::future::block_on(task.join()).unwrap(),
                Err(CancelKind::Shutdown)
            );
            println!(
                "drained_blocking workers={workers} phase=running polls={before}->{after} result=typed_shutdown root=quiescent"
            );
        }
    });
}

struct ParkedDrop {
    entered: Option<mpsc::Sender<()>>,
    release: mpsc::Receiver<()>,
    dropped: Arc<AtomicUsize>,
}

impl Drop for ParkedDrop {
    fn drop(&mut self) {
        self.entered.take().unwrap().send(()).unwrap();
        self.release.recv_timeout(Duration::from_secs(10)).unwrap();
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

/// Records the name of the thread that destroys it.
struct ThreadOfDrop(Arc<std::sync::Mutex<Option<String>>>);

impl Drop for ThreadOfDrop {
    fn drop(&mut self) {
        *self.0.lock().unwrap() = Some(
            std::thread::current()
                .name()
                .unwrap_or("<unnamed>")
                .to_owned(),
        );
    }
}

fn parked_drop() -> (
    ParkedDrop,
    mpsc::Receiver<()>,
    mpsc::Sender<()>,
    Arc<AtomicUsize>,
) {
    let (entered, wait_entered) = mpsc::channel();
    let (release, wait_release) = mpsc::channel();
    let dropped = Arc::new(AtomicUsize::new(0));
    (
        ParkedDrop {
            entered: Some(entered),
            release: wait_release,
            dropped: Arc::clone(&dropped),
        },
        wait_entered,
        release,
        dropped,
    )
}

#[test]
fn queued_cancellation_waits_for_capture_destruction_even_after_handle_drop() {
    bounded(|| {
        for workers in [1, 2] {
            for abandon in [false, true] {
                let runtime = runtime(workers);
                let (occupied, wait_occupied) = mpsc::channel();
                let (release_pool, pool_gate) = mpsc::channel();
                let occupying = runtime
                    .spawn_blocking(move || {
                        occupied.send(()).unwrap();
                        pool_gate.recv_timeout(Duration::from_secs(10)).unwrap();
                    })
                    .unwrap();
                wait_occupied.recv_timeout(Duration::from_secs(5)).unwrap();
                let (capture, dropping, release_drop, dropped) = parked_drop();
                let calls = Arc::new(AtomicUsize::new(0));
                let called = Arc::clone(&calls);
                let mut task = Some(
                    runtime
                        .spawn_blocking_drained(move |_cx| {
                            called.fetch_add(1, Ordering::SeqCst);
                            drop(capture);
                            99_u8
                        })
                        .unwrap(),
                );
                let pool = runtime.blocking_handle().unwrap();
                runtime.block_on(async {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while pool.pending_count() == 0 {
                        assert!(
                            Instant::now() < deadline,
                            "second job must reach the actual pool queue"
                        );
                        yield_now().await;
                    }
                });
                assert_eq!(pool.pending_count(), 1);
                task.as_ref()
                    .unwrap()
                    .abort_with_reason(CancelReason::user("queued cancellation"));
                if abandon {
                    drop(task.take());
                }
                assert_owned_timeout(&runtime);
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                assert_eq!(dropped.load(Ordering::SeqCst), 0);
                release_pool.send(()).unwrap();
                dropping.recv_timeout(Duration::from_secs(5)).unwrap();
                // The worker destroying the skipped closure's captures still
                // counts as busy (br-asupersync-q1pr9n). An idle count would
                // keep the pool from starting a worker for new work.
                assert_eq!(
                    pool.busy_threads(),
                    1,
                    "workers={workers} abandon={abandon}"
                );
                // The controller must await our blocked capture destructor.
                assert_owned_timeout(&runtime);
                assert_eq!(dropped.load(Ordering::SeqCst), 0);
                if let Some(task) = &task {
                    assert!(!task.is_finished());
                }
                release_drop.send(()).unwrap();
                drained(&runtime);
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                assert_eq!(dropped.load(Ordering::SeqCst), 1);
                assert!(occupying.wait_timeout(Duration::from_secs(1)));
                if let Some(mut task) = task {
                    assert!(matches!(futures_lite::future::block_on(task.join()),
                        Err(JoinError::Cancelled(reason)) if reason.kind == CancelKind::Shutdown));
                }
                println!(
                    "drained_blocking workers={workers} abandon={abandon} phase=queued calls=0 capture_drops=1 root=quiescent"
                );
            }
        }
    });
}

#[test]
fn abandoned_return_value_retires_before_root_closes() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = runtime(workers);
            let (started, mut start) = oneshot::channel();
            let (release_work, work_gate) = mpsc::channel();
            let (result, dropping, release_drop, dropped) = parked_drop();
            let task = runtime
                .spawn_blocking_drained(move |_cx| {
                    started.send_blocking(()).unwrap();
                    work_gate.recv_timeout(Duration::from_secs(10)).unwrap();
                    result
                })
                .unwrap();
            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                start.recv(&cx).await.unwrap();
            });
            drop(task);
            assert_owned_timeout(&runtime);
            release_work.send(()).unwrap();
            dropping.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_owned_timeout(&runtime);
            assert_eq!(dropped.load(Ordering::SeqCst), 0);
            release_drop.send(()).unwrap();
            drained(&runtime);
            assert_eq!(dropped.load(Ordering::SeqCst), 1);
            println!(
                "drained_blocking workers={workers} phase=abandoned_result result_drops=1 root=quiescent"
            );
        }
    });
}

#[test]
fn scope_close_waits_for_targeted_work_and_join_wait_can_resume() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = runtime(workers);
            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let region = cx.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
                let expected_region = region.region_id();
                let scope = region.cx().scope();
                let (started, mut start) = oneshot::channel();
                let (release, wait_release) = mpsc::channel();
                let mut task = cx.spawn_blocking_drained_in(&scope, move |child| {
                    assert_eq!(child.region_id(), expected_region);
                    started.send_blocking(()).unwrap();
                    wait_release.recv_timeout(Duration::from_secs(10)).unwrap();
                    assert!(child.checkpoint().is_err());
                    73_u8
                }).unwrap();
                start.recv(&cx).await.unwrap();
                let mut joining = Box::pin(task.join());
                poll_fn(|poll_cx| {
                    assert!(joining.as_mut().poll(poll_cx).is_pending());
                    Poll::Ready(())
                }).await;
                drop(joining);
                let mut closing = Box::pin(region.close());
                poll_fn(|poll_cx| {
                    assert!(closing.as_mut().poll(poll_cx).is_pending());
                    Poll::Ready(())
                }).await;
                assert!(!task.is_finished());
                // Wait for the actual child cancellation envelope before the
                // synchronous closure may return; a sleeping guess is unnecessary.
                let inspector = runtime.task_inspector(TaskInspectorConfig::default());
                let deadline = Instant::now() + Duration::from_secs(5);
                while !inspector.inspect_task(task.task_id()).unwrap().is_cancelling() {
                    assert!(Instant::now() < deadline, "close must cancel the target task");
                    yield_now().await;
                }
                assert!(
                    !task.is_finished(),
                    "blocking task must remain unfinished while its closure is blocked"
                );
                poll_fn(|poll_cx| {
                    assert!(
                        closing.as_mut().poll(poll_cx).is_pending(),
                        "region.close() must remain pending while blocking task runs"
                    );
                    Poll::Ready(())
                })
                .await;
                release.send(()).unwrap();
                closing.await.unwrap();
                assert_eq!(task.join().await.unwrap(), 73);
                println!("drained_blocking workers={workers} phase=scope region={expected_region:?} result=73 close=complete");
            });
            drained(&runtime);
        }
    });
}

#[test]
fn success_panic_prestart_abort_and_missing_pool_have_exact_results() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = runtime(workers);
            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let mut success = cx.spawn_blocking_drained(|child| {
                    child.checkpoint().unwrap();
                    41_u8
                }).unwrap();
                assert_eq!(success.join().await.unwrap(), 41);
                let mut panicked = cx.spawn_blocking_drained(|_| -> u8 {
                    panic!("drained closure panic sentinel");
                }).unwrap();
                assert!(matches!(panicked.join().await,
                    Err(JoinError::Panicked(payload)) if payload.message() == "drained closure panic sentinel"));
            });
            drained(&runtime);
        }
        // The loaned current-thread worker cannot dispatch another task during
        // this root poll. Submission and abort occur before its first await.
        let runtime = runtime(1);
        let calls = Arc::new(AtomicUsize::new(0));
        let called = Arc::clone(&calls);
        let destroyed_on = Arc::new(std::sync::Mutex::new(None));
        let capture = ThreadOfDrop(Arc::clone(&destroyed_on));
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let mut task = cx
                .spawn_blocking_drained(move |_| {
                    let _capture = &capture;
                    called.fetch_add(1, Ordering::SeqCst);
                })
                .unwrap();
            task.abort();
            assert_eq!(
                calls.load(Ordering::SeqCst),
                0,
                "abort precedes first admission poll"
            );
            assert!(matches!(task.join().await,
                Err(JoinError::Cancelled(reason)) if reason.kind == CancelKind::User));
        });
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        // Captures may block when destroyed, so even a closure cancelled
        // before its first poll is destroyed on a pool worker, never on the
        // executor (br-asupersync-q1pr9n).
        let destroyed_on = destroyed_on.lock().unwrap().clone();
        assert!(
            destroyed_on
                .as_deref()
                .is_some_and(|name| name.contains("-blocking-")),
            "pre-start captures were destroyed on {destroyed_on:?}"
        );
        drained(&runtime);
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .build()
            .unwrap();
        assert!(matches!(
            runtime.spawn_blocking_drained(|_| ()),
            Err(asupersync::runtime::SpawnError::RuntimeUnavailable)
        ));
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        assert!(matches!(
            cx.spawn_blocking_drained(|_| ()),
            Err(asupersync::runtime::SpawnError::RuntimeUnavailable)
        ));
        drained(&runtime);
    });
}

#[test]
fn runtime_drop_retires_tasks_before_joining_blocking_work_they_release() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = runtime(workers);
            // A pool job waits on a sender that only an unfinished runtime task
            // owns, as a scoped Kafka consumer's lifetime job waits for its lease.
            let (release, released) = mpsc::channel::<()>();
            let (entered, blocked) = mpsc::channel();
            let job = runtime
                .spawn_blocking(move || {
                    entered.send(()).unwrap();
                    let _ = released.recv();
                })
                .unwrap();
            blocked
                .recv_timeout(Duration::from_secs(5))
                .expect("pool job is running");
            let task = runtime.handle().spawn(async move {
                let _release = release;
                std::future::pending::<()>().await;
            });
            let started = Instant::now();
            drop(runtime);
            let elapsed = started.elapsed();
            assert!(
                job.is_done(),
                "workers={workers}: the released job must finish before drop returns"
            );
            assert!(
                elapsed < Duration::from_secs(2),
                "workers={workers}: runtime drop waited {elapsed:?} on a pool job that its own tasks release"
            );
            drop(task);
            println!(
                "drained_blocking workers={workers} phase=runtime_drop elapsed_ms={}",
                elapsed.as_millis()
            );
        }
    });
}

/// A closure that polls its own Cx sees a Shutdown cancellation when the
/// runtime is dropped, so the pool does not wait it out. The handle stays
/// alive, so only the teardown can cancel. Runtime teardown cancels the task's
/// Cx before it drops the operation's wait (asupersync-67tsr5 suspected
/// otherwise; this pins the behavior).
#[test]
fn hard_teardown_cancels_a_running_drained_closure_through_its_cx() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = runtime(workers);
            let (started, mut start) = oneshot::channel();
            let (observed, ended) = mpsc::channel();
            let task = runtime
                .spawn_blocking_drained(move |cx| {
                    started.send_blocking(()).unwrap();
                    let begun = Instant::now();
                    while cx.checkpoint().is_ok() && begun.elapsed() < Duration::from_secs(20) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    let _ = observed.send(cx.cancel_reason().map(|reason| reason.kind));
                })
                .unwrap();
            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                start.recv(&cx).await.unwrap();
            });
            let dropped = Instant::now();
            drop(runtime);
            let kind = ended
                .recv_timeout(Duration::from_secs(10))
                .expect("the closure ended");
            let elapsed = dropped.elapsed();
            drop(task);
            assert_eq!(kind, Some(CancelKind::Shutdown), "workers={workers}");
            assert!(
                elapsed < Duration::from_secs(4),
                "workers={workers}: the closure saw the teardown only after {elapsed:?}"
            );
            println!(
                "drained_blocking workers={workers} phase=hard_teardown elapsed_ms={}",
                elapsed.as_millis()
            );
        }
    });
}

/// Dropping a handle whose closure already finished cancels nothing: a Cx
/// clone the closure returned stays uncancelled (asupersync-67tsr5).
#[test]
fn dropping_a_finished_handle_does_not_cancel_a_returned_cx() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = runtime(workers);
            let mut task = runtime.spawn_blocking_drained(|cx| cx).unwrap();
            let returned = runtime
                .block_on(async move {
                    let joined = task.join().await;
                    drop(task);
                    joined
                })
                .expect("the closure's Cx");
            assert!(
                !returned.is_cancel_requested(),
                "workers={workers}: {:?}",
                returned.cancel_reason()
            );
            drained(&runtime);
        }
    });
}

// asupersync-f954oj: caller release and actual blocking retirement are separate
// facts. Both the pool closure and its borrowing join are witnessed as parked
// before cancellation; no sleep is used to infer either state.
#[test]
fn cancellable_drained_join_releases_caller_but_keeps_work_and_region_owned() {
    bounded(|| {
        for workers in [1, 2] {
            for cross_thread in [false, true] {
                let runtime = runtime(workers);
                runtime.block_on(async {
                    let root = Cx::current().unwrap();
                    let region = root.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
                    let (started, mut start) = oneshot::channel();
                    let (parked, mut park) = oneshot::channel();
                    let (release, wait_release) = mpsc::channel();
                    let occupied = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let worker_occupied = Arc::clone(&occupied);
                    let mut caller = region.cx().spawn(move |caller_cx| async move {
                        let mut blocking = caller_cx.spawn_blocking_drained(move |blocking_cx| {
                            worker_occupied.store(true, Ordering::Release);
                            started.send_blocking(blocking_cx.clone()).unwrap();
                            let released = wait_release.recv_timeout(Duration::from_secs(10));
                            worker_occupied.store(false, Ordering::Release);
                            released.expect("test releases the occupied pool worker");
                            blocking_cx.checkpoint().expect_err("the closure observes cancellation");
                            91_u8
                        }).unwrap();
                        let mut waiting = Box::pin(blocking.join_cancellable(&caller_cx));
                        let mut parked = Some(parked);
                        let result = poll_fn(|task| {
                            let poll = waiting.as_mut().poll(task);
                            if poll.is_pending() && let Some(parked) = parked.take() {
                                parked.send_blocking(caller_cx.clone()).unwrap();
                            }
                            poll
                        }).await;
                        drop(waiting);
                        (result, blocking)
                    }).unwrap();
                    let (blocking_cx, caller_cx) = asupersync::time::timeout(
                        root.now(), Duration::from_secs(5), async {
                            let blocking = start.recv(&root).await.unwrap();
                            let caller = park.recv(&root).await.unwrap();
                            (blocking, caller)
                        },
                    ).await.expect("pool-running and join-pending witnesses");
                    assert!(occupied.load(Ordering::Acquire));
                    let reason = CancelReason::user("cancel drained blocking caller");
                    if cross_thread {
                        let requested = reason.clone();
                        std::thread::spawn(move || caller_cx.cancel_with_reason(requested))
                            .join().unwrap();
                    } else {
                        region.cancel(reason.clone()).unwrap();
                    }
                    let (result, mut blocking) = asupersync::time::timeout(
                        root.now(), Duration::from_secs(2), caller.join(&root),
                    ).await.expect("caller release precedes pool retirement")
                        .expect("acknowledged caller cancellation preserves its returned handle");
                    assert_eq!(result, Err(JoinError::Cancelled(reason.clone())));
                    assert!(occupied.load(Ordering::Acquire));
                    assert!(!blocking.is_finished());
                    assert_eq!(blocking_cx.cancel_reason(), Some(reason));
                    let inspector = runtime.task_inspector(TaskInspectorConfig::default());
                    assert!(inspector.inspect_task(blocking.task_id()).is_some());

                    let mut closing = Box::pin(region.close());
                    poll_fn(|task| {
                        assert!(closing.as_mut().poll(task).is_pending(),
                            "a released caller is not a quiescent blocking region");
                        Poll::Ready(())
                    }).await;
                    let mut retirement = Box::pin(blocking.join());
                    poll_fn(|task| {
                        assert!(retirement.as_mut().poll(task).is_pending());
                        Poll::Ready(())
                    }).await;
                    release.send(()).unwrap();
                    assert_eq!(asupersync::time::timeout(
                        root.now(), Duration::from_secs(5), retirement,
                    ).await.expect("pool retirement completes the resumed wait").unwrap(), 91);
                    closing.await.unwrap();
                    assert!(!occupied.load(Ordering::Acquire));
                    assert!(blocking.is_finished());
                    assert!(inspector.inspect_task(blocking.task_id()).is_none());
                    assert!(matches!(blocking.join_cancellable(&root).await,
                        Err(JoinError::PolledAfterCompletion)));
                    println!("drained_cancellable_join workers={workers} cross_thread={cross_thread} caller=released_before_closure result=91 region=closed");
                });
                drained(&runtime);
            }
        }
    });
}

#[test]
fn cancellable_drained_join_precancel_and_dropped_wait_fence_queued_closures() {
    bounded(|| {
        for workers in [1, 2] {
            for drop_wait in [false, true] {
                let runtime = runtime(workers);
                let (occupied, wait_occupied) = mpsc::channel();
                let (release_pool, pool_gate) = mpsc::channel();
                let occupying = runtime
                    .spawn_blocking(move || {
                        occupied.send(()).unwrap();
                        pool_gate.recv_timeout(Duration::from_secs(10)).unwrap();
                    })
                    .unwrap();
                wait_occupied.recv_timeout(Duration::from_secs(5)).unwrap();
                let (capture, dropping, release_drop, dropped) = parked_drop();
                let calls = Arc::new(AtomicUsize::new(0));
                let called = Arc::clone(&calls);
                let mut blocking = runtime
                    .spawn_blocking_drained(move |_| {
                        called.fetch_add(1, Ordering::SeqCst);
                        drop(capture);
                        17_u8
                    })
                    .unwrap();
                let pool = runtime.blocking_handle().unwrap();
                runtime.block_on(async {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while pool.pending_count() == 0 {
                        assert!(
                            Instant::now() < deadline,
                            "closure reaches the occupied pool queue"
                        );
                        yield_now().await;
                    }
                    let observer = Cx::detached_cancel_context();
                    if drop_wait {
                        let mut waiting = Box::pin(blocking.join_cancellable(&observer));
                        poll_fn(|task| {
                            assert!(waiting.as_mut().poll(task).is_pending());
                            Poll::Ready(())
                        })
                        .await;
                        drop(waiting);
                    } else {
                        let reason = CancelReason::user("precancelled blocking observer");
                        observer.cancel_with_reason(reason.clone());
                        assert_eq!(
                            blocking.join_cancellable(&observer).await,
                            Err(JoinError::Cancelled(reason))
                        );
                    }
                });
                assert!(!blocking.is_finished());
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                release_pool.send(()).unwrap();
                dropping.recv_timeout(Duration::from_secs(5)).unwrap();
                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    0,
                    "a cancelled wait closes the claim gate before the pool is released"
                );
                assert_eq!(dropped.load(Ordering::SeqCst), 0);
                assert_owned_timeout(&runtime);
                release_drop.send(()).unwrap();
                drained(&runtime);
                assert!(occupying.wait_timeout(Duration::from_secs(1)));
                assert_eq!(dropped.load(Ordering::SeqCst), 1);
                assert!(matches!(futures_lite::future::block_on(blocking.join()),
                    Err(JoinError::Cancelled(reason)) if reason.kind == CancelKind::Shutdown));
                println!(
                    "drained_cancellable_join workers={workers} drop_wait={drop_wait} phase=queued calls=0 capture_drops=1 root=quiescent"
                );
            }
        }
    });
}

#[test]
fn cancellable_drained_join_ready_result_precedes_caller_cancellation() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = runtime(workers);
            runtime.block_on(async {
                let mut blocking = runtime.spawn_blocking_drained(|cx| (73_u8, cx)).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while !blocking.is_finished() {
                    assert!(
                        Instant::now() < deadline,
                        "the operation retires before cancellation"
                    );
                    yield_now().await;
                }
                let observer = Cx::detached_cancel_context();
                observer.cancel_with_reason(CancelReason::shutdown());
                let (value, returned_cx) = blocking.join_cancellable(&observer).await.unwrap();
                assert_eq!(value, 73);
                assert!(
                    !returned_cx.is_cancel_requested(),
                    "ready producer is not aborted"
                );
                assert!(matches!(
                    blocking.join().await,
                    Err(JoinError::PolledAfterCompletion)
                ));
            });
            drained(&runtime);
        }
    });
}

fn charged_runtime(workers: usize) -> Runtime {
    let builder = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::new().worker_threads(workers)
    };
    builder
        .blocking_threads(1, 1)
        .blocking_admission_policy(BlockingAdmissionPolicy::BoundedBytes {
            max_queued: NonZeroUsize::new(2).unwrap(),
            max_live_bytes: NonZeroUsize::new(65_536).unwrap(),
        })
        .build()
        .unwrap()
}

#[test]
fn charged_drained_scope_keeps_bytes_and_result_through_running_cancellation() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = charged_runtime(workers);
            let pool = runtime.blocking_handle().unwrap();
            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let region = cx
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                let expected_region = region.region_id();
                let scope = region.cx().scope();
                let bytes = vec![7_u8; 4096];
                let declared = bytes.capacity();
                let (started, mut start) = oneshot::channel();
                let (release, wait_release) = mpsc::channel();
                let mut task = cx
                    .submit_blocking_drained_charged_in(&scope, declared, move |child| {
                        assert_eq!(child.region_id(), expected_region);
                        started.send_blocking(()).unwrap();
                        wait_release.recv_timeout(Duration::from_secs(10)).unwrap();
                        assert!(child.checkpoint().is_err());
                        bytes.len()
                    })
                    .await
                    .unwrap();
                start.recv(&cx).await.unwrap();
                assert_eq!(pool.charged_declared_bytes(), declared);
                assert!(pool.charged_storage_bytes() > 0);
                let observer = Cx::detached_cancel_context();
                let reason = CancelReason::user("interrupt charged join");
                observer.cancel_with_reason(reason.clone());
                assert_eq!(
                    task.join_cancellable(&observer).await,
                    Err(JoinError::Cancelled(reason))
                );
                assert!(!task.is_finished());
                let mut closing = Box::pin(region.close());
                poll_fn(|poll_cx| {
                    assert!(closing.as_mut().poll(poll_cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                assert_eq!(pool.charged_declared_bytes(), declared);
                release.send(()).unwrap();
                closing.await.unwrap();
                assert_eq!(task.join().await.unwrap(), 4096);
                assert_eq!(pool.charged_bytes(), 0);
                assert_eq!(pool.quarantined_bytes(), 0);
            });
            drained(&runtime);
        }
    });
}

#[test]
fn dropping_byte_saturated_submission_keeps_captures_owned_until_pool_disposal() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = charged_runtime(workers);
            let pool = runtime.blocking_handle().unwrap();
            let (occupied, wait_occupied) = mpsc::channel();
            let (release_pool, pool_gate) = mpsc::channel();
            let occupying_bytes = vec![0_u8; 50_000];
            let occupying = pool
                .try_spawn_charged(
                    move || {
                        occupied.send(()).unwrap();
                        pool_gate.recv_timeout(Duration::from_secs(10)).unwrap();
                        drop(occupying_bytes);
                    },
                    50_000,
                )
                .unwrap();
            wait_occupied.recv_timeout(Duration::from_secs(5)).unwrap();
            let initial_charge = pool.charged_bytes();
            let (capture, dropping, release_drop, dropped) = parked_drop();
            let calls = Arc::new(AtomicUsize::new(0));
            let called = Arc::clone(&calls);
            let bytes = vec![1_u8; 20_000];
            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let mut submission = Box::pin(cx.submit_blocking_drained_charged(
                    bytes.capacity(),
                    move |_| {
                        called.fetch_add(1, Ordering::SeqCst);
                        drop(capture);
                        bytes.len()
                    },
                ));
                poll_fn(|poll_cx| {
                    assert!(submission.as_mut().poll(poll_cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                let inspector = runtime.task_inspector(TaskInspectorConfig::default());
                let deadline = Instant::now() + Duration::from_secs(5);
                while !inspector
                    .by_region(cx.region_id())
                    .iter()
                    .any(|task| task.id != cx.task_id() && task.poll_count > 0)
                {
                    assert!(
                        Instant::now() < deadline,
                        "controller reaches byte admission"
                    );
                    yield_now().await;
                }
                assert_eq!(
                    pool.pending_count(),
                    0,
                    "queue has room; bytes are saturated"
                );
                assert_eq!(pool.charged_bytes(), initial_charge);
                drop(submission);
            });
            assert_owned_timeout(&runtime);
            assert_eq!(dropped.load(Ordering::SeqCst), 0);
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            release_pool.send(()).unwrap();
            dropping.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(pool.charged_declared_bytes(), 20_000);
            assert_eq!(
                calls.load(Ordering::SeqCst),
                0,
                "cancelled job never starts"
            );
            assert_owned_timeout(&runtime);
            release_drop.send(()).unwrap();
            drained(&runtime);
            assert!(occupying.wait_timeout(Duration::from_secs(1)));
            assert_eq!(dropped.load(Ordering::SeqCst), 1);
            assert_eq!(pool.charged_bytes(), 0);
        }
    });
}

#[test]
fn charged_drained_panic_waits_for_payload_destruction_before_join_and_byte_release() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = charged_runtime(workers);
            let pool = runtime.blocking_handle().unwrap();
            let (payload, dropping, release_drop, dropped) = parked_drop();
            let bytes = vec![2_u8; 4096];
            let handle = runtime.handle();
            let mut task = runtime
                .block_on(handle.submit_blocking_drained_charged(
                    bytes.capacity(),
                    move |_| -> () { std::panic::panic_any((payload, bytes)) },
                ))
                .unwrap();
            dropping.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(pool.charged_declared_bytes(), 4096);
            assert!(!task.is_finished());
            runtime.block_on(async {
                let mut joining = Box::pin(task.join());
                poll_fn(|poll_cx| {
                    assert!(joining.as_mut().poll(poll_cx).is_pending());
                    Poll::Ready(())
                })
                .await;
            });
            assert_owned_timeout(&runtime);
            assert_eq!(dropped.load(Ordering::SeqCst), 0);
            release_drop.send(()).unwrap();
            drained(&runtime);
            assert!(matches!(
                futures_lite::future::block_on(task.join()),
                Err(JoinError::Panicked(payload)) if payload.message() == "unknown panic"
            ));
            assert_eq!(dropped.load(Ordering::SeqCst), 1);
            assert_eq!(pool.charged_bytes(), 0);
            assert_eq!(pool.quarantined_bytes(), 0);
        }
    });
}

struct QuarantinedPayload {
    bytes: Vec<u8>,
    drops: Arc<AtomicUsize>,
}

impl Drop for QuarantinedPayload {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
        assert_eq!(self.bytes.len(), 32_768);
        panic!("charged payload destructor sentinel");
    }
}

struct PanickingChargedResult {
    bytes: Vec<u8>,
    result_drops: Arc<AtomicUsize>,
    payload_drops: Arc<AtomicUsize>,
}

impl Drop for PanickingChargedResult {
    fn drop(&mut self) {
        self.result_drops.fetch_add(1, Ordering::SeqCst);
        std::panic::panic_any(QuarantinedPayload {
            bytes: std::mem::take(&mut self.bytes),
            drops: Arc::clone(&self.payload_drops),
        });
    }
}

#[test]
fn charged_abandoned_result_panic_quarantines_the_reservation_exactly_once() {
    bounded(|| {
        for workers in [1, 2] {
            let runtime = charged_runtime(workers);
            let pool = runtime.blocking_handle().unwrap();
            let result_drops = Arc::new(AtomicUsize::new(0));
            let payload_drops = Arc::new(AtomicUsize::new(0));
            let result = PanickingChargedResult {
                bytes: vec![3_u8; 32_768],
                result_drops: Arc::clone(&result_drops),
                payload_drops: Arc::clone(&payload_drops),
            };
            let (started, wait_started) = mpsc::channel();
            let (release, wait_release) = mpsc::channel();
            let task = runtime
                .block_on(runtime.submit_blocking_drained_charged(
                    result.bytes.capacity(),
                    move |_| {
                        started.send(()).unwrap();
                        wait_release.recv_timeout(Duration::from_secs(10)).unwrap();
                        result
                    },
                ))
                .unwrap();
            wait_started.recv_timeout(Duration::from_secs(5)).unwrap();
            let reserved = pool.charged_bytes();
            assert!(reserved >= 32_768);
            drop(task);
            release.send(()).unwrap();
            let error = runtime
                .block_on(runtime.submit_blocking_drained_charged(40_000, |_| -> u8 {
                    panic!("quarantined byte capacity must not admit this job")
                }))
                .unwrap_err();
            assert!(matches!(
                error,
                DrainedBlockingSubmitError::Admission(BlockingSpawnErrorKind::ByteBudgetQuarantined)
            ));
            assert_eq!(result_drops.load(Ordering::SeqCst), 1);
            assert_eq!(payload_drops.load(Ordering::SeqCst), 1);
            assert_eq!(pool.quarantined_bytes(), reserved);
            assert_eq!(pool.charged_bytes(), reserved);
            drained(&runtime);
        }
    });
}

struct CountedChargedCapture {
    drops: Arc<AtomicUsize>,
    panic_on_drop: bool,
}

impl Drop for CountedChargedCapture {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
        assert!(!self.panic_on_drop, "refused charged capture sentinel");
    }
}

#[test]
fn charged_drained_refusal_reports_policy_and_capture_panics_without_a_charge() {
    bounded(|| {
        for panic_on_drop in [false, true] {
            let runtime = charged_runtime(1);
            let pool = runtime.blocking_handle().unwrap();
            let drops = Arc::new(AtomicUsize::new(0));
            let capture = CountedChargedCapture {
                drops: Arc::clone(&drops),
                panic_on_drop,
            };
            let error = runtime
                .block_on(runtime.submit_blocking_drained_charged(
                    usize::MAX,
                    move |_| -> u8 {
                        drop(capture);
                        panic!("oversized charged closure must not execute");
                    },
                ))
                .unwrap_err();
            if panic_on_drop {
                assert!(matches!(
                    error,
                    DrainedBlockingSubmitError::Task(JoinError::Panicked(payload))
                        if payload.message() == "refused charged capture sentinel"
                ));
            } else {
                assert!(matches!(
                    error,
                    DrainedBlockingSubmitError::Admission(BlockingSpawnErrorKind::ChargeTooLarge)
                ));
            }
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert_eq!(pool.charged_bytes(), 0);
            drained(&runtime);
        }
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(1, 1)
            .blocking_admission_policy(BlockingAdmissionPolicy::Forbidden)
            .build()
            .unwrap();
        let error = runtime
            .block_on(runtime.submit_blocking_drained_charged(0, |_| -> u8 {
                panic!("forbidden blocking work must not execute")
            }))
            .unwrap_err();
        assert!(matches!(
            error,
            DrainedBlockingSubmitError::Admission(BlockingSpawnErrorKind::Forbidden)
        ));
        drained(&runtime);
    });
}
