//! GH#58 (br-asupersync-94jh37): on a `RuntimeBuilder::current_thread()`
//! runtime the root future of `Runtime::block_on` is a real task driven on
//! the calling thread.
//!
//! The three reporter reproducers (A: task affinity, B: `spawn_local` from
//! the root, C: root liveness in quiescence accounting) are ported verbatim
//! in spirit, plus planted negatives (the multi-thread flavor still moves
//! spawned work off the caller) and controls (the runtime is quiescent once
//! `block_on` returns; root panics still propagate; `!Send` roots are
//! accepted; work spawned outside `block_on` still progresses).

use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::panic::AssertUnwindSafe;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::{Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::observability::TaskInspectorConfig;
use asupersync::runtime::{RootDrainOutcome, Runtime, RuntimeBuilder, SpawnError, yield_now};
use asupersync::sync::{LockError, Mutex, OwnedMutexGuard};

/// A ready peer must not prevent already-registered socket readiness from
/// waking its owner.
///
/// Send only after the receive future has returned Pending,
/// so a successful first syscall cannot bypass the reactor under test.
#[test]
#[cfg(not(target_arch = "wasm32"))]
fn continuous_ready_work_does_not_starve_registered_udp_readiness() {
    use std::future::Future;

    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut socket = asupersync::net::UdpSocket::from_std(socket).unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let registered = Rc::new(Cell::new(false));
        let received = Rc::new(Cell::new(false));
        let child_registered = Rc::clone(&registered);
        let child_received = Rc::clone(&received);
        let mut task = cx
            .spawn_local(move |_| async move {
                let mut bytes = [0_u8; 1];
                let mut receive = std::pin::pin!(socket.recv_from(&mut bytes));
                let result = poll_fn(|ctx| {
                    let result = receive.as_mut().poll(ctx);
                    if result.is_pending() {
                        child_registered.set(true);
                    }
                    result
                })
                .await;
                child_received.set(true);
                result
            })
            .unwrap();
        let started = Instant::now();
        while !registered.get() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "receive never parked"
            );
            yield_now().await;
        }
        peer.send_to(&[42], address).unwrap();
        let started = Instant::now();
        while !received.get() && started.elapsed() < Duration::from_secs(2) {
            yield_now().await;
        }
        let progressed_while_busy = received.get();
        // Retire the receiver even on the negative control: awaiting its join
        // lets the worker become idle and perform its ordinary reactor turn.
        let result = asupersync::time::timeout(cx.now(), Duration::from_secs(5), task.join(&cx))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(result.0, 1);
        assert!(
            progressed_while_busy,
            "ready work starved registered UDP readiness"
        );
    });
    assert!(runtime.is_quiescent());
}

/// A paused caller must observe retirement even after thousands of other
/// runtimes have come and gone. An older live runtime remains a control for
/// implementations that incorrectly retire every key below a high-water mark.
#[test]
#[cfg(feature = "test-internals")]
fn current_thread_delayed_retirement_preserves_only_the_live_runtime() {
    use asupersync::runtime::local::{keyed_local_store_count, local_task_count};

    struct DroppedOnCaller(Arc<AtomicUsize>, thread::ThreadId);
    impl Drop for DroppedOnCaller {
        fn drop(&mut self) {
            assert_eq!(thread::current().id(), self.1);
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn park_local(runtime: &Runtime, dropped: Arc<AtomicUsize>) {
        let signal = Rc::new(DroppedOnCaller(dropped, thread::current().id()));
        runtime.block_on(async move {
            let cx = Cx::current().expect("root Cx");
            let _task = cx
                .spawn_local(move |_| async move {
                    let _signal = signal;
                    std::future::pending::<()>().await;
                })
                .expect("park a thread-affine task");
            yield_now().await;
        });
    }

    let old_drops = Arc::new(AtomicUsize::new(0));
    let live_drops = Arc::new(AtomicUsize::new(0));
    let old_probe = Arc::clone(&old_drops);
    let live_probe = Arc::clone(&live_drops);
    let (runtime_tx, runtime_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let (counts_tx, counts_rx) = mpsc::channel();
    let helper = thread::spawn(move || {
        let live = RuntimeBuilder::current_thread()
            .build()
            .expect("live runtime");
        park_local(&live, live_probe.clone());
        let old = RuntimeBuilder::current_thread()
            .build()
            .expect("old runtime");
        park_local(&old, old_probe.clone());
        let before = keyed_local_store_count();
        runtime_tx
            .send(old)
            .expect("transfer runtime for retirement");
        resume_rx.recv().expect("wait for later retirements");
        let _ = local_task_count();
        counts_tx
            .send((
                before,
                keyed_local_store_count(),
                old_probe.load(Ordering::SeqCst),
                live_probe.load(Ordering::SeqCst),
            ))
            .expect("report counts before thread exit");
        let value = live.block_on(async {
            let cx = Cx::current().expect("surviving root Cx");
            let value = Rc::new(7);
            let mut task = cx.spawn_local(move |_| async move { *value }).unwrap();
            task.join(&cx).await.unwrap()
        });
        drop(live);
        value
    });

    let old = runtime_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("receive old runtime");
    drop(old);
    for _ in 0..4_100 {
        drop(
            RuntimeBuilder::current_thread()
                .build()
                .expect("runtime churn"),
        );
    }
    resume_tx.send(()).expect("resume original caller");
    let observed = counts_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("caller observes retirement");
    let value = helper.join().expect("caller completes");
    assert_eq!(observed, (2, 1, 1, 0), "only the retired store is purged");
    assert_eq!(value, 7, "the older live runtime remains usable");
    assert_eq!(old_drops.load(Ordering::SeqCst), 1);
    assert_eq!(live_drops.load(Ordering::SeqCst), 1);
}

/// Repro A: a task spawned from the root of a current-thread runtime runs
/// on the calling thread (Tokio `new_current_thread` semantics).
#[test]
fn current_thread_spawn_from_root_runs_on_calling_thread() {
    let caller = thread::current().id();
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");

    let task = runtime.block_on(async {
        Runtime::current_handle()
            .expect("runtime handle is installed")
            .spawn(async { thread::current().id() })
            .await
    });

    assert_eq!(
        task, caller,
        "current_thread moved the task to another OS thread"
    );
}

/// Repro A, repeated: every `block_on` call re-borrows the worker for the
/// caller, including after the background thread resumed it in between.
#[test]
fn current_thread_repeated_block_on_keeps_spawned_work_on_caller() {
    let caller = thread::current().id();
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");

    for round in 0..3 {
        let task = runtime.block_on(async {
            Runtime::current_handle()
                .expect("runtime handle is installed")
                .spawn(async { thread::current().id() })
                .await
        });
        assert_eq!(task, caller, "round {round}: task left the calling thread");
    }
}

/// Repro B: the root `Cx` of a current-thread runtime accepts a `!Send`
/// local task and joins it.
#[test]
fn current_thread_root_cx_accepts_spawn_local() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");

    let value = runtime.block_on(async {
        let cx = Cx::current().expect("root Cx is installed");
        let state = Rc::new(41_u32);
        let mut task = cx
            .spawn_local(move |_| async move { *state + 1 })
            .expect("current_thread root must accept a local task");
        task.join(&cx).await.expect("local task completes")
    });

    assert_eq!(value, 42);
}

/// Repro B, thread affinity: the local task also runs on the calling thread.
#[test]
fn current_thread_spawn_local_from_root_runs_on_calling_thread() {
    let caller = thread::current().id();
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");

    let task = runtime.block_on(async {
        let cx = Cx::current().expect("root Cx is installed");
        let mut task = cx
            .spawn_local(|_| async { thread::current().id() })
            .expect("current_thread root must accept a local task");
        task.join(&cx).await.expect("local task completes")
    });

    assert_eq!(task, caller, "local task left the calling thread");
}

/// Repro C: the active root future is live work; the runtime is not
/// quiescent while it runs.
/// A `!Send` request parks on the calling thread's lane and only a worker
/// driving that thread admits it. From a thread no worker drives, the request
/// and its join handle would be stranded forever, so `Runtime::spawn_local`
/// refuses it the way `Cx::spawn_local` does; inside the current-thread
/// `block_on` root the caller is the worker and the task runs to completion.
#[test]
fn current_thread_runtime_spawn_local_refuses_a_thread_no_worker_drives() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");

    match runtime.try_spawn_local(async { 7_u8 }) {
        Err(SpawnError::LocalSchedulerUnavailable) => {}
        Err(other) => panic!("unexpected refusal: {other:?}"),
        Ok(_) => panic!("a request parked on a thread no worker drives must be refused"),
    }

    let joined = runtime.block_on(async {
        let handle = runtime
            .try_spawn_local(async { 7_u8 })
            .expect("the block_on root drives this thread's lane");
        handle.await
    });
    assert!(
        matches!(joined, Ok(7)),
        "local task must run on the root's thread: {joined:?}"
    );
}

#[test]
fn current_thread_root_is_live_in_quiescence_accounting() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");

    runtime.block_on(async {
        let cx = Cx::current().expect("root Cx is installed");
        assert!(
            !runtime.is_quiescent(),
            "active root task {:?} is absent from runtime liveness accounting",
            cx.task_id()
        );
    });
}

/// The root's `Cx::current()` names a task record that the inspector lists
/// in the root region while the root runs.
#[test]
fn current_thread_root_cx_is_a_registered_task() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");

    runtime.block_on(async {
        let cx = Cx::current().expect("root Cx is installed");
        let inspector = runtime.task_inspector(TaskInspectorConfig::default());
        let tasks = inspector.list_tasks();
        assert!(
            tasks.iter().any(|task| task.id == cx.task_id()),
            "root task {:?} has no task record; inspector lists {:?}",
            cx.task_id(),
            tasks.iter().map(|task| task.id).collect::<Vec<_>>()
        );
    });
}

/// Checked primitives must have the same holder authority on caller-polled
/// roots as on current-thread roots, including synchronous quota rollback.
#[test]
fn block_on_roots_admit_checked_obligations_and_retire_the_holder() {
    use asupersync::channel::{mpsc as async_mpsc, oneshot};
    use asupersync::record::{ObligationKind, RegionLimits};
    use asupersync::runtime::obligation_mailbox::ObligationAdmissionError;
    use asupersync::sync::{CheckedAcquireError, Semaphore};

    for (scenario, builder) in [
        ("current_thread", RuntimeBuilder::current_thread()),
        (
            "multi_unified",
            RuntimeBuilder::multi_thread().worker_threads(2),
        ),
        (
            "multi_sharded",
            RuntimeBuilder::multi_thread()
                .worker_threads(2)
                .with_sharded_state(true),
        ),
    ] {
        let runtime = builder
            .root_region_limits(RegionLimits {
                max_obligations: Some(1),
                ..RegionLimits::UNLIMITED
            })
            .build()
            .expect("build checked-root runtime");
        let caller = thread::current().id();
        let local = Rc::new(Cell::new(0));
        let retained = runtime.block_on(async {
            let cx = Cx::current().expect("registered root context");
            assert_eq!(thread::current().id(), caller, "{scenario}");
            local.set(1);
            assert!(!runtime.is_quiescent(), "{scenario}: root is live");
            assert!(
                runtime
                    .task_inspector(TaskInspectorConfig::default())
                    .list_tasks()
                    .iter()
                    .any(|task| task.id == cx.task_id()),
                "{scenario}: holder has a real task record"
            );

            let (sender, mut receiver) = async_mpsc::channel(1);
            let permit = sender
                .try_reserve_checked(&cx)
                .expect("root checked MPSC reservation");
            let semaphore = Semaphore::new(1);
            assert!(
                matches!(
                    semaphore.try_acquire_checked(&cx, 1),
                    Err(CheckedAcquireError::Admission(
                        ObligationAdmissionError::LimitReached { limit: 1, live: 1 }
                    ))
                ),
                "{scenario}: checked primitives share region quota"
            );
            assert_eq!(semaphore.available_permits(), 1, "quota rollback");
            permit.try_send(41_u32).expect("publish checked MPSC value");
            assert_eq!(receiver.try_recv(), Ok(41));

            let semaphore_permit = semaphore
                .try_acquire_checked(&cx, 1)
                .expect("committing the send releases quota synchronously");
            assert_eq!(semaphore.available_permits(), 0);
            drop(semaphore_permit);
            assert_eq!(semaphore.available_permits(), 1);
            let (sender, mut receiver) = oneshot::channel();
            sender
                .send_checked(&cx, 42_u32)
                .expect("root checked oneshot send");
            assert_eq!(receiver.try_recv(), Ok(42));
            eprintln!(
                "scenario={scenario} holder={:?} mpsc=41 oneshot=42 quota_rollback=true",
                cx.task_id()
            );
            cx
        });
        assert_eq!(local.get(), 1, "non-Send borrowed root ran");
        assert!(
            runtime.is_quiescent(),
            "{scenario}: root retired before return"
        );
        assert!(
            runtime
                .task_inspector(TaskInspectorConfig::default())
                .list_tasks()
                .is_empty(),
            "{scenario}: no accounting task remains"
        );
        assert!(matches!(
            retained.try_register_obligation_checked(ObligationKind::Lease, retained.task_id()),
            Err(ObligationAdmissionError::HolderNotLive)
        ));
    }
}

/// A never-waking channel receive witnesses the actual cancellation waker.
/// Root drain must wake that caller and wait for its owned permit cleanup.
#[test]
fn block_on_registered_root_cancellation_drains_parked_checked_work() {
    use asupersync::channel::{mpsc as async_mpsc, oneshot};
    use std::future::Future;

    for sharded in [false, true] {
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .with_sharded_state(sharded)
            .build()
            .expect("build cancellable root runtime");
        let caller_runtime = runtime.clone();
        let (sender, mut receiver) = oneshot::channel::<()>();
        let (parked, parked_rx) = mpsc::channel();
        let (finished, finished_rx) = mpsc::channel();
        let caller = thread::spawn(move || {
            let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
                caller_runtime.block_on(async {
                    let cx = Cx::current().expect("root context");
                    let (permits, _values) = async_mpsc::channel::<()>(1);
                    let permit = permits
                        .try_reserve_checked(&cx)
                        .expect("caller root must admit a checked permit");
                    let mut receive = std::pin::pin!(receiver.recv(&cx));
                    let mut witnessed = false;
                    let result = poll_fn(|ctx| {
                        let result = receive.as_mut().poll(ctx);
                        if result.is_pending() && !witnessed {
                            witnessed = true;
                            parked.send(cx.task_id()).expect("publish parked witness");
                        }
                        result
                    })
                    .await;
                    assert_eq!(result, Err(oneshot::RecvError::Cancelled));
                    drop(permit);
                    cx.task_id()
                })
            }));
            finished.send(outcome).expect("publish caller completion");
        });
        let holder = parked_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("caller root parked after checked admission");
        assert_eq!(sender.telemetry_snapshot(0).recv_waiter_count, 1);
        let started = Instant::now();
        let drained = runtime.drain_root_region(Duration::from_secs(5));
        // A broken cancellation path still gets a physical channel close, so
        // the negative control can retire instead of hanging the test process.
        let waiters_after_drain = sender.telemetry_snapshot(0).recv_waiter_count;
        drop(sender);
        let result = finished_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("caller leaves its parked receive");
        caller.join().expect("caller helper returns");
        assert_eq!(result.expect("caller cancellation journey"), holder);
        assert_eq!(drained, RootDrainOutcome::Quiescent);
        assert_eq!(waiters_after_drain, 0, "receive registration retired");
        assert!(runtime.is_quiescent(), "caller and permit retired");
        eprintln!(
            "scenario=caller_cancel sharded={sharded} holder={holder:?} \
             parked_waiters=1 terminal_waiters=0 drain={drained:?} elapsed_ms={}",
            started.elapsed().as_millis()
        );
    }
}

/// The oneshot receive above registers its own cancellation waker, so it could
/// not show whether the runtime wakes the caller. An mpsc receive registers
/// none: only the caller's own registration can end this park
/// (asupersync-h64i97).
#[test]
fn block_on_root_cancellation_wakes_a_caller_parked_without_its_own_cancel_waker() {
    use asupersync::channel::mpsc as async_mpsc;
    use std::future::Future;

    for sharded in [false, true] {
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .with_sharded_state(sharded)
            .build()
            .expect("build cancellable root runtime");
        let caller_runtime = runtime.clone();
        let (sender, mut receiver) = async_mpsc::channel::<()>(1);
        let (parked, parked_rx) = mpsc::channel();
        let (finished, finished_rx) = mpsc::channel();
        let caller = thread::spawn(move || {
            let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
                caller_runtime.block_on(async {
                    let cx = Cx::current().expect("root context");
                    let mut receive = std::pin::pin!(receiver.recv(&cx));
                    let mut witnessed = false;
                    let result = poll_fn(|ctx| {
                        let result = receive.as_mut().poll(ctx);
                        if result.is_pending() && !witnessed {
                            witnessed = true;
                            parked.send(cx.task_id()).expect("publish parked witness");
                        }
                        result
                    })
                    .await;
                    assert!(
                        matches!(result, Err(async_mpsc::RecvError::Cancelled)),
                        "{result:?}"
                    );
                    cx.task_id()
                })
            }));
            finished.send(outcome).expect("publish caller completion");
        });
        let holder = parked_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("caller root parked in its receive");
        let started = Instant::now();
        let drained = runtime.drain_root_region(Duration::from_secs(5));
        let elapsed = started.elapsed();
        // A broken wakeup is still released by closing the channel, so the
        // negative control fails on its assertions instead of hanging.
        drop(sender);
        let result = finished_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("caller leaves its parked receive");
        caller.join().expect("caller helper returns");
        eprintln!(
            "scenario=caller_cancel_without_primitive_waker sharded={sharded} \
             holder={holder:?} drain={drained:?} elapsed_ms={}",
            elapsed.as_millis()
        );
        assert_eq!(result.expect("caller cancellation journey"), holder);
        assert_eq!(drained, RootDrainOutcome::Quiescent);
        assert!(elapsed < Duration::from_secs(2), "drain waited {elapsed:?}");
        assert!(runtime.is_quiescent(), "caller retired");
    }
}

/// Synchronous registration must work even when the only worker is occupied
/// by the caller. Waiting for a separately spawned accounting task deadlocks.
#[test]
fn block_on_worker_reentry_registers_without_waiting_for_dispatch() {
    use asupersync::record::{ObligationAbortReason, ObligationKind};

    for sharded in [false, true] {
        let runtime = RuntimeBuilder::new()
            .worker_threads(1)
            .with_sharded_state(sharded)
            .build()
            .expect("build one-worker runtime");
        let nested_runtime = runtime.clone();
        let (finished, finished_rx) = mpsc::channel();
        let _task = runtime.handle().spawn(async move {
            let outer = Cx::current().expect("worker task context");
            let local = Rc::new(Cell::new(7));
            let nested = nested_runtime.block_on(async {
                let cx = Cx::current().expect("nested root context");
                assert_ne!(cx.task_id(), outer.task_id());
                let token = cx
                    .try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                    .expect("nested root admits obligations")
                    .expect("nested root is tracked");
                assert!(token.abort(ObligationAbortReason::Explicit));
                local.set(42);
                cx
            });
            assert_eq!(local.get(), 42);
            assert_eq!(Cx::current().unwrap().task_id(), outer.task_id());
            finished.send(nested).expect("nested root completed");
        });
        let retired = finished_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("nested root never waits for the occupied worker");
        assert!(matches!(
            retired.try_register_obligation_checked(ObligationKind::Lease, retired.task_id()),
            Err(asupersync::runtime::obligation_mailbox::ObligationAdmissionError::HolderNotLive)
        ));
        assert_eq!(
            runtime.drain_root_region(Duration::from_secs(5)),
            RootDrainOutcome::Quiescent
        );
    }
}

#[test]
fn block_on_caller_destructor_keeps_authority_through_return_and_unwind() {
    use asupersync::record::{ObligationAbortReason, ObligationKind};
    use asupersync::runtime::obligation_mailbox::ObligationAdmissionError;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::Context;

    struct CallerFuture<'a> {
        retained: &'a RefCell<Option<Cx>>,
        drop_admitted: &'a Cell<bool>,
        panic: bool,
    }

    impl Future for CallerFuture<'_> {
        type Output = u32;

        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u32> {
            *self.retained.borrow_mut() = Cx::current();
            assert!(!self.panic, "caller panic sentinel");
            Poll::Ready(42)
        }
    }

    impl Drop for CallerFuture<'_> {
        fn drop(&mut self) {
            let admitted = Cx::current().is_some_and(|cx| {
                cx.try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                    .ok()
                    .flatten()
                    .is_some_and(|token| token.abort(ObligationAbortReason::Explicit))
            });
            self.drop_admitted.set(admitted);
        }
    }

    for sharded in [false, true] {
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .with_sharded_state(sharded)
            .build()
            .expect("build caller destructor runtime");
        for panic in [false, true] {
            let retained = RefCell::new(None);
            let drop_admitted = Cell::new(false);
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
                runtime.block_on(CallerFuture {
                    retained: &retained,
                    drop_admitted: &drop_admitted,
                    panic,
                })
            }));
            if panic {
                let payload = result.expect_err("caller panic propagates");
                assert_eq!(
                    payload.downcast_ref::<&str>().copied(),
                    Some("caller panic sentinel")
                );
            } else {
                assert_eq!(result.expect("caller returned"), 42);
            }
            assert!(
                drop_admitted.get(),
                "sharded={sharded} panic={panic}: future Drop precedes holder retirement"
            );
            let retired = retained.into_inner().expect("root was polled");
            assert!(matches!(
                retired.try_register_obligation_checked(ObligationKind::Lease, retired.task_id()),
                Err(ObligationAdmissionError::HolderNotLive)
            ));
            assert!(runtime.is_quiescent(), "caller retired after destructor");
        }
    }
}

/// The caller can catch the default leak-policy panic and keep using the
/// runtime. Exercise both panic before task detachment (a queued Leak) and
/// after detachment (the completion audit discovers a forgotten token).
#[test]
fn block_on_leak_panic_preserves_remaining_posts_and_retires_the_holder() {
    use asupersync::record::{ObligationAbortReason, ObligationKind};
    use asupersync::runtime::obligation_mailbox::ObligationAdmissionError;
    use std::sync::Barrier;

    struct ReleaseWorker(Arc<Barrier>);
    impl Drop for ReleaseWorker {
        fn drop(&mut self) {
            self.0.wait();
        }
    }

    for sharded in [false, true] {
        for queued_leak in [false, true] {
            // Keep the sole scheduler worker parked until caller retirement
            // has consumed the posts. This makes the caller, rather than a
            // racing background drainer, hit the configured panic boundary.
            let entered = Arc::new(Barrier::new(2));
            let released = Arc::new(Barrier::new(2));
            let worker_entered = Arc::clone(&entered);
            let worker_released = Arc::clone(&released);
            let runtime = RuntimeBuilder::new()
                .worker_threads(1)
                .with_sharded_state(sharded)
                .on_thread_start(move || {
                    worker_entered.wait();
                    worker_released.wait();
                })
                .build()
                .expect("build paused-worker runtime");
            entered.wait();
            let release_worker = ReleaseWorker(released);
            let retained = RefCell::new(None);
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
                runtime.block_on(async {
                    let cx = Cx::current().expect("caller context");
                    *retained.borrow_mut() = Some(cx.clone());
                    let first = cx
                        .try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                        .expect("first admitted lease")
                        .expect("first tracked lease");
                    if queued_leak {
                        drop(first);
                    } else {
                        std::mem::forget(first);
                    }
                    // These posts follow the first Leak when queued_leak=true.
                    // A bulk pop abandoned by that panic would lose them and
                    // strand the region's unapplied admission barrier.
                    let second = cx
                        .try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                        .expect("second admitted lease")
                        .expect("second tracked lease");
                    assert!(second.abort(ObligationAbortReason::Explicit));
                    let third = cx
                        .try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                        .expect("third admitted lease")
                        .expect("third tracked lease");
                    std::mem::forget(third);
                })
            }));
            let payload = result.expect_err("default leak policy still panics");
            let message = payload
                .downcast_ref::<String>()
                .expect("configured leak panic retains its diagnostic");
            assert!(message.to_ascii_lowercase().contains("obligation"));
            let retired = retained.into_inner().expect("root was polled");
            assert!(matches!(
                retired.try_register_obligation_checked(ObligationKind::Lease, retired.task_id()),
                Err(ObligationAdmissionError::HolderNotLive)
            ));
            assert!(
                runtime.is_quiescent(),
                "sharded={sharded} queued_leak={queued_leak}: no lost record or posts"
            );
            assert!(
                runtime
                    .task_inspector(TaskInspectorConfig::default())
                    .list_tasks()
                    .is_empty()
            );
            assert_eq!(
                runtime.block_on(async {
                    let cx = Cx::current().expect("replacement caller context");
                    let token = cx
                        .try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                        .expect("runtime still admits checked work")
                        .expect("replacement caller is tracked");
                    assert!(token.abort(ObligationAbortReason::Explicit));
                    42
                }),
                42
            );
            drop(release_worker);
            assert_eq!(
                runtime.drain_root_region(Duration::from_secs(5)),
                RootDrainOutcome::Quiescent,
                "leak panic cannot strand root-region membership"
            );
            eprintln!(
                "scenario=caller_leak_panic sharded={sharded} queued_leak={queued_leak} \
                 caught=true subsequent_checked_work=42 drain=quiescent"
            );
        }
    }
}

/// A spawned task that forgets a tracked obligation trips the default Panic
/// leak policy in its completion audit, on the scheduler worker that ran it.
/// On the sharded layout the record had already left the task shard, and that
/// unwind dropped it: the task never left its region, so the runtime never
/// drained again (asupersync-73t5r3). On both layouts the task must leave.
#[test]
fn spawned_task_leak_panic_still_retires_the_holder() {
    use asupersync::record::ObligationKind;

    for sharded in [false, true] {
        let runtime = RuntimeBuilder::new()
            .worker_threads(2)
            .with_sharded_state(sharded)
            .build()
            .expect("build runtime");
        let (ran_tx, ran_rx) = mpsc::channel();
        let join = runtime.handle().spawn(async move {
            let cx = Cx::current().expect("spawned task context");
            let token = cx
                .try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                .expect("admitted lease")
                .expect("tracked lease");
            // Forgotten, so only the completion audit can find it.
            std::mem::forget(token);
            ran_tx.send(()).expect("test is waiting");
        });
        ran_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the task ran");
        // `is_quiescent` counts live tasks; the inspector also lists a task
        // that has ended until its record is recycled a moment later. Wait for
        // both, so that only a record that stays is a failure.
        let deadline = Instant::now() + Duration::from_secs(10);
        let (quiescent, tasks_left) = loop {
            let quiescent = runtime.is_quiescent();
            let tasks_left = runtime
                .task_inspector(TaskInspectorConfig::default())
                .list_tasks()
                .len();
            if (quiescent && tasks_left == 0) || Instant::now() >= deadline {
                break (quiescent, tasks_left);
            }
            thread::sleep(Duration::from_millis(10));
        };
        let drain = quiescent.then(|| runtime.drain_root_region(Duration::from_secs(5)));
        let retired = quiescent && tasks_left == 0 && drain == Some(RootDrainOutcome::Quiescent);
        drop(join);
        if !retired {
            // A stranded task can keep shutdown waiting in Drop; let the
            // assertion report instead.
            std::mem::forget(runtime);
        }
        assert!(
            retired,
            "sharded={sharded}: quiescent={quiescent} tasks_left={tasks_left} drain={drain:?}"
        );
        eprintln!("scenario=spawned_leak_panic sharded={sharded} retired=true");
    }
}

/// Planted negative: the multi-thread flavor is unchanged — a task spawned
/// from the root runs on a scheduler worker, not on the calling thread.
#[test]
fn multi_thread_spawn_from_root_leaves_calling_thread() {
    let caller = thread::current().id();
    let runtime = RuntimeBuilder::multi_thread()
        .build()
        .expect("build asupersync runtime");

    let task = runtime.block_on(async {
        Runtime::current_handle()
            .expect("runtime handle is installed")
            .spawn(async { thread::current().id() })
            .await
    });

    assert_ne!(
        task, caller,
        "multi_thread ran the spawned task on the calling thread"
    );
}

/// Control: once `block_on` returns, the root task has retired and the
/// runtime is quiescent (no leaked root record).
#[test]
fn current_thread_runtime_is_quiescent_after_block_on_returns() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");

    let value = runtime.block_on(async {
        let cx = Cx::current().expect("root Cx is installed");
        let mut task = cx
            .spawn(|_| async { 40_u32 + 2 })
            .expect("root Cx has spawn authority");
        task.join(&cx).await.expect("task completes")
    });
    assert_eq!(value, 42);

    let tasks = runtime
        .task_inspector(TaskInspectorConfig::default())
        .list_tasks();
    assert!(
        runtime.is_quiescent(),
        "runtime not quiescent after block_on returned; inspector lists {tasks:?}"
    );
}

/// Control: a panic in the root future still propagates out of `block_on`
/// with its original payload, and the runtime stays usable afterwards.
#[test]
fn current_thread_block_on_propagates_root_panic_and_stays_usable() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");

    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
        runtime.block_on(async {
            yield_now().await;
            panic!("root boom");
        })
    }));
    let payload = outcome.expect_err("root panic must propagate out of block_on");
    assert_eq!(
        payload.downcast_ref::<&str>().copied(),
        Some("root boom"),
        "block_on must re-raise the root's own panic payload"
    );

    let value = runtime.block_on(async {
        let cx = Cx::current().expect("recovered root Cx");
        let local = Rc::new(7_u8);
        let mut task = cx
            .spawn_local(move |_| async move { *local })
            .expect("recovered root retains local spawn authority");
        task.join(&cx).await.expect("recovered worker dispatches")
    });
    assert_eq!(value, 7, "runtime must stay usable after a root panic");
    assert!(
        runtime.is_quiescent(),
        "panicked root left the runtime non-quiescent"
    );
}

/// A startup hook can unwind before the worker enters its dispatch loop.
/// A subsequent caller must fall back to polling its root, rather than wait
/// forever for a handover from that dead worker. Shutdown releases the old
/// implementation's waiter before the assertion, so even RED leaves no hang.
#[test]
fn current_thread_start_hook_panic_does_not_strand_block_on() {
    let (unwinding, unwound) = mpsc::channel();
    let runtime = RuntimeBuilder::current_thread()
        .on_thread_start(move || {
            struct OnUnwind(mpsc::Sender<()>);
            impl Drop for OnUnwind {
                fn drop(&mut self) {
                    let _ = self.0.send(());
                }
            }
            let _notify = OnUnwind(unwinding.clone());
            panic!("startup hook boom");
        })
        .build()
        .expect("build runtime with panicking startup hook");
    unwound
        .recv_timeout(Duration::from_secs(5))
        .expect("startup hook must actually unwind");

    let caller_runtime = runtime.clone();
    let (sent, received) = mpsc::channel();
    let caller = thread::spawn(move || {
        let value = caller_runtime.block_on(async { 42_u32 });
        let _ = sent.send(value);
    });
    let result = received.recv_timeout(Duration::from_secs(2));
    runtime.shutdown_background();
    caller.join().expect("caller exits after shutdown cleanup");
    assert_eq!(
        result.expect("block_on waited for a worker whose startup hook panicked"),
        42
    );
}

/// The actual pinned root, including its destructor, belongs to the root
/// task. Drop may spawn local work, which must be drained before return.
#[test]
fn current_thread_root_destructor_runs_before_retirement_and_drain() {
    use std::future::Future;
    use std::marker::PhantomPinned;
    use std::pin::Pin;
    use std::task::Context;

    struct Root<'a> {
        runtime: &'a Runtime,
        root_id: Cell<Option<asupersync::types::TaskId>>,
        address: Cell<usize>,
        drop_live: &'a Cell<bool>,
        drop_context: &'a Cell<bool>,
        child_ran: Rc<Cell<bool>>,
        _pin: PhantomPinned,
    }
    impl Future for Root<'_> {
        type Output = u32;

        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u32> {
            self.root_id
                .set(Some(Cx::current().expect("root Cx").task_id()));
            self.address
                .set(std::ptr::from_ref(self.as_ref().get_ref()) as usize);
            Poll::Ready(42)
        }
    }
    impl Drop for Root<'_> {
        fn drop(&mut self) {
            assert_eq!(self.address.get(), std::ptr::from_ref(self) as usize);
            let cx = Cx::current().expect("root destructor Cx");
            self.drop_context
                .set(Some(cx.task_id()) == self.root_id.get());
            self.drop_live.set(
                !self.runtime.is_quiescent()
                    && self
                        .runtime
                        .task_inspector(TaskInspectorConfig::default())
                        .list_tasks()
                        .iter()
                        .any(|task| Some(task.id) == self.root_id.get()),
            );
            let ran = Rc::clone(&self.child_ran);
            let _child = cx
                .spawn_local(move |_| async move {
                    ran.set(true);
                })
                .expect("root destructor retains local spawn authority");
        }
    }

    let runtime = RuntimeBuilder::current_thread().build().expect("runtime");
    let live = Cell::new(false);
    let context = Cell::new(false);
    let ran = Rc::new(Cell::new(false));
    assert_eq!(
        runtime.block_on(Root {
            runtime: &runtime,
            root_id: Cell::new(None),
            address: Cell::new(0),
            drop_live: &live,
            drop_context: &context,
            child_ran: Rc::clone(&ran),
            _pin: PhantomPinned,
        }),
        42
    );
    assert!(
        context.get(),
        "root destructor lost its admission-minted Cx"
    );
    assert!(
        live.get(),
        "root record retired before its future was dropped"
    );
    assert!(ran.get(), "root destructor's local child was not drained");
    assert!(
        runtime.is_quiescent(),
        "root and destructor child must retire"
    );
}

/// Keeps a destructor action in the actual root future until it is dropped.
struct RootDropAction<F: FnOnce()> {
    on_drop: Option<F>,
    panic_in_poll: bool,
}

impl<F: FnOnce()> std::future::Future for RootDropAction<F> {
    type Output = u8;

    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> Poll<u8> {
        assert!(!self.panic_in_poll, "root poll boom");
        Poll::Ready(7)
    }
}

impl<F: FnOnce()> Drop for RootDropAction<F> {
    fn drop(&mut self) {
        if let Some(on_drop) = self.on_drop.take() {
            on_drop();
        }
    }
}

#[test]
fn current_thread_root_destructor_can_reenter_and_join_local_work() {
    let runtime = RuntimeBuilder::current_thread().build().expect("runtime");
    let completed = Cell::new(0);
    runtime.block_on(RootDropAction {
        on_drop: Some(|| {
            let cx = Cx::current().expect("root destructor Cx");
            let local = Rc::new(42_u32);
            let task = cx
                .spawn_local(move |_| async move { *local })
                .expect("root destructor has local spawn authority");
            completed.set(join_all_within(
                &runtime,
                vec![task],
                Duration::from_secs(2),
            ));
            assert_eq!(
                Cx::current().expect("restored destructor Cx").task_id(),
                cx.task_id()
            );
        }),
        panic_in_poll: false,
    });
    assert_eq!(
        completed.get(),
        1,
        "root destructor could not drive its local child"
    );
    assert!(runtime.is_quiescent());
}

#[test]
fn current_thread_root_destructor_panic_still_drains_and_returns_worker() {
    let runtime = RuntimeBuilder::current_thread().build().expect("runtime");
    for panic_in_poll in [false, true] {
        let ran = Rc::new(Cell::new(false));
        let child_ran = Rc::clone(&ran);
        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
            runtime.block_on(RootDropAction {
                on_drop: Some(|| {
                    let cx = Cx::current().expect("root destructor Cx");
                    let _child = cx
                        .spawn_local(move |_| async move {
                            child_ran.set(true);
                        })
                        .expect("destructor local spawn");
                    panic!("root drop boom");
                }),
                panic_in_poll,
            })
        }));
        let payload = outcome.expect_err("root panic must propagate");
        let expected = if panic_in_poll {
            "root poll boom"
        } else {
            "root drop boom"
        };
        assert_eq!(payload.downcast_ref::<&str>().copied(), Some(expected));
        assert!(ran.get(), "destructor panic skipped runnable child drain");
        assert!(
            runtime.is_quiescent(),
            "panicking destructor leaked root accounting"
        );
        let caller = thread::current().id();
        assert_eq!(
            runtime.block_on(async {
                runtime
                    .handle()
                    .spawn(async { thread::current().id() })
                    .await
            }),
            caller,
            "worker must remain usable on caller after destructor panic"
        );
    }
}

/// Control: the root future may be `!Send` and borrow the caller's stack.
#[test]
fn current_thread_block_on_accepts_non_send_root_future() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");
    let local = String::from("borrowed");

    let value = runtime.block_on(async {
        let rc = Rc::new(20_u32);
        yield_now().await;
        let borrowed = &local;
        *rc * 2 + u32::try_from(borrowed.len()).expect("small length")
    });

    assert_eq!(value, 48);
}

/// Control: work spawned through a handle outside `block_on` still makes
/// progress (the background worker thread runs the worker between
/// `block_on` calls).
#[test]
fn current_thread_handle_spawn_outside_block_on_still_progresses() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");
    let (tx, rx) = mpsc::channel();

    runtime.handle().spawn(async move {
        tx.send(thread::current().id()).expect("receiver alive");
    });

    let worker = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("task spawned outside block_on must run without block_on");
    assert_ne!(
        worker,
        thread::current().id(),
        "outside block_on the worker runs on the background thread"
    );
}

#[cfg(not(target_arch = "wasm32"))]
mod caller_driven_virtual_time {
    use super::*;
    use asupersync::time::{TimerDriverHandle, VirtualClock, sleep};
    use asupersync::types::Time;
    use std::future::Future;
    use std::sync::atomic::AtomicBool;

    /// asupersync-7b7b15: witness a real native Sleep registration before
    /// advancing time outside block_on. A caller-owned timer wake must only
    /// queue the child, and the next drive must resume it on the caller.
    #[test]
    fn caller_driven_virtual_timers_have_no_background_consumer() {
        let (finished, received) = mpsc::channel();
        let caller = thread::spawn(move || {
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
                for sharded in [false, true] {
                    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(7)));
                    let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
                    let runtime = RuntimeBuilder::caller_driven()
                        .with_sharded_state(sharded)
                        .with_timer_driver(timer.clone())
                        .build()
                        .expect("native caller-driven runtime");
                    let completed = Arc::new(AtomicUsize::new(0));

                    // Exercise manual timer ownership, ordinary processing
                    // during block_on, then manual ownership after handback.
                    for (round, manual) in [true, false, true].into_iter().enumerate() {
                        let parked = Arc::new(AtomicBool::new(false));
                        let registered = Arc::clone(&parked);
                        let child_completed = Arc::clone(&completed);
                        let task = runtime.handle().spawn(async move {
                            let cx = Cx::current().expect("registered child context");
                            let mut sleeper =
                                std::pin::pin!(sleep(cx.now(), Duration::from_secs(1)));
                            poll_fn(|poll_cx| {
                                let result = sleeper.as_mut().poll(poll_cx);
                                if result.is_pending() {
                                    registered.store(true, Ordering::Release);
                                }
                                result
                            })
                            .await;
                            child_completed.fetch_add(1, Ordering::AcqRel);
                            thread::current().id()
                        });

                        assert!(!task.is_finished(), "spawn alone must not drive the worker");
                        runtime.block_on(async {
                            while !parked.load(Ordering::Acquire) {
                                yield_now().await;
                            }
                        });
                        assert_eq!(timer.pending_count(), 1, "the child armed its timer");
                        assert!(!task.is_finished());

                        clock.advance(1_000_000_000);
                        assert_eq!(completed.load(Ordering::Acquire), round);
                        if manual {
                            assert_eq!(
                                timer.process_timers(),
                                1,
                                "a background consumer must not steal the due timer"
                            );
                            assert_eq!(timer.pending_count(), 0);
                            assert_eq!(
                                completed.load(Ordering::Acquire),
                                round,
                                "a timer wake enqueues work without polling it"
                            );
                            assert!(!task.is_finished());
                        }

                        assert_eq!(
                            runtime.block_on(task),
                            thread::current().id(),
                            "timer-ready work resumes on the driving caller"
                        );
                        assert_eq!(completed.load(Ordering::Acquire), round + 1);
                        assert_eq!(timer.pending_count(), 0);
                        assert!(runtime.is_quiescent());
                    }
                }
            }));
            let _ = finished.send(result);
        });
        // The bound detects a stuck driver; it never witnesses registration,
        // timer expiry, or the absence of background work.
        let result = received
            .recv_timeout(Duration::from_secs(15))
            .expect("caller-driven virtual timer sequence stalled");
        caller.join().expect("timer-driving caller");
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }
}

/// Drain contract: tasks spawned from the root and never awaited are
/// polled to completion before `block_on` returns (runnable work is
/// drained; only work parked on external events stays parked).
#[test]
fn current_thread_block_on_drains_unawaited_spawns_before_returning() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");
    let completed = Arc::new(AtomicUsize::new(0));

    runtime.block_on(async {
        let cx = Cx::current().expect("root Cx is installed");
        for _ in 0..4 {
            let completed = Arc::clone(&completed);
            // Dropping the handle detaches the task; nothing awaits it.
            let _detached = cx
                .spawn(move |_| async move {
                    for _ in 0..3 {
                        yield_now().await;
                    }
                    completed.fetch_add(1, Ordering::SeqCst);
                })
                .expect("root Cx has spawn authority");
        }
        let _detached = Runtime::current_handle()
            .expect("runtime handle is installed")
            .spawn({
                let completed = Arc::clone(&completed);
                async move {
                    yield_now().await;
                    completed.fetch_add(1, Ordering::SeqCst);
                }
            });
    });

    assert_eq!(
        completed.load(Ordering::SeqCst),
        5,
        "unawaited root spawns must be polled to completion before block_on returns"
    );
    assert!(
        runtime.is_quiescent(),
        "drained runtime must be quiescent once block_on returned"
    );
}

/// Drain contract for `!Send` work: an unawaited `spawn_local` from the
/// root also completes before `block_on` returns, on the calling thread.
#[test]
fn current_thread_block_on_drains_unawaited_spawn_local_before_returning() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");
    let completed = Rc::new(Cell::new(0_u32));

    runtime.block_on(async {
        let cx = Cx::current().expect("root Cx is installed");
        let completed = Rc::clone(&completed);
        let _detached = cx
            .spawn_local(move |_| async move {
                for _ in 0..3 {
                    yield_now().await;
                }
                completed.set(completed.get() + 1);
            })
            .expect("current_thread root must accept a local task");
    });

    assert_eq!(
        completed.get(),
        1,
        "unawaited local root spawn must be polled to completion before block_on returns"
    );
    assert!(
        runtime.is_quiescent(),
        "drained runtime must be quiescent once block_on returned"
    );
}

/// Regression for the first caller-driven implementation (swept to main as
/// b07a58fd7, 2026-09-08): a `!Send` task spawned from the root, parked on
/// a cancel-aware mutex, aborted and joined — all inside one `block_on` —
/// must complete within a bound. In that implementation a local future
/// could end up in the thread-local store of a thread other than the one
/// executing the worker; the abort's cancel dispatch then found no future
/// and was dropped, so the join never resolved.
#[test]
fn current_thread_abort_of_parked_local_task_from_root_completes_within_bound() {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("build asupersync runtime");
        let typed_cancellation = runtime.block_on(async {
            let cx = Cx::current().expect("root Cx is installed");
            let mutex = Arc::new(Mutex::new(()));
            let holder = mutex
                .try_lock_owned()
                .expect("seed mutex must be available");
            let waiter_mutex = Arc::clone(&mutex);
            let mut waiter = cx
                .spawn_local(move |waiter_cx| async move {
                    OwnedMutexGuard::lock(waiter_mutex, &waiter_cx)
                        .await
                        .map(drop)
                })
                .expect("current_thread root must accept a local task");

            for _ in 0..256 {
                if mutex.waiters() == 1 {
                    break;
                }
                yield_now().await;
            }
            assert_eq!(
                mutex.waiters(),
                1,
                "local waiter must be genuinely parked before abort"
            );

            waiter.abort();
            let result = waiter.join(&cx).await;
            assert_eq!(
                mutex.waiters(),
                0,
                "abort must unlink the parked local waiter before the holder unlocks"
            );
            drop(holder);
            matches!(result, Ok(Err(LockError::Cancelled)))
        });
        let _ = tx.send(typed_cancellation);
    });

    let typed_cancellation = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("abort + join of a parked local task from the root must complete within 10 s");
    assert!(
        typed_cancellation,
        "abort of a parked local task must join as the mutex's typed cancellation"
    );
}

/// Proves the background worker thread has resumed the worker: a task
/// spawned through a handle from outside `block_on` runs and reports back.
fn wait_for_background_dispatch(runtime: &Runtime, what: &str) {
    let (tx, rx) = mpsc::channel();
    runtime.handle().spawn(async move {
        tx.send(()).expect("receiver alive");
    });
    rx.recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| panic!("background worker did not dispatch: {what}"));
}

/// Joins every handle from inside a fresh `block_on`, polling with a bound;
/// returns how many completed with the expected value.
fn join_all_within(
    runtime: &Runtime,
    handles: Vec<asupersync::runtime::TaskHandle<u32>>,
    bound: Duration,
) -> usize {
    runtime.block_on(async move {
        let deadline = Instant::now() + bound;
        let mut pending = handles;
        let mut completed = 0;
        while !pending.is_empty() && Instant::now() < deadline {
            let mut still_pending = Vec::with_capacity(pending.len());
            for mut handle in pending {
                match handle.try_join() {
                    Ok(Some(value)) => {
                        assert_eq!(value, 42, "surviving local task returned a wrong value");
                        completed += 1;
                    }
                    Ok(None) => still_pending.push(handle),
                    Err(error) => panic!("surviving local task failed: {error}"),
                }
            }
            pending = still_pending;
            if !pending.is_empty() {
                yield_now().await;
            }
        }
        completed
    })
}

/// CopperOak survive probe (2026-09-08), ported: a `!Send` task admitted
/// inside `block_on` and still pending when it returns; the background
/// worker resumes; the task is made ready and woken from outside; `block_on`
/// is re-entered and the join must complete. On the swept state the wake
/// was consumed on the background thread, which does not hold the future,
/// and dropped ("ready local task lost progress after worker handover").
#[test]
fn current_thread_local_task_survives_worker_handover() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");
    let started = Rc::new(Cell::new(false));
    let ready = Rc::new(Cell::new(false));
    let wake = Rc::new(RefCell::new(None::<Waker>));

    let handle = runtime.block_on(async {
        let cx = Cx::current().expect("root Cx is installed");
        let task_started = Rc::clone(&started);
        let task_ready = Rc::clone(&ready);
        let task_wake = Rc::clone(&wake);
        let handle = cx
            .spawn_local(move |_| async move {
                poll_fn(|ctx| {
                    task_started.set(true);
                    if task_ready.get() {
                        Poll::Ready(42_u32)
                    } else {
                        *task_wake.borrow_mut() = Some(ctx.waker().clone());
                        Poll::Pending
                    }
                })
                .await
            })
            .expect("current_thread root must accept a local task");
        while !started.get() {
            yield_now().await;
        }
        handle
    });
    assert!(started.get());
    assert!(
        !handle.is_finished(),
        "pending local task must survive the first block_on"
    );

    wait_for_background_dispatch(&runtime, "after the first block_on returned");
    ready.set(true);
    wake.borrow_mut()
        .take()
        .expect("pending task registered a waker")
        .wake();
    wait_for_background_dispatch(&runtime, "after the local wake");

    let completed = join_all_within(&runtime, vec![handle], Duration::from_secs(2));
    assert_eq!(
        completed, 1,
        "ready local task lost progress after worker handover"
    );
}

/// Same shape with more pending local tasks than the first implementation's
/// stranded-wake cap (256): every wake consumed on the background thread
/// must be preserved and honoured on re-entry.
#[test]
fn current_thread_more_than_256_stranded_local_wakes_survive_handover() {
    const LOCAL_TASKS: usize = 300;
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");
    let started = Rc::new(Cell::new(0_usize));
    let ready = Rc::new(Cell::new(false));
    let wakers = Rc::new(RefCell::new(Vec::<Waker>::with_capacity(LOCAL_TASKS)));

    let handles = runtime.block_on(async {
        let cx = Cx::current().expect("root Cx is installed");
        let mut handles = Vec::with_capacity(LOCAL_TASKS);
        for _ in 0..LOCAL_TASKS {
            let task_started = Rc::clone(&started);
            let task_ready = Rc::clone(&ready);
            let task_wakers = Rc::clone(&wakers);
            let mut registered = false;
            let handle = cx
                .spawn_local(move |_| async move {
                    poll_fn(|ctx| {
                        if !registered {
                            registered = true;
                            task_started.set(task_started.get() + 1);
                        }
                        if task_ready.get() {
                            Poll::Ready(42_u32)
                        } else {
                            task_wakers.borrow_mut().push(ctx.waker().clone());
                            Poll::Pending
                        }
                    })
                    .await
                })
                .expect("current_thread root must accept a local task");
            handles.push(handle);
        }
        while started.get() < LOCAL_TASKS {
            yield_now().await;
        }
        handles
    });
    assert_eq!(started.get(), LOCAL_TASKS);
    assert!(handles.iter().all(|handle| !handle.is_finished()));

    wait_for_background_dispatch(&runtime, "after the first block_on returned");
    ready.set(true);
    let woken = wakers.borrow_mut().drain(..).collect::<Vec<_>>();
    assert!(
        woken.len() >= LOCAL_TASKS,
        "every pending local task must have registered a waker"
    );
    for waker in woken {
        waker.wake();
    }
    wait_for_background_dispatch(&runtime, "after the local wakes");

    let completed = join_all_within(&runtime, handles, Duration::from_secs(5));
    assert_eq!(
        completed, LOCAL_TASKS,
        "local wakes consumed while the background thread ran the worker must not be lost"
    );
}

/// CopperOak nested probe (2026-09-08), ported: two distinct current-thread
/// runtimes nested on one thread. Both roots are real tasks and both root
/// records retire; on the swept state the inner root's `!Send` stub
/// displaced the outer's in the shared thread-local store, so the outer
/// runtime never became quiescent.
#[test]
fn current_thread_nested_distinct_runtimes_both_roots_retire() {
    let outer = RuntimeBuilder::current_thread()
        .build()
        .expect("build outer runtime");
    let inner = RuntimeBuilder::current_thread()
        .build()
        .expect("build inner runtime");
    let caller = thread::current().id();

    let value = outer.block_on(async {
        let outer_cx = Cx::current().expect("outer root Cx is installed");
        let outer_id = outer_cx.task_id();
        let (inner_id, inner_spawn_thread) = inner.block_on(async {
            let inner_cx = Cx::current().expect("inner root Cx is installed");
            let inner_id = inner_cx.task_id();
            let spawn_thread = Runtime::current_handle()
                .expect("inner runtime handle is installed")
                .spawn(async { thread::current().id() })
                .await;
            assert!(
                !inner.is_quiescent(),
                "inner root {inner_id:?} must be live inside its block_on"
            );
            (inner_id, spawn_thread)
        });
        assert_eq!(
            inner_spawn_thread, caller,
            "the inner runtime's spawn must run on the nesting thread"
        );
        assert!(
            inner.is_quiescent(),
            "inner root task record did not retire after the nested block_on"
        );
        assert!(
            !outer.is_quiescent(),
            "outer root {outer_id:?} must still be live after the inner returned"
        );
        assert_eq!(
            Cx::current().expect("outer root Cx is restored").task_id(),
            outer_id,
            "the outer root Cx must be restored after the nested block_on"
        );
        (outer_id, inner_id)
    });

    assert!(
        inner.is_quiescent(),
        "inner root task record did not retire (ids {value:?})"
    );
    assert!(
        outer.is_quiescent(),
        "outer root task record did not retire after nested runtime (ids {value:?})"
    );
}

/// Bounded post-root drain: a cancellation-blind self-waking task spawned
/// from the root must not keep `block_on` from returning.
#[test]
fn current_thread_block_on_returns_despite_cancellation_blind_self_waker() {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("build asupersync runtime");
        let polls = Arc::new(AtomicUsize::new(0));
        let value = runtime.block_on(async {
            let cx = Cx::current().expect("root Cx is installed");
            let polls = Arc::clone(&polls);
            let _detached = cx
                .spawn(move |_| async move {
                    loop {
                        polls.fetch_add(1, Ordering::Relaxed);
                        yield_now().await;
                    }
                })
                .expect("root Cx has spawn authority");
            42_u32
        });
        let _ = tx.send((value, polls.load(Ordering::Relaxed)));
        // Dropping the runtime signals shutdown; the self-waker yields
        // between polls, so the background worker exits at its next turn.
        drop(runtime);
    });

    let (value, polls) = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("block_on must return within 10 s despite a self-waking task");
    assert_eq!(value, 42);
    assert!(
        polls > 0,
        "the self-waking task must have been polled at least once by the drain"
    );
}

/// A real registered timer that is not ready must not make the post-root
/// drain wait for its deadline.
#[test]
fn current_thread_block_on_returns_with_a_timer_parked_local_task() {
    let (sent, received) = mpsc::channel();
    let caller = thread::spawn(move || {
        let timer = asupersync::time::TimerDriverHandle::with_wall_clock();
        let runtime = RuntimeBuilder::current_thread()
            .with_timer_driver(timer.clone())
            .build()
            .expect("current-thread runtime with a real timer");
        let task = runtime.block_on(async {
            let cx = Cx::current().expect("root Cx");
            let value = Rc::new(42);
            let task = cx
                .spawn_local(move |child| async move {
                    asupersync::time::sleep(child.now(), Duration::from_secs(3_600)).await;
                    *value
                })
                .expect("timer-parked local task");
            while timer.pending_count() == 0 {
                yield_now().await;
            }
            task
        });
        sent.send((task.is_finished(), timer.pending_count()))
            .expect("report before the timer deadline");
        drop(runtime);
    });
    let (finished, pending_timers) = received
        .recv_timeout(Duration::from_secs(10))
        .expect("block_on must return without waiting for a parked timer");
    caller.join().expect("caller shuts down");
    assert!(!finished, "the child must still be parked at root return");
    assert!(pending_timers > 0, "the real timer was registered");
}

/// A second caller must retain the caller-polled fallback while another OS
/// thread owns the worker, including for a self-waking !Send future.
#[test]
fn current_thread_concurrent_block_on_completes_without_taking_the_worker() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let owner_runtime = runtime.clone();
    let (entered, owner_entered) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let owner = thread::spawn(move || {
        owner_runtime.block_on(async {
            entered.send(()).unwrap();
            released
                .recv_timeout(Duration::from_secs(15))
                .expect("release the first caller");
            let caller = thread::current().id();
            let cx = Cx::current().expect("first caller retains root Cx");
            let mut child = cx.spawn_local(move |_| async move { caller }).unwrap();
            assert_eq!(child.join(&cx).await.unwrap(), caller);
        });
    });
    owner_entered
        .recv_timeout(Duration::from_secs(10))
        .expect("first caller acquired the worker");
    let second_runtime = runtime.clone();
    let (completed, completion) = mpsc::channel();
    let second = thread::spawn(move || {
        let caller = thread::current().id();
        let value = Rc::new(42);
        let observed = second_runtime.block_on(async {
            yield_now().await;
            (*value, thread::current().id())
        });
        completed.send((observed, caller)).unwrap();
    });
    let observed = completion.recv_timeout(Duration::from_secs(5));
    release
        .send(())
        .expect("release the first caller even on failure");
    owner.join().expect("first caller remains usable");
    second.join().expect("second caller completes");
    let ((value, actual), caller) = observed.expect("concurrent caller must not wait for the loan");
    assert_eq!(value, 42);
    assert_eq!(actual, caller, "fallback polls on the second caller");
}

/// Cancellation from a foreign thread cannot poll or destroy a parked
/// !Send future. Its owning caller must resume the drain to finish cleanup.
#[test]
fn current_thread_foreign_local_drain_times_out_then_owner_drains() {
    struct LocalDrop(Arc<AtomicUsize>, thread::ThreadId);
    impl Drop for LocalDrop {
        fn drop(&mut self) {
            assert_eq!(thread::current().id(), self.1);
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let dropped = Arc::new(AtomicUsize::new(0));
    let polls = Arc::new(AtomicUsize::new(0));
    let owner_drops = dropped.clone();
    let owner_polls = polls.clone();
    let (ready, parked) = mpsc::channel();
    let (resume, resumed) = mpsc::channel();
    let (finished, drained) = mpsc::channel();
    let owner = thread::spawn(move || {
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        let caller = thread::current().id();
        let marker = Rc::new(LocalDrop(owner_drops, caller));
        let child_polls = owner_polls.clone();
        let child = runtime.block_on(async {
            let cx = Cx::current().expect("root Cx");
            let child = cx
                .spawn_local(move |child_cx| async move {
                    let _marker = marker;
                    poll_fn(|_| {
                        assert_eq!(thread::current().id(), caller);
                        child_polls.fetch_add(1, Ordering::SeqCst);
                        if child_cx.checkpoint().is_err() {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                    .await;
                })
                .unwrap();
            while owner_polls.load(Ordering::SeqCst) == 0 {
                yield_now().await;
            }
            child
        });
        ready.send(runtime.clone()).unwrap();
        resumed.recv().expect("wait for foreign drain result");
        let outcome = runtime.drain_root_region(Duration::from_secs(2));
        finished.send((outcome, child.is_finished())).unwrap();
    });
    let runtime = parked
        .recv_timeout(Duration::from_secs(10))
        .expect("local task is parked on its owner");
    let before = polls.load(Ordering::SeqCst);
    let foreign_outcome = runtime.drain_root_region(Duration::from_millis(50));
    let after = polls.load(Ordering::SeqCst);
    let foreign_drops = dropped.load(Ordering::SeqCst);
    resume.send(()).unwrap();
    let owned_result = drained
        .recv_timeout(Duration::from_secs(10))
        .expect("owning caller completes the drain");
    owner.join().expect("owning caller finishes");
    assert_eq!(foreign_outcome, RootDrainOutcome::TimedOut);
    assert_eq!(before, after, "foreign drain cannot poll the local future");
    assert_eq!(
        foreign_drops, 0,
        "foreign drain cannot destroy the local future"
    );
    assert_eq!(owned_result, (RootDrainOutcome::Quiescent, true));
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

/// Re-entrancy: a root may call `block_on` on its own runtime again, to any
/// depth, and every level's spawns run on the calling thread and can be
/// awaited (the outer drive parks the worker for the nested call while it
/// polls its root). Also the compile-time regression for the `Send`-proof
/// depth of futures that capture a `RuntimeHandle`: this file compiles
/// under `-D warnings`, where `recursion_depth_exceeding_limit` is an error.
#[test]
fn current_thread_three_deep_nested_block_on_spawns_at_every_level() {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let caller = thread::current().id();
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("build asupersync runtime");
        let value = runtime.block_on(async {
            let level1 = Runtime::current_handle()
                .expect("runtime handle is installed")
                .spawn(async { thread::current().id() })
                .await;
            assert_eq!(level1, caller, "level 1 spawn left the calling thread");
            let inner = runtime.block_on(async {
                let level2 = Runtime::current_handle()
                    .expect("runtime handle is installed")
                    .spawn(async { thread::current().id() })
                    .await;
                assert_eq!(level2, caller, "level 2 spawn left the calling thread");
                let innermost = runtime.block_on(async {
                    let cx = Cx::current().expect("level 3 root Cx is installed");
                    let mut level3 = cx
                        .spawn(|_| async { thread::current().id() })
                        .expect("level 3 root Cx has spawn authority");
                    let level3 = level3.join(&cx).await.expect("level 3 task completes");
                    assert_eq!(level3, caller, "level 3 spawn left the calling thread");
                    40_u32
                });
                innermost + 1
            });
            assert!(
                !runtime.is_quiescent(),
                "the outer root must still be live after the nested calls returned"
            );
            inner + 1
        });
        let quiescent = runtime.is_quiescent();
        let _ = tx.send((value, quiescent));
    });

    let (value, quiescent) = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("three-deep nested block_on must complete within 10 s");
    assert_eq!(value, 42);
    assert!(
        quiescent,
        "every nested root record must retire once the outermost block_on returned"
    );
}

/// A same-runtime nested drive must admit local requests queued by its
/// outer root: the inner root may be waiting for exactly that child.
#[test]
fn current_thread_nested_block_on_joins_outer_pending_local_spawn() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");
    let caller = thread::current().id();
    let ran = Rc::new(Cell::new(false));

    runtime.block_on(async {
        let cx = Cx::current().expect("outer root Cx is installed");
        let task_ran = Rc::clone(&ran);
        let handle = cx
            .spawn_local(move |_| async move {
                assert_eq!(thread::current().id(), caller);
                task_ran.set(true);
                42_u32
            })
            .expect("outer root accepts a local task");
        assert!(!ran.get(), "the child must still be awaiting admission");

        // Self-waking bounded joins make the old hidden-request deadlock
        // fail with a count of zero instead of hanging the test process.
        let completed = join_all_within(&runtime, vec![handle], Duration::from_secs(2));
        assert_eq!(completed, 1, "nested drive hid the outer local request");
        assert_eq!(
            Cx::current().expect("outer Cx restored").task_id(),
            cx.task_id()
        );
        assert!(!runtime.is_quiescent(), "the outer root must remain live");
    });

    assert!(ran.get());
    assert!(runtime.is_quiescent(), "both root records must retire");
}

/// A caught nested panic returns the worker and restores the outer root's
/// context, including its authority to admit subsequent local work.
#[test]
fn current_thread_caught_nested_panic_restores_local_spawn_and_reentry() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");

    runtime.block_on(async {
        let cx = Cx::current().expect("outer root Cx is installed");
        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
            runtime.block_on(async {
                yield_now().await;
                panic!("nested root boom");
            })
        }));
        let payload = outcome.expect_err("nested root panic must propagate");
        assert_eq!(
            payload.downcast_ref::<&str>().copied(),
            Some("nested root boom")
        );
        assert_eq!(
            Cx::current().expect("outer Cx restored").task_id(),
            cx.task_id()
        );

        let local = Rc::new(42_u32);
        let handle = cx
            .spawn_local(move |_| async move { *local })
            .expect("outer root retains local spawn authority after nested panic");
        assert_eq!(
            join_all_within(&runtime, vec![handle], Duration::from_secs(2)),
            1
        );
        assert_eq!(runtime.block_on(async { 7_u8 }), 7);
        assert!(
            !runtime.is_quiescent(),
            "outer root remains live after recovery"
        );
    });

    assert_eq!(runtime.block_on(async { 9_u8 }), 9);
    assert!(runtime.is_quiescent(), "panicked nested root must retire");
}

/// Distinct runtimes share the thread's local-spawn lane, but must never
/// admit each other's pending local requests into the wrong task store.
#[test]
fn current_thread_nested_distinct_runtimes_preserve_pending_outer_local_spawn() {
    let outer = RuntimeBuilder::current_thread()
        .build()
        .expect("outer runtime");
    let inner = RuntimeBuilder::current_thread()
        .build()
        .expect("inner runtime");
    let ran = Rc::new(Cell::new(false));

    outer.block_on(async {
        let cx = Cx::current().expect("outer root Cx is installed");
        let task_ran = Rc::clone(&ran);
        let handle = cx
            .spawn_local(move |_| async move {
                task_ran.set(true);
                42_u32
            })
            .expect("outer root accepts a local task");
        inner.block_on(async {
            let inner_cx = Cx::current().expect("inner root Cx is installed");
            let local = Rc::new(42_u32);
            let mut task = inner_cx
                .spawn_local(move |_| async move { *local })
                .expect("inner root accepts its own local task");
            assert_eq!(
                task.join(&inner_cx).await.expect("inner child completes"),
                42
            );
            assert!(!ran.get(), "inner runtime must not admit the outer request");
        });
        assert!(
            !ran.get(),
            "outer request stays pending until the outer drive resumes"
        );
        assert_eq!(
            join_all_within(&outer, vec![handle], Duration::from_secs(2)),
            1
        );
    });

    assert!(ran.get());
    assert!(outer.is_quiescent());
    assert!(inner.is_quiescent());
}

/// Teardown: a `!Send` task admitted by this thread and still parked when
/// the runtime is dropped is dropped with it (abort-by-drop at teardown),
/// and the runtime's per-thread local store is retired, not leaked.
#[cfg(feature = "test-internals")]
#[test]
fn dropping_the_runtime_retires_the_caller_thread_local_store() {
    use asupersync::runtime::local::keyed_local_store_count;

    struct DropFlag(Rc<Cell<bool>>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    let stores_before = keyed_local_store_count();
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync runtime");
    let dropped = Rc::new(Cell::new(false));
    let started = Rc::new(Cell::new(false));

    runtime.block_on(async {
        let cx = Cx::current().expect("root Cx is installed");
        let flag = DropFlag(Rc::clone(&dropped));
        let task_started = Rc::clone(&started);
        let _parked = cx
            .spawn_local(move |_| async move {
                let _flag = flag;
                task_started.set(true);
                std::future::pending::<()>().await;
            })
            .expect("current_thread root must accept a local task");
        while !started.get() {
            yield_now().await;
        }
    });

    assert!(
        !dropped.get(),
        "a parked local task must stay alive after block_on returns"
    );
    assert_eq!(
        keyed_local_store_count(),
        stores_before + 1,
        "the runtime's local store must exist on the admitting thread"
    );

    drop(runtime);

    assert!(
        dropped.get(),
        "the parked local task must be dropped when the runtime is dropped"
    );
    assert_eq!(
        keyed_local_store_count(),
        stores_before,
        "the runtime's local store must be retired when the runtime is dropped"
    );
}

/// GH#85 / asupersync-8ynh18: an established descriptor must follow the
/// runtime polling it. Every peer waits for an actual Pending poll in the
/// receiving runtime before producing readiness. The outer watchdog only
/// bounds a broken test; no timer or self-wake can rescue the blocked read.
#[cfg(not(target_arch = "wasm32"))]
mod reactor_handoff {
    // block_on deliberately accepts caller-polled futures without Send bounds.
    #![allow(clippy::future_not_send)]

    use super::{Cx, RootDrainOutcome, Runtime, RuntimeBuilder, TaskInspectorConfig};
    use asupersync::io::{AsyncReadExt, AsyncWriteExt};
    use asupersync::net::{TcpStream, UdpSocket};
    use std::future::{Future, poll_fn};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::pin::pin;
    use std::sync::mpsc;
    use std::task::Poll;
    use std::thread;
    use std::time::Duration;

    const LIMIT: Duration = Duration::from_secs(10);

    fn bounded(scenario: impl FnOnce() + Send + 'static) {
        let (send, receive) = mpsc::channel();
        let worker = thread::spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(scenario));
            let _ = send.send(result);
        });
        let result = receive
            .recv_timeout(LIMIT)
            .expect("native reactor handoff did not finish within ten seconds");
        worker.join().expect("handoff thread");
        if let Err(payload) = result {
            resume_unwind(payload);
        }
    }

    fn matrix(scenario: fn(bool, bool)) {
        for current_thread in [true, false] {
            for sharded in [false, true] {
                bounded(move || scenario(current_thread, sharded));
            }
        }
    }

    fn build(current_thread: bool, sharded: bool) -> Runtime {
        let builder = if current_thread {
            RuntimeBuilder::current_thread()
        } else {
            RuntimeBuilder::new().worker_threads(2)
        };
        builder.with_sharded_state(sharded).build().unwrap()
    }

    fn retire(runtime: Runtime) {
        let report = runtime.shutdown_drained(LIMIT);
        assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
        assert_eq!(report.live_tasks, 0);
        assert_eq!(report.pending_spawns, 0);
        assert_eq!(report.pending_obligations, 0);
    }

    async fn park_once(future: impl Future) {
        let mut future = pin!(future);
        poll_fn(|cx| {
            assert!(
                future.as_mut().poll(cx).is_pending(),
                "the silent peer must make the first operation park"
            );
            Poll::Ready(())
        })
        .await;
    }

    async fn after_pending<F: Future>(future: F, go: mpsc::Sender<()>) -> F::Output {
        let mut future = pin!(future);
        let mut go = Some(go);
        poll_fn(|cx| {
            let result = future.as_mut().poll(cx);
            if let Some(go) = go.take() {
                assert!(result.is_pending(), "the receiving runtime must park first");
                go.send(())
                    .expect("release peer after reactor registration");
            }
            result
        })
        .await
    }

    fn peer_exchange(mut peer: impl Read + Write, go: mpsc::Receiver<()>) {
        go.recv_timeout(LIMIT).expect("readiness release");
        peer.write_all(b"pong").expect("peer payload");
        let mut reply = [0_u8; 4];
        peer.read_exact(&mut reply).expect("client acknowledgement");
        assert_eq!(&reply, b"ack!");
        let mut byte = [0_u8; 1];
        assert_eq!(peer.read(&mut byte).unwrap(), 0, "client descriptor closed");
    }

    fn tcp_peer() -> (SocketAddr, mpsc::Sender<()>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (send, receive) = mpsc::channel();
        let peer = thread::spawn(move || {
            let (peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(LIMIT)).unwrap();
            peer.set_write_timeout(Some(LIMIT)).unwrap();
            peer_exchange(peer, receive);
        });
        (address, send, peer)
    }

    async fn tcp_exchange(mut stream: TcpStream, go: mpsc::Sender<()>) {
        let mut bytes = [0_u8; 4];
        after_pending(stream.read_exact(&mut bytes), go)
            .await
            .unwrap();
        assert_eq!(&bytes, b"pong");
        stream.write_all(b"ack!").await.unwrap();
    }

    #[test]
    fn established_tcp_stream_reads_after_its_first_runtime_is_dropped() {
        matrix(|current_thread, sharded| {
            let (address, go, peer) = tcp_peer();
            let stream = thread::spawn(move || {
                let first = build(current_thread, sharded);
                let stream = first.block_on(async {
                    let mut stream = TcpStream::connect(address).await.unwrap();
                    let mut byte = [0_u8; 1];
                    park_once(stream.read(&mut byte)).await;
                    stream
                });
                // The root retired before block_on returned, but the runtime
                // is not quiescent: is_quiescent() also counts registered I/O
                // sources, and the parked read registered the stream with
                // this runtime's reactor. Dropping the runtime with that
                // registration live is the handoff under test.
                assert!(
                    first
                        .task_inspector(TaskInspectorConfig::default())
                        .list_tasks()
                        .is_empty(),
                    "the root retired before block_on returned"
                );
                assert!(
                    !first.is_quiescent(),
                    "the stream is still registered with the first reactor"
                );
                drop(first);
                stream
            })
            .join()
            .expect("first runtime was dropped before the handoff");
            let second = build(current_thread, sharded);
            second.block_on(tcp_exchange(stream, go));
            retire(second);
            peer.join().unwrap();
        });
    }

    #[test]
    fn established_tcp_stream_follows_a_nested_polling_runtime() {
        matrix(|current_thread, sharded| {
            let (address, go, peer) = tcp_peer();
            let first = build(true, sharded);
            first.block_on(async {
                let mut stream = TcpStream::connect(address).await.unwrap();
                let mut byte = [0_u8; 1];
                park_once(stream.read(&mut byte)).await;
                let first_task = Cx::current().unwrap().task_id();
                let second = build(current_thread, sharded);
                // A's worker is on loan to this outer root. It cannot poll
                // A's reactor while the synchronous nested drive runs B.
                second.block_on(tcp_exchange(stream, go));
                assert_eq!(Cx::current().unwrap().task_id(), first_task);
                retire(second);
            });
            retire(first);
            peer.join().unwrap();
        });
    }

    #[test]
    fn owned_and_reunited_tcp_halves_follow_a_nested_polling_runtime() {
        matrix(|current_thread, sharded| {
            for reunite in [false, true] {
                let (address, go, peer) = tcp_peer();
                let first = build(true, sharded);
                first.block_on(async {
                    let stream = TcpStream::connect(address).await.unwrap();
                    let (mut read, mut write) = stream.into_split();
                    let mut byte = [0_u8; 1];
                    park_once(read.read(&mut byte)).await;
                    let second = build(current_thread, sharded);
                    if reunite {
                        second.block_on(tcp_exchange(read.reunite(write).unwrap(), go));
                    } else {
                        second.block_on(async move {
                            let mut bytes = [0_u8; 4];
                            after_pending(read.read_exact(&mut bytes), go)
                                .await
                                .unwrap();
                            assert_eq!(&bytes, b"pong");
                            write.write_all(b"ack!").await.unwrap();
                        });
                    }
                    retire(second);
                });
                retire(first);
                peer.join().unwrap();
            }
        });
    }

    #[test]
    fn udp_socket_follows_a_nested_polling_runtime() {
        matrix(|current_thread, sharded| {
            let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let address = raw.local_addr().unwrap();
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            peer.set_read_timeout(Some(LIMIT)).unwrap();
            let peer_address = peer.local_addr().unwrap();
            let (send, receive) = mpsc::channel();
            let peer = thread::spawn(move || {
                receive.recv_timeout(LIMIT).unwrap();
                peer.send_to(b"pong", address).unwrap();
                let mut reply = [0_u8; 4];
                assert_eq!(peer.recv_from(&mut reply).unwrap(), (4, address));
                assert_eq!(&reply, b"ack!");
            });
            let first = build(true, sharded);
            first.block_on(async {
                let mut socket = UdpSocket::from_std(raw).unwrap();
                let mut bytes = [0_u8; 4];
                park_once(socket.recv_from(&mut bytes)).await;
                let second = build(current_thread, sharded);
                second.block_on(async move {
                    let received = after_pending(socket.recv_from(&mut bytes), send)
                        .await
                        .unwrap();
                    assert_eq!(received, (4, peer_address));
                    assert_eq!(&bytes, b"pong");
                    assert_eq!(socket.send_to(b"ack!", peer_address).await.unwrap(), 4);
                });
                retire(second);
            });
            retire(first);
            peer.join().unwrap();
        });
    }

    #[test]
    fn tcp_listener_follows_a_nested_polling_runtime() {
        matrix(|current_thread, sharded| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let listener = asupersync::net::TcpListener::from_std(listener).unwrap();
            let (send, receive) = mpsc::channel();
            let peer = thread::spawn(move || {
                receive.recv_timeout(LIMIT).unwrap();
                let mut peer = std::net::TcpStream::connect(address).unwrap();
                peer.set_read_timeout(Some(LIMIT)).unwrap();
                peer.write_all(b"pong").unwrap();
                let mut reply = [0_u8; 4];
                peer.read_exact(&mut reply).unwrap();
                assert_eq!(&reply, b"ack!");
                assert_eq!(peer.read(&mut reply).unwrap(), 0);
            });
            let first = build(true, sharded);
            first.block_on(async {
                park_once(listener.accept()).await;
                let second = build(current_thread, sharded);
                second.block_on(async move {
                    let (mut stream, _) = after_pending(listener.accept(), send).await.unwrap();
                    let mut bytes = [0_u8; 4];
                    stream.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(&bytes, b"pong");
                    stream.write_all(b"ack!").await.unwrap();
                });
                retire(second);
            });
            retire(first);
            peer.join().unwrap();
        });
    }

    #[cfg(unix)]
    fn unix_peer() -> (
        asupersync::net::unix::UnixStream,
        mpsc::Sender<()>,
        thread::JoinHandle<()>,
    ) {
        let (stream, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(LIMIT)).unwrap();
        peer.set_write_timeout(Some(LIMIT)).unwrap();
        let (send, receive) = mpsc::channel();
        let peer = thread::spawn(move || peer_exchange(peer, receive));
        (
            asupersync::net::unix::UnixStream::from_std(stream).unwrap(),
            send,
            peer,
        )
    }

    #[cfg(unix)]
    #[test]
    fn unix_stream_follows_a_nested_polling_runtime() {
        matrix(|current_thread, sharded| {
            let (mut stream, go, peer) = unix_peer();
            let first = build(true, sharded);
            first.block_on(async {
                // UnixStream also implements std::io::{Read, Write}, which this
                // module imports for its blocking peers: name the async traits.
                let mut byte = [0_u8; 1];
                park_once(AsyncReadExt::read(&mut stream, &mut byte)).await;
                let second = build(current_thread, sharded);
                second.block_on(async move {
                    let mut bytes = [0_u8; 4];
                    after_pending(AsyncReadExt::read_exact(&mut stream, &mut bytes), go)
                        .await
                        .unwrap();
                    assert_eq!(&bytes, b"pong");
                    AsyncWriteExt::write_all(&mut stream, b"ack!")
                        .await
                        .unwrap();
                });
                retire(second);
            });
            retire(first);
            peer.join().unwrap();
        });
    }

    #[cfg(unix)]
    #[test]
    fn owned_and_reunited_unix_halves_follow_a_nested_polling_runtime() {
        matrix(|current_thread, sharded| {
            for reunite in [false, true] {
                let (stream, go, peer) = unix_peer();
                let first = build(true, sharded);
                first.block_on(async {
                    let (mut read, mut write) = stream.into_split();
                    let mut byte = [0_u8; 1];
                    park_once(read.read(&mut byte)).await;
                    let second = build(current_thread, sharded);
                    second.block_on(async move {
                        let mut bytes = [0_u8; 4];
                        if reunite {
                            let mut stream = read.reunite(write).unwrap();
                            after_pending(AsyncReadExt::read_exact(&mut stream, &mut bytes), go)
                                .await
                                .unwrap();
                            assert_eq!(&bytes, b"pong");
                            AsyncWriteExt::write_all(&mut stream, b"ack!")
                                .await
                                .unwrap();
                        } else {
                            after_pending(read.read_exact(&mut bytes), go)
                                .await
                                .unwrap();
                            assert_eq!(&bytes, b"pong");
                            write.write_all(b"ack!").await.unwrap();
                        }
                    });
                    retire(second);
                });
                retire(first);
                peer.join().unwrap();
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn async_fd_follows_a_nested_polling_runtime() {
        use asupersync::io::unix::AsyncFd;
        use asupersync::runtime::reactor::Interest;

        matrix(|current_thread, sharded| {
            let (stream, peer) = std::os::unix::net::UnixStream::pair().unwrap();
            stream.set_nonblocking(true).unwrap();
            peer.set_read_timeout(Some(LIMIT)).unwrap();
            let (go, receive) = mpsc::channel();
            let peer = thread::spawn(move || peer_exchange(peer, receive));
            let fd = AsyncFd::new(stream).unwrap();
            let first = build(true, sharded);
            first.block_on(async {
                park_once(fd.readable()).await;
                let second = build(current_thread, sharded);
                second.block_on(async move {
                    let mut bytes = [0_u8; 4];
                    let mut read = 0;
                    after_pending(fd.readable(), go).await.unwrap();
                    while read < bytes.len() {
                        let n = fd
                            .async_io(Interest::READABLE, |mut stream| {
                                stream.read(&mut bytes[read..])
                            })
                            .await
                            .unwrap();
                        assert_ne!(n, 0, "peer must deliver the complete payload");
                        read += n;
                    }
                    assert_eq!(&bytes, b"pong");
                    let mut written = 0;
                    while written < 4 {
                        let n = fd
                            .async_io(Interest::WRITABLE, |mut stream| {
                                stream.write(&b"ack!"[written..])
                            })
                            .await
                            .unwrap();
                        assert_ne!(n, 0, "acknowledgement must make progress");
                        written += n;
                    }
                });
                retire(second);
            });
            retire(first);
            peer.join().unwrap();
        });
    }
}
