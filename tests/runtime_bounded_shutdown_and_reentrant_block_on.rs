//! Regression coverage for runtime-teardown/entry contracts:
//!
//! 1. Bounded shutdown (#60): ordinary `Runtime` drop joins worker threads
//!    without a bound, so a future that blocks inside `poll` wedges runtime
//!    destruction forever. `Runtime::shutdown_timeout` / `shutdown_background`
//!    are the bounded alternatives and must return within their bound even
//!    when a worker never comes back.
//!
//! 2. Nested/re-entrant current-thread `block_on` (#56): timers registered by
//!    a future polled under a nested `rt_b.block_on(...)` (entered from inside
//!    another runtime's `block_on`, then re-entered on the same runtime) must
//!    still fire; the park loop must pump the innermost registration set
//!    instead of parking forever.
//!
//! 3. Last-owner teardown: a worker may release the last `Runtime` or strong
//!    `RuntimeHandle`, including while unwinding. Teardown must retain and join
//!    every worker without waiting for the current thread inside its own poll
//!    or blocking closure.
//!
//! The blocked-worker tests intentionally leak a detached worker thread (it
//! is parked on a channel that never receives); that is the exact scenario
//! the bounded API exists for, and the leaked thread holds only its own
//! runtime's retained state.

use asupersync::runtime::RuntimeBuilder;
use std::future::Future;
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn current_thread_browser_host_keeps_entry_and_pump_ownership_separate() {
    use asupersync::runtime::{BrowserHostServices, JoinError, RootDrainOutcome};
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    const NAME: &str = "current_thread_browser_host_keeps_entry_and_pump_ownership_separate";
    const CHILD: &str = "ASUPERSYNC_CURRENT_THREAD_BROWSER_ENTRY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        run_teardown_child(
            NAME,
            CHILD,
            "browser-current-thread: task queued before entry",
            "browser-current-thread: entry returned; pump progressed; state released",
        );
        return;
    }

    struct Capture(Rc<Cell<usize>>);
    impl Drop for Capture {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .browser_host_services(Arc::new(BrowserHostServices::new()))
        .build()
        .expect("current-thread builder with browser-owned worker");
    let retained_state = Arc::downgrade(&runtime.resource_monitor());
    let pump = runtime
        .browser_pump()
        .expect("browser pump owns the worker");
    let polls = Rc::new(Cell::new(0));
    let polled = Rc::clone(&polls);
    let local = runtime.spawn_local(async move {
        polled.set(polled.get() + 1);
        Rc::new(41_u32)
    });
    assert!(!local.is_finished());
    assert_eq!(polls.get(), 0, "the explicit pump has not run yet");
    println!("browser-current-thread: task queued before entry");

    // Before the fix, even this ready future waited forever for a worker
    // handover from a nonexistent native background thread.
    assert_eq!(runtime.block_on(async { 7_u32 }), 7);
    assert_eq!(polls.get(), 0, "block_on must not take the pump's worker");
    assert!(!local.is_finished());
    assert!(pump.step());
    assert_eq!(polls.get(), 1);
    assert_eq!(*runtime.block_on(local).expect("pumped local result"), 41);

    // Reentrant entry still restores its caller's task context. The browser
    // worker remains exclusively pump-owned at both depths.
    let nested = runtime.block_on(async {
        let outer = asupersync::Cx::current().expect("outer entry context");
        let value = runtime.block_on(async { Rc::new(9_u32) });
        assert_eq!(
            asupersync::Cx::current()
                .expect("restored context")
                .task_id(),
            outer.task_id()
        );
        value
    });
    assert_eq!(*nested, 9);

    let drops = Rc::new(Cell::new(0));
    let capture = Capture(Rc::clone(&drops));
    let polled = Rc::clone(&polls);
    let mut parked = runtime.spawn_local(async move {
        let _capture = capture;
        polled.set(polled.get() + 1);
        std::future::pending::<u8>().await
    });
    assert!(pump.step());
    assert_eq!(
        polls.get(),
        2,
        "the pending local future was actually polled"
    );
    assert!(!parked.is_finished());
    assert_eq!(drops.get(), 0);
    assert_eq!(
        runtime.drain_root_region(Duration::ZERO),
        RootDrainOutcome::TimedOut,
        "a borrowed drain must not wait for a nonexistent worker handover"
    );
    drop(runtime);
    assert_eq!(
        drops.get(),
        1,
        "teardown retires the pump-owned local future"
    );
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(
        std::pin::Pin::new(&mut parked).poll(&mut context),
        Poll::Ready(Err(JoinError::Cancelled(reason))) if reason.is_shutdown()
    ));
    assert_eq!(pump.run_until_idle(), 0);
    assert_runtime_state_released(&retained_state);
    println!("browser-current-thread: entry returned; pump progressed; state released");
}

#[test]
fn browser_runtime_drop_cancels_queued_and_parked_local_tasks() {
    use asupersync::runtime::{BrowserHostServices, JoinError};
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    struct Capture(Rc<Cell<usize>>);
    impl Drop for Capture {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    let runtime = RuntimeBuilder::new()
        .worker_threads(1)
        .browser_host_services(Arc::new(BrowserHostServices::new()))
        .build()
        .expect("browser runtime");
    let pump = runtime.browser_pump().expect("browser pump");
    let drops = Rc::new(Cell::new(0));
    let polls = Rc::new(Cell::new(0));
    let capture = Capture(Rc::clone(&drops));
    let polled = Rc::clone(&polls);
    let parked = runtime.spawn_local(async move {
        let _capture = capture;
        polled.set(polled.get() + 1);
        std::future::pending::<u8>().await
    });
    assert!(pump.step());
    assert_eq!(polls.get(), 1, "first task reached its Pending boundary");
    assert!(!parked.is_finished());

    let capture = Capture(Rc::clone(&drops));
    let polled = Rc::clone(&polls);
    let queued = runtime.spawn_local(async move {
        let _capture = capture;
        polled.set(polled.get() + 1);
        std::future::pending::<u8>().await
    });
    assert!(!queued.is_finished());
    assert_eq!(drops.get(), 0);
    let native = RuntimeBuilder::current_thread()
        .build()
        .expect("nested native runtime");
    native.block_on(async {
        drop(runtime);
        assert!(
            queued.is_finished(),
            "nested drive must not hide the browser queue"
        );
        assert!(
            parked.is_finished(),
            "nested drive must not retain the browser store"
        );
    });

    assert_eq!(polls.get(), 1, "shutdown must not invoke the queued future");
    assert_eq!(drops.get(), 2, "both local captures must be released");
    let mut context = Context::from_waker(Waker::noop());
    for mut handle in [parked, queued] {
        assert!(handle.is_finished(), "shutdown must publish the local join");
        assert!(matches!(
            std::pin::Pin::new(&mut handle).poll(&mut context),
            Poll::Ready(Err(JoinError::Cancelled(reason))) if reason.is_shutdown()
        ));
        assert_eq!(
            std::pin::Pin::new(&mut handle).poll(&mut context),
            Poll::Ready(Err(JoinError::PolledAfterCompletion))
        );
    }
    assert_eq!(pump.run_until_idle(), 0);
}

#[test]
fn browser_pumps_preserve_local_admission_and_shutdown_ownership() {
    use asupersync::runtime::{BrowserHostServices, JoinError};
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    let build = || {
        RuntimeBuilder::new()
            .worker_threads(1)
            .browser_host_services(Arc::new(BrowserHostServices::new()))
            .build()
            .expect("browser runtime")
    };
    let first = build();
    let second = build();
    let first_polls = Rc::new(Cell::new(0));
    let polled = Rc::clone(&first_polls);
    let mut first_join = first.spawn_local(async move {
        polled.set(polled.get() + 1);
        1_u8
    });
    let mut second_join = second.spawn_local(async { 2_u8 });

    // A native current-thread drive must leave these requests available only
    // to their respective browser runtimes.
    let native = RuntimeBuilder::current_thread()
        .build()
        .expect("native runtime");
    native.block_on(async {});
    drop(native);

    let pump = second.browser_pump().expect("second pump");
    assert_eq!(pump.run_until_idle(), 1, "only the second runtime may run");
    assert_eq!(first_polls.get(), 0);
    assert!(!first_join.is_finished());
    let mut context = Context::from_waker(Waker::noop());
    assert_eq!(
        std::pin::Pin::new(&mut second_join).poll(&mut context),
        Poll::Ready(Ok(2))
    );

    let mut survivor = second.spawn_local(async { 3_u8 });
    drop(first);
    assert_eq!(first_polls.get(), 0);
    assert!(matches!(
        std::pin::Pin::new(&mut first_join).poll(&mut context),
        Poll::Ready(Err(JoinError::Cancelled(reason))) if reason.is_shutdown()
    ));
    assert!(
        !survivor.is_finished(),
        "the other runtime retains its request"
    );
    assert_eq!(pump.run_until_idle(), 1);
    assert_eq!(
        std::pin::Pin::new(&mut survivor).poll(&mut context),
        Poll::Ready(Ok(3))
    );
}

#[test]
fn browser_local_requests_keep_fifo_across_nested_native_drive() {
    use asupersync::runtime::BrowserHostServices;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;

    let browser = RuntimeBuilder::new()
        .worker_threads(1)
        .browser_host_services(Arc::new(BrowserHostServices::new()))
        .build()
        .expect("browser runtime");
    let order = Rc::new(RefCell::new(Vec::new()));
    let recorded = Rc::clone(&order);
    let first = browser.spawn_local(async move { recorded.borrow_mut().push(1) });
    let native = RuntimeBuilder::current_thread()
        .build()
        .expect("native runtime");
    let recorded = Rc::clone(&order);
    let mut second = None;
    native.block_on(async {
        second = Some(browser.spawn_local(async move { recorded.borrow_mut().push(2) }));
    });
    let second = second.expect("browser request queued during the native drive");
    assert!(!first.is_finished());
    assert!(!second.is_finished());
    let pump = browser.browser_pump().expect("browser pump");
    assert_eq!(pump.run_until_idle(), 2);
    assert_eq!(*order.borrow(), vec![1, 2]);
    assert!(first.is_finished());
    assert!(second.is_finished());
}

#[test]
fn browser_shutdown_retires_a_parked_send_task_with_a_retained_pump() {
    use asupersync::runtime::{BrowserHostServices, JoinError};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    struct Capture(Arc<AtomicUsize>);
    impl Drop for Capture {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let runtime = RuntimeBuilder::new()
        .worker_threads(1)
        .browser_host_services(Arc::new(BrowserHostServices::new()))
        .build()
        .expect("browser runtime");
    let pump = runtime.browser_pump().expect("browser pump");
    let drops = Arc::new(AtomicUsize::new(0));
    let polls = Arc::new(AtomicUsize::new(0));
    let capture = Capture(Arc::clone(&drops));
    let polled = Arc::clone(&polls);
    let mut handle = runtime.handle().spawn_checked(async move {
        let _capture = capture;
        polled.fetch_add(1, Ordering::SeqCst);
        std::future::pending::<u8>().await
    });
    assert!(pump.step());
    assert_eq!(polls.load(Ordering::SeqCst), 1);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert!(!handle.is_finished());

    drop(runtime);

    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(handle.is_finished());
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(
        std::pin::Pin::new(&mut handle).poll(&mut context),
        Poll::Ready(Err(JoinError::Cancelled(reason))) if reason.is_shutdown()
    ));
    assert_eq!(pump.run_until_idle(), 0);
}

#[test]
fn browser_shutdown_during_local_poll_retires_the_returned_pending_future() {
    use asupersync::runtime::{BrowserHostServices, JoinError};
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    struct Capture(Rc<Cell<usize>>);
    impl Drop for Capture {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    let runtime = RuntimeBuilder::new()
        .worker_threads(1)
        .browser_host_services(Arc::new(BrowserHostServices::new()))
        .build()
        .expect("browser runtime");
    let pump = runtime.browser_pump().expect("browser pump");
    let drops = Rc::new(Cell::new(0));
    let polls = Rc::new(Cell::new(0));
    let capture = Capture(Rc::clone(&drops));
    let polled = Rc::clone(&polls);
    let last_owner = runtime.clone();
    let mut handle = runtime.spawn_local(async move {
        let _capture = capture;
        polled.set(polled.get() + 1);
        drop(last_owner);
        std::future::pending::<u8>().await
    });
    drop(runtime);
    assert_eq!(polls.get(), 0);
    assert_eq!(drops.get(), 0);
    assert!(!handle.is_finished());

    assert!(
        pump.step(),
        "the task ran the runtime destructor during its poll"
    );

    assert_eq!(polls.get(), 1);
    assert_eq!(
        drops.get(),
        1,
        "the returned Pending future must be retired"
    );
    assert!(handle.is_finished());
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(
        std::pin::Pin::new(&mut handle).poll(&mut context),
        Poll::Ready(Err(JoinError::Cancelled(reason))) if reason.is_shutdown()
    ));
    assert_eq!(pump.run_until_idle(), 0);
}

/// A teardown regression must not strand the test harness if destruction
/// deadlocks. This guard owns only the subprocess created by this test.
struct TeardownChild(Option<std::process::Child>);

impl Drop for TeardownChild {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut()
            && child.try_wait().ok().flatten().is_none()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn last_runtime_owner_dropped_on_worker_finishes_without_self_join() {
    const NAME: &str = "last_runtime_owner_dropped_on_worker_finishes_without_self_join";
    const CHILD: &str = "ASUPERSYNC_LAST_OWNER_TEARDOWN_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let (stopped_tx, stopped_rx) = mpsc::channel();
        let runtime = RuntimeBuilder::new()
            .worker_threads(2)
            .blocking_threads(0, 0)
            .on_thread_stop(move || {
                stopped_tx
                    .send(std::thread::current().id())
                    .expect("teardown observer remains alive");
            })
            .build()
            .expect("build two-worker runtime");
        let retained_state = std::sync::Arc::downgrade(&runtime.resource_monitor());
        let owner = runtime.clone();
        let cx = runtime.request_cx_with_budget(asupersync::types::Budget::INFINITE);
        let (release_tx, mut release_rx) = asupersync::channel::oneshot::channel();
        let (parked_tx, parked_rx) = mpsc::channel();
        let (dropped_tx, dropped_rx) = mpsc::channel();
        let join = runtime.handle().spawn(async move {
            let mut parked_tx = Some(parked_tx);
            let mut release = std::pin::pin!(release_rx.recv(&cx));
            std::future::poll_fn(|context| {
                let result = release.as_mut().poll(context);
                if result.is_pending()
                    && let Some(sender) = parked_tx.take()
                {
                    sender
                        .send(std::thread::current().id())
                        .expect("parent observes the actual Pending boundary");
                }
                result
            })
            .await
            .expect("parent releases the parked owner");
            // The parent has already dropped its Runtime. This is the last
            // strong owner, and destruction happens inside an actual poll.
            drop(owner);
            dropped_tx.send(()).expect("report completed owner drop");
            42_u32
        });
        let worker = parked_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("task reached Pending before ownership transfer");
        assert_ne!(worker, std::thread::current().id());
        println!("last-owner: held Pending on {worker:?}");
        drop(runtime);
        release_tx.send_blocking(()).expect("release owned task");
        dropped_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("last owner drop must return without a self-join panic");
        let first = stopped_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("first worker exits its run loop");
        let second = stopped_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("second worker exits its run loop");
        assert_ne!(first, second, "both distinct workers must stop");
        assert!(
            join.is_finished(),
            "the owned task reaches a terminal result"
        );
        let mut join = std::pin::pin!(join);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert_eq!(join.as_mut().poll(&mut context), std::task::Poll::Ready(42));
        assert_runtime_state_released(&retained_state);
        println!("last-owner: drop returned; task result=42; stopped workers=2");
        return;
    }

    run_teardown_child(
        NAME,
        CHILD,
        "last-owner: held Pending on ",
        "last-owner: drop returned; task result=42; stopped workers=2",
    );
}

#[test]
fn last_runtime_handle_owner_dropped_during_worker_unwind_finishes_teardown() {
    const NAME: &str = "last_runtime_handle_owner_dropped_during_worker_unwind_finishes_teardown";
    const CHILD: &str = "ASUPERSYNC_LAST_HANDLE_UNWIND_TEARDOWN_CHILD";
    const PANIC: &str = "intentional last runtime handle owner unwind";
    if std::env::var_os(CHILD).is_some() {
        struct LastOwner {
            handle: Option<asupersync::runtime::RuntimeHandle>,
            dropped: mpsc::Sender<()>,
        }

        impl Drop for LastOwner {
            fn drop(&mut self) {
                drop(self.handle.take());
                self.dropped
                    .send(())
                    .expect("report owner drop during unwind");
            }
        }

        let (stopped_tx, stopped_rx) = mpsc::channel();
        let runtime = RuntimeBuilder::new()
            .worker_threads(2)
            .blocking_threads(0, 0)
            .on_thread_stop(move || {
                stopped_tx
                    .send(std::thread::current().id())
                    .expect("teardown observer remains alive");
            })
            .build()
            .expect("build two-worker runtime");
        let retained_state = std::sync::Arc::downgrade(&runtime.resource_monitor());
        let cx = runtime.request_cx_with_budget(asupersync::types::Budget::INFINITE);
        let (release_tx, mut release_rx) = asupersync::channel::oneshot::channel();
        let (parked_tx, parked_rx) = mpsc::channel();
        let (dropped_tx, dropped_rx) = mpsc::channel();
        let owner = LastOwner {
            handle: Some(runtime.handle()),
            dropped: dropped_tx,
        };
        let join = runtime.handle().spawn(async move {
            let _owner = owner;
            let mut parked_tx = Some(parked_tx);
            let mut release = std::pin::pin!(release_rx.recv(&cx));
            std::future::poll_fn(|context| {
                let result = release.as_mut().poll(context);
                if result.is_pending()
                    && let Some(sender) = parked_tx.take()
                {
                    sender
                        .send(std::thread::current().id())
                        .expect("parent observes the actual Pending boundary");
                }
                result
            })
            .await
            .expect("parent releases the parked owner");
            panic!("{PANIC}");
        });
        let worker = parked_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("task reached Pending before ownership transfer");
        assert_ne!(worker, std::thread::current().id());
        println!("last-handle-unwind: held Pending on {worker:?}");
        drop(runtime);
        release_tx.send_blocking(()).expect("release owned task");
        dropped_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("last handle drop must return while unwinding");
        let first = stopped_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("first worker exits its run loop");
        let second = stopped_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("second worker exits its run loop");
        assert_ne!(first, second, "both distinct workers must stop");
        assert!(join.is_finished(), "the panicked task is terminal");
        let mut join = std::pin::pin!(join);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            join.as_mut().poll(&mut context)
        }))
        .expect_err("join must preserve the original task panic");
        let message = panic
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| panic.downcast_ref::<String>().map(String::as_str));
        assert_eq!(message, Some(PANIC));
        assert_runtime_state_released(&retained_state);
        println!("last-handle-unwind: original panic preserved; stopped workers=2; state released");
        return;
    }

    run_teardown_child(
        NAME,
        CHILD,
        "last-handle-unwind: held Pending on ",
        "last-handle-unwind: original panic preserved; stopped workers=2; state released",
    );
}

fn assert_runtime_state_released<T>(state: &std::sync::Weak<T>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while state.strong_count() != 0 {
        assert!(Instant::now() < deadline, "teardown retained runtime state");
        std::thread::yield_now();
    }
}

fn run_teardown_child(name: &str, child_env: &str, parked_marker: &str, done_marker: &str) {
    let mut child = TeardownChild(Some(
        std::process::Command::new(std::env::current_exe().expect("current test executable"))
            .args(["--exact", name, "--nocapture"])
            .env(child_env, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn owned teardown regression child"),
    ));
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        if child.0.as_mut().unwrap().try_wait().unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "owned teardown child timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
    let output = child.0.take().unwrap().wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!("{stdout}");
    eprintln!("{stderr}");
    assert!(
        output.status.success(),
        "teardown child failed: {}",
        output.status
    );
    assert!(stdout.contains("1 passed; 0 failed; 0 ignored;"));
    assert!(stdout.contains(parked_marker));
    assert!(stdout.contains(done_marker));
}

#[test]
fn caller_thread_last_owner_drop_joins_workers_and_releases_state() {
    let (stopped_tx, stopped_rx) = mpsc::channel();
    let runtime = RuntimeBuilder::new()
        .worker_threads(2)
        .blocking_threads(0, 0)
        .on_thread_stop(move || {
            stopped_tx
                .send(std::thread::current().id())
                .expect("teardown observer remains alive");
        })
        .build()
        .expect("build two-worker runtime");
    let retained_state = std::sync::Arc::downgrade(&runtime.resource_monitor());
    assert_eq!(
        runtime.block_on(runtime.handle().spawn(async { 42_u32 })),
        42
    );
    drop(runtime);

    let first = stopped_rx.try_recv().expect("first worker already stopped");
    let second = stopped_rx
        .try_recv()
        .expect("second worker already stopped");
    assert_ne!(first, second, "caller-thread drop joins both workers");
    assert_eq!(retained_state.strong_count(), 0);
}

#[test]
fn last_runtime_handle_owner_dropped_on_blocking_worker_finishes_teardown() {
    const NAME: &str = "last_runtime_handle_owner_dropped_on_blocking_worker_finishes_teardown";
    const CHILD: &str = "ASUPERSYNC_LAST_BLOCKING_OWNER_TEARDOWN_CHILD";
    if std::env::var_os(CHILD).is_some() {
        assert_blocking_worker_last_owner_teardown(false);
        return;
    }

    run_teardown_child(
        NAME,
        CHILD,
        "last-blocking-owner: held release gate on ",
        "last-blocking-owner: result=42; stopped workers=3; state released",
    );
}

#[test]
fn last_runtime_handle_owner_dropped_during_blocking_unwind_finishes_teardown() {
    const NAME: &str = "last_runtime_handle_owner_dropped_during_blocking_unwind_finishes_teardown";
    const CHILD: &str = "ASUPERSYNC_LAST_BLOCKING_UNWIND_TEARDOWN_CHILD";
    if std::env::var_os(CHILD).is_some() {
        assert_blocking_worker_last_owner_teardown(true);
        return;
    }

    run_teardown_child(
        NAME,
        CHILD,
        "last-blocking-owner: held release gate on ",
        "last-blocking-owner: unwind completed; stopped workers=3; state released",
    );
}

fn assert_blocking_worker_last_owner_teardown(unwind: bool) {
    struct LastOwner {
        handle: Option<asupersync::runtime::RuntimeHandle>,
        dropped: mpsc::Sender<(std::thread::ThreadId, bool)>,
    }

    impl Drop for LastOwner {
        fn drop(&mut self) {
            drop(self.handle.take());
            self.dropped
                .send((std::thread::current().id(), std::thread::panicking()))
                .expect("report owner drop before worker teardown completes");
        }
    }

    let stop_gate = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let worker_stop_gate = std::sync::Arc::clone(&stop_gate);
    let (stopped_tx, stopped_rx) = mpsc::channel();
    let runtime = RuntimeBuilder::new()
        .worker_threads(2)
        .blocking_threads(1, 1)
        .on_thread_stop(move || {
            stopped_tx
                .send(std::thread::current().id())
                .expect("teardown observer remains alive");
            let (lock, changed) = &*worker_stop_gate;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = changed.wait(released).unwrap();
            }
        })
        .build()
        .expect("build runtime with one blocking worker");
    let retained_state = std::sync::Arc::downgrade(&runtime.resource_monitor());
    let (dropped_tx, dropped_rx) = mpsc::channel();
    let owner = LastOwner {
        handle: Some(runtime.handle()),
        dropped: dropped_tx,
    };
    let (release_tx, release_rx) = mpsc::sync_channel(0);
    let (parked_tx, parked_rx) = mpsc::channel();
    let (result_tx, result_rx) = mpsc::channel();
    let join = runtime
        .spawn_blocking(move || {
            let owner = owner;
            assert_eq!(release_rx.try_recv(), Err(mpsc::TryRecvError::Empty));
            parked_tx
                .send(std::thread::current().id())
                .expect("parent observes the held blocking owner");
            release_rx
                .recv()
                .expect("parent releases the blocking owner");
            assert!(
                !unwind,
                "intentional last runtime handle unwind on blocking worker"
            );
            drop(owner);
            result_tx.send(42_u32).expect("report completed owner drop");
        })
        .expect("blocking pool is enabled");
    let worker = parked_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("blocking closure holds the final owner behind its release gate");
    assert_ne!(worker, std::thread::current().id());
    println!("last-blocking-owner: held release gate on {worker:?}; unwind={unwind}");
    drop(runtime);
    release_tx.send(()).expect("release owned blocking task");

    // Prove teardown is in progress but no worker can finish its stop hook.
    // Inline teardown cannot return through drop(owner) in this state: it
    // waits to join those workers. This detects the dependency cycle without
    // a timing threshold tied to BlockingPool's five-second drop timeout.
    let first_stopped = stopped_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("a worker reaches the held stop hook");
    let dropped = dropped_rx.recv_timeout(Duration::from_secs(10));
    let state_retained = retained_state.strong_count() != 0;
    // Release before asserting so a failing oracle cannot strand the hooks.
    let (lock, changed) = &*stop_gate;
    *lock.lock().unwrap() = true;
    changed.notify_all();
    assert_eq!(
        dropped,
        Ok((worker, unwind)),
        "the final blocking owner must drop while worker stop hooks are still held"
    );
    assert!(state_retained, "teardown retains state until workers exit");
    assert!(join.wait_timeout(Duration::from_secs(10)));
    assert!(!join.is_cancelled());
    if unwind {
        assert_eq!(result_rx.try_recv(), Err(mpsc::TryRecvError::Disconnected));
    } else {
        assert_eq!(result_rx.try_recv(), Ok(42));
    }
    let mut stopped = std::collections::HashSet::from([first_stopped]);
    for _ in 0..2 {
        stopped.insert(
            stopped_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("async and blocking workers all stop"),
        );
    }
    assert_eq!(stopped.len(), 3);
    assert!(stopped.contains(&worker));
    assert_runtime_state_released(&retained_state);
    if unwind {
        println!("last-blocking-owner: unwind completed; stopped workers=3; state released");
    } else {
        println!("last-blocking-owner: result=42; stopped workers=3; state released");
    }
}

/// Run `f` on a helper thread and wait at most `limit` for its result.
///
/// `None` means `f` itself failed to finish inside `limit` — i.e. the API
/// under test blocked, which is exactly what these regressions guard against.
fn bounded<T: Send + 'static>(
    limit: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(limit).ok()
}

/// Build a runtime with one spawned task that is blocked inside `poll` on a
/// channel that never receives, and prove the task has entered that state.
fn runtime_with_blocked_worker() -> asupersync::runtime::Runtime {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    let (started_tx, started_rx) = mpsc::channel();
    let (never_tx, never_rx) = mpsc::channel::<()>();
    // Keep the sender alive forever so the blocking recv never disconnects.
    std::mem::forget(never_tx);
    runtime.handle().spawn(async move {
        started_tx.send(()).expect("signal task start");
        // Deliberate contract violation: blocking recv inside poll.
        let _ = never_rx.recv();
    });
    started_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("task entered its blocking poll");
    runtime
}

#[test]
fn root_drain_times_out_waiting_for_current_thread_worker_and_can_retry() {
    use asupersync::runtime::RootDrainOutcome;

    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    runtime.handle().spawn(async move {
        started_tx.send(()).expect("signal task start");
        release_rx.recv().expect("release the background poll");
    });
    started_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("background worker is inside poll");

    // Keep the background poll blocked until the borrowed drain has returned.
    // A forgotten handover request would later park the worker on an offer
    // no caller will claim, preventing the retry from draining the root.
    let owner = runtime.clone();
    let result = bounded(Duration::from_secs(5), move || {
        owner.drain_root_region(Duration::from_millis(50))
    });
    release_tx.send(()).expect("allow worker to resume");
    assert_eq!(result, Some(RootDrainOutcome::TimedOut));
    assert_eq!(
        runtime.drain_root_region(Duration::from_secs(5)),
        RootDrainOutcome::Quiescent
    );
}

#[test]
fn shutdown_timeout_returns_false_within_bound_for_blocked_worker() {
    let outcome = bounded(Duration::from_secs(10), || {
        let runtime = runtime_with_blocked_worker();
        let start = Instant::now();
        let clean = runtime.shutdown_timeout(Duration::from_millis(100));
        (clean, start.elapsed())
    });
    let (clean, elapsed) = outcome.expect("shutdown_timeout must not block past its bound");
    assert!(
        !clean,
        "a permanently blocked worker cannot produce a clean shutdown"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "shutdown_timeout(100ms) took {elapsed:?}"
    );
}

#[test]
fn shutdown_background_returns_immediately_for_blocked_worker() {
    let outcome = bounded(Duration::from_secs(10), || {
        let runtime = runtime_with_blocked_worker();
        let start = Instant::now();
        runtime.shutdown_background();
        start.elapsed()
    });
    let elapsed = outcome.expect("shutdown_background must not block");
    assert!(
        elapsed < Duration::from_secs(5),
        "shutdown_background took {elapsed:?}"
    );
}

#[test]
fn shutdown_timeout_reports_clean_teardown_for_cooperative_runtime() {
    let outcome = bounded(Duration::from_secs(30), || {
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("build runtime");
        let value = runtime.block_on(runtime.handle().spawn(async { 41_u32 + 1 }));
        assert_eq!(value, 42);
        runtime.shutdown_timeout(Duration::from_secs(20))
    });
    assert_eq!(
        outcome,
        Some(true),
        "a cooperative runtime must tear down cleanly inside a generous bound"
    );
}

#[test]
fn reentrant_current_thread_block_on_fires_inner_timer() {
    // #56 topology: thread T runs rt_a.block_on(f); f enters rt_b.block_on(g);
    // g re-enters rt_b.block_on(h); h awaits a short timeout. The inner timer
    // must fire instead of the innermost park loop sleeping forever.
    let outcome = bounded(Duration::from_secs(30), || {
        let rt_a = RuntimeBuilder::current_thread().build().expect("rt_a");
        let rt_b = RuntimeBuilder::current_thread().build().expect("rt_b");
        let start = Instant::now();
        rt_a.block_on(async {
            rt_b.block_on(async {
                rt_b.block_on(async {
                    let _ = asupersync::time::timeout(
                        asupersync::time::wall_now(),
                        Duration::from_millis(25),
                        std::future::pending::<()>(),
                    )
                    .await;
                });
            });
        });
        start.elapsed()
    });
    let elapsed =
        outcome.expect("nested block_on parked forever instead of firing the inner timer");
    assert!(
        elapsed >= Duration::from_millis(20),
        "inner timeout fired implausibly early: {elapsed:?}"
    );
}
