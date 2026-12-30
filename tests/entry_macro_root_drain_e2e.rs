//! Behavioral proof that the root region is drained when the entry future
//! returns, and that `Runtime::drain_root_region` is bounded.
//!
//! Before this change nothing closed the root region: `block_on` returned as
//! soon as its future completed and teardown joined the workers and dropped
//! state, so a root-region task that outlived `main` was abort-by-dropped
//! and its cleanup never ran. Now the entry macros request cancellation of
//! the root region and wait (default 2 s) for quiescence.
//!
//! What green proves:
//! - a cooperative task spawned from `main` that outlives it observes the
//!   shutdown cancellation and runs its cleanup before `main()` returns (the
//!   cleanup counter is read after the macro-expanded function returns);
//! - `drain_ms = 0` restores the old behaviour: the same task's cleanup has
//!   not run when the function returns (planted negative);
//! - `Runtime::drain_root_region` reports `Quiescent` for completed root
//!   close and `TimedOut` within the bound for non-cooperative work;
//! - an unwinding entry panic still drains its genuinely parked child, emits
//!   the opt-in terminal report, and resumes the original panic in a subprocess.
//!
//! No-claim: non-cooperative code is not bounded beyond the wait; LabRuntime
//! semantics are unchanged.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::observability::TaskInspectorConfig;
use asupersync::runtime::{RootDrainOutcome, RuntimeBuilder, yield_now};

async fn panic_after_child_parks(cx: &Cx) {
    let parked = Arc::new(asupersync::sync::Notify::new());
    let pending = Arc::new(AtomicBool::new(false));
    let child_parked = Arc::clone(&parked);
    let child_pending = Arc::clone(&pending);
    let _child = cx
        .spawn(move |child| async move {
            let mut cancelled = std::pin::pin!(child.cancelled());
            std::future::poll_fn(|task| {
                let result = cancelled.as_mut().poll(task);
                if result.is_pending() {
                    child_pending.store(true, Ordering::Release);
                    child_parked.notify_one();
                }
                result
            })
            .await;
            child
                .checkpoint()
                .expect_err("entry panic must run the shutdown drain");
            let reason = child
                .cancel_reason()
                .expect("the shutdown drain records its cancel reason");
            assert_eq!(reason.kind, asupersync::types::CancelKind::Shutdown);
            eprintln!("ENTRY_PANIC_CHILD_CLEANED kind=Shutdown");
        })
        .expect("spawn child that outlives the panicking entry");
    parked.wait_until(|| pending.load(Ordering::Acquire)).await;
    eprintln!("ENTRY_PANIC_CHILD_PARKED");
    panic!("ORIGINAL_ENTRY_PANIC_MUST_SURVIVE");
}

mod panicking_current_thread {
    use super::*;

    #[asupersync::main(flavor = "current_thread", drain_ms = 1000, drain_report = true)]
    pub(super) async fn main(cx: &Cx) {
        panic_after_child_parks(cx).await;
    }
}

mod panicking_multi_thread {
    use super::*;

    #[asupersync::main(workers = 2, drain_ms = 1000, drain_report = true)]
    pub(super) async fn main(cx: &Cx) {
        panic_after_child_parks(cx).await;
    }
}

#[test]
fn panicking_entry_drains_children_and_reports_before_resuming_panic() {
    const CHILD_CASE: &str = "ASUPERSYNC_ENTRY_PANIC_DRAIN_CASE";
    if let Ok(case) = std::env::var(CHILD_CASE) {
        let result = std::panic::catch_unwind(|| match case.as_str() {
            "current" => panicking_current_thread::main(),
            "multi" => panicking_multi_thread::main(),
            _ => panic!("unknown entry panic case"),
        });
        let panic = result.expect_err("panicking entry unexpectedly returned");
        let message = panic
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| panic.downcast_ref::<String>().map(String::as_str));
        assert_eq!(message, Some("ORIGINAL_ENTRY_PANIC_MUST_SURVIVE"));
        eprintln!("ENTRY_PANIC_ORIGINAL_PAYLOAD_OBSERVED_AFTER_DRAIN");
        std::panic::resume_unwind(panic);
    }
    for case in ["current", "multi"] {
        let started = Instant::now();
        let mut child =
            std::process::Command::new(std::env::current_exe().expect("test executable"))
                .args([
                    "--exact",
                    "panicking_entry_drains_children_and_reports_before_resuming_panic",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD_CASE, case)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn entry panic subprocess");
        loop {
            if child.try_wait().expect("entry subprocess status").is_some() {
                break;
            }
            if started.elapsed() > Duration::from_secs(10) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("entry panic drain exceeded process watchdog: {case}");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let output = child
            .wait_with_output()
            .expect("collect entry panic output");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !output.status.success(),
            "the original panic must remain a failure"
        );
        assert!(
            stderr.contains("ENTRY_PANIC_CHILD_PARKED"),
            "child never parked: {stdout}\n{stderr}"
        );
        assert!(
            stderr.contains("ENTRY_PANIC_CHILD_CLEANED kind=Shutdown"),
            "panic skipped cooperative cleanup: {stdout}\n{stderr}"
        );
        assert!(
            stderr.contains("ORIGINAL_ENTRY_PANIC_MUST_SURVIVE"),
            "original panic payload lost: {stdout}\n{stderr}"
        );
        let cleanup = stderr.find("ENTRY_PANIC_CHILD_CLEANED").unwrap();
        let report = stderr
            .find("asupersync root drain: Quiescent")
            .expect("observable successful drain report");
        assert!(cleanup < report, "drain reported before cleanup");
        let payload = stderr
            .find("ENTRY_PANIC_ORIGINAL_PAYLOAD_OBSERVED_AFTER_DRAIN")
            .expect("subprocess must inspect the resumed payload, not only its panic hook");
        assert!(
            report < payload,
            "the report precedes resuming the entry panic"
        );
        eprintln!(
            "{{\"bead\":\"asupersync-bi2462.92\",\"scenario\":\"panic-entry\",\"runtime\":\"{case}\",\"elapsed_ms\":{},\"cleanup_observed\":true,\"original_panic_preserved\":true}}",
            started.elapsed().as_millis()
        );
    }
}

/// Leaves a running task behind that ignores its cancellation, so that the
/// drain times out.
async fn leave_a_straggler(cx: &Cx) {
    let started = Arc::new(AtomicBool::new(false));
    let started_for_task = Arc::clone(&started);
    let _ = cx
        .spawn(move |_task_cx| async move {
            started_for_task.store(true, Ordering::SeqCst);
            std::future::pending::<()>().await;
        })
        .expect("spawn the straggler");
    wait_started(&started).await;
}

mod exit_code_not_requested {
    use super::*;

    #[asupersync::main(drain_ms = 100)]
    pub(super) async fn main(cx: &Cx) {
        leave_a_straggler(cx).await;
    }
}

mod exit_code_requested {
    use super::*;

    #[asupersync::main(drain_ms = 100, drain_timeout_exit_code = 75)]
    pub(super) async fn main(cx: &Cx) {
        leave_a_straggler(cx).await;
    }
}

mod exit_code_after_ok {
    use super::*;

    #[asupersync::main(
        flavor = "current_thread",
        drain_ms = 100,
        drain_timeout_exit_code = 75
    )]
    pub(super) async fn main(cx: &Cx) -> Result<(), String> {
        leave_a_straggler(cx).await;
        Ok(())
    }
}

mod exit_code_after_err {
    use super::*;

    #[asupersync::main(drain_ms = 100, drain_timeout_exit_code = 75)]
    pub(super) async fn main(cx: &Cx) -> Result<(), String> {
        leave_a_straggler(cx).await;
        Err("the error of main".to_owned())
    }
}

mod exit_code_after_panic {
    use super::*;

    #[asupersync::main(drain_ms = 100, drain_timeout_exit_code = 75)]
    pub(super) async fn main(cx: &Cx) {
        leave_a_straggler(cx).await;
        panic!("the panic of main");
    }
}

mod exit_code_after_a_clean_drain {
    use super::*;

    #[asupersync::main(drain_timeout_exit_code = 75)]
    pub(super) async fn main(cx: &Cx) {
        let started = spawn_outliving_worker(cx, Arc::new(AtomicUsize::new(0)));
        wait_started(&started).await;
    }
}

/// A drain that times out changes the exit status only when `main` asks for it,
/// and never hides an error or a panic of `main`.
#[test]
fn a_timed_out_drain_sets_the_exit_status_only_on_request() {
    const CASE: &str = "ASUPERSYNC_ENTRY_EXIT_CODE_CASE";
    if let Ok(case) = std::env::var(CASE) {
        let result = match case.as_str() {
            "not_requested" => {
                exit_code_not_requested::main();
                Ok(())
            }
            "requested" => {
                exit_code_requested::main();
                Ok(())
            }
            "after_ok" => exit_code_after_ok::main(),
            "after_err" => exit_code_after_err::main(),
            "after_panic" => {
                exit_code_after_panic::main();
                Ok(())
            }
            "clean" => {
                exit_code_after_a_clean_drain::main();
                Ok(())
            }
            _ => panic!("unknown case"),
        };
        eprintln!("MAIN_RETURNED {result:?}");
        return;
    }
    // 101 is the status of a failed test program, here the panic of `main`.
    for (case, status, returned) in [
        ("not_requested", 0, Some("MAIN_RETURNED Ok(())")),
        ("requested", 75, None),
        ("after_ok", 75, None),
        (
            "after_err",
            0,
            Some("MAIN_RETURNED Err(\"the error of main\")"),
        ),
        ("after_panic", 101, None),
        ("clean", 0, Some("MAIN_RETURNED Ok(())")),
    ] {
        let started = Instant::now();
        let mut child =
            std::process::Command::new(std::env::current_exe().expect("test executable"))
                .args([
                    "--exact",
                    "a_timed_out_drain_sets_the_exit_status_only_on_request",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CASE, case)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn the entry program");
        while child.try_wait().expect("status of the program").is_none() {
            if started.elapsed() > Duration::from_secs(20) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{case}: the program did not end");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let output = child.wait_with_output().expect("output of the program");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(status), "{case}: {stderr}");
        match returned {
            Some(line) => assert!(stderr.contains(line), "{case}: {stderr}"),
            None => assert!(!stderr.contains("MAIN_RETURNED"), "{case}: {stderr}"),
        }
        assert_eq!(
            stderr.contains("the panic of main"),
            case == "after_panic",
            "{case}: {stderr}"
        );
    }
}

/// Spawns a task that keeps checkpointing until cancelled, then bumps
/// `cleanup` once. The handle is deliberately dropped: the task outlives the
/// caller and only the root-region drain can make its cleanup run.
///
/// Returns a flag the task sets on its first poll. Spawns are admitted
/// asynchronously through the mailbox, so a caller that wants "a task that is
/// running when the entry future returns" must wait for this flag; otherwise
/// the drain may cancel a still-pending spawn, which then never runs at all.
fn spawn_outliving_worker(cx: &Cx, cleanup: Arc<AtomicUsize>) -> Arc<AtomicBool> {
    let started = Arc::new(AtomicBool::new(false));
    let started_for_task = Arc::clone(&started);
    let _ = cx
        .spawn(move |task_cx| async move {
            started_for_task.store(true, Ordering::SeqCst);
            loop {
                if task_cx.checkpoint().is_err() {
                    break;
                }
                yield_now().await;
            }
            cleanup.fetch_add(1, Ordering::SeqCst);
        })
        .expect("spawn outliving worker");
    started
}

/// Yields until `started` is set (bounded so a broken spawn path fails
/// instead of hanging).
async fn wait_started(started: &AtomicBool) {
    for _ in 0..100_000 {
        if started.load(Ordering::SeqCst) {
            return;
        }
        yield_now().await;
    }
    panic!("spawned task never started");
}

mod drained {
    use super::*;

    thread_local! {
        static SHARED: std::cell::RefCell<Option<Arc<AtomicUsize>>> = const { std::cell::RefCell::new(None) };
    }

    #[asupersync::main]
    async fn main(cx: &Cx) {
        let cleanup = Arc::new(AtomicUsize::new(0));
        let started = spawn_outliving_worker(cx, Arc::clone(&cleanup));
        // Wait until the worker is really running, then leave it running.
        wait_started(&started).await;
        // Publish the shared counter so the test can read it after return
        // (block_on drives this future on the test thread).
        SHARED.with(|slot| *slot.borrow_mut() = Some(cleanup));
    }

    #[test]
    fn main_drains_outliving_task_before_returning() {
        main();
        let cleanup = SHARED
            .with(|slot| slot.borrow().clone())
            .expect("main published counter");
        assert_eq!(
            cleanup.load(Ordering::SeqCst),
            1,
            "the outliving task's cleanup must have run before #[asupersync::main] returned"
        );
    }
}

mod undrained_planted_negative {
    use super::*;

    thread_local! {
        static SHARED: std::cell::RefCell<Option<Arc<AtomicUsize>>> = const { std::cell::RefCell::new(None) };
    }

    #[asupersync::main(drain_ms = 0)]
    async fn main(cx: &Cx) {
        let cleanup = Arc::new(AtomicUsize::new(0));
        let started = spawn_outliving_worker(cx, Arc::clone(&cleanup));
        wait_started(&started).await;
        SHARED.with(|slot| *slot.borrow_mut() = Some(cleanup));
    }

    #[test]
    fn drain_zero_leaves_the_outliving_task_undrained() {
        main();
        let cleanup = SHARED
            .with(|slot| slot.borrow().clone())
            .expect("main published counter");
        assert_eq!(
            cleanup.load(Ordering::SeqCst),
            0,
            "with drain_ms = 0 the task is dropped at teardown and its cleanup never runs"
        );
    }
}

fn drain_reports_quiescent_for_cooperative_work(runtime: asupersync::runtime::Runtime) {
    let cleanup = Arc::new(AtomicUsize::new(0));
    let cleanup_for_task = Arc::clone(&cleanup);
    runtime.block_on(async move {
        let cx = Cx::current().expect("root cx");
        let started = spawn_outliving_worker(&cx, cleanup_for_task);
        wait_started(&started).await;
    });
    assert_eq!(
        cleanup.load(Ordering::SeqCst),
        0,
        "still running when block_on returns"
    );
    let outcome = runtime.drain_root_region(Duration::from_secs(5));
    if outcome != RootDrainOutcome::Quiescent {
        // Diagnostics for a red run: what does the runtime think the task is
        // doing? (state, phase, poll count, time since last poll)
        let inspector = runtime.task_inspector(TaskInspectorConfig::default());
        eprintln!(
            "drain timed out; inspector snapshot:\n{}",
            inspector
                .wire_snapshot_pretty_json()
                .unwrap_or_else(|e| format!("<snapshot failed: {e}>"))
        );
        for task in inspector.list_tasks() {
            eprintln!(
                "task {:?} region {:?} state {:?} phase {:?} polls {} since_last_poll {:?} wake_pending {}",
                task.id,
                task.region_id,
                task.state,
                task.phase,
                task.poll_count,
                task.time_since_last_poll,
                task.wake_pending
            );
        }
    }
    assert_eq!(outcome, RootDrainOutcome::Quiescent);
    assert_eq!(cleanup.load(Ordering::SeqCst), 1);
    // Full runtime quiescence additionally requires no I/O registrations;
    // root lifecycle completion is now part of the drain's own contract.
    eprintln!(
        "runtime.is_quiescent() after drain = {}",
        runtime.is_quiescent()
    );
}

#[test]
fn drain_root_region_reports_quiescent_for_cooperative_work() {
    drain_reports_quiescent_for_cooperative_work(
        RuntimeBuilder::multi_thread()
            .build()
            .expect("build runtime"),
    );
}

#[test]
fn drain_root_region_reports_quiescent_for_cooperative_work_current_thread() {
    drain_reports_quiescent_for_cooperative_work(
        RuntimeBuilder::current_thread()
            .build()
            .expect("build runtime"),
    );
}

#[test]
fn root_shutdown_preserves_urgency_through_nested_regions() {
    use asupersync::cx::ChildRegionSpec;
    use asupersync::types::{CancelKind, CancelReason};

    // br-asupersync-exeimj M2: a root shutdown must not become a looser
    // cleanup budget merely because the work belongs to a descendant region.
    for workers in [1, 2] {
        let builder = if workers == 1 {
            RuntimeBuilder::current_thread()
        } else {
            RuntimeBuilder::multi_thread().worker_threads(workers)
        };
        let runtime = builder.build().expect("build runtime");
        let parked = Arc::new(AtomicUsize::new(0));
        let (regions, mut probes) = runtime.block_on(async {
            let cx = Cx::current().expect("root context");
            let child = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .expect("child region");
            let grandchild = child
                .cx()
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .expect("grandchild region");
            let mut probes = Vec::new();
            for context in [&cx, child.cx(), grandchild.cx()] {
                let parked = Arc::clone(&parked);
                probes.push(
                    context
                        .spawn(move |task_cx| async move {
                            let mut announced = false;
                            let mut cancelled = std::pin::pin!(task_cx.cancelled());
                            std::future::poll_fn(|task| {
                                let result = cancelled.as_mut().poll(task);
                                if result.is_pending() && !announced {
                                    announced = true;
                                    parked.fetch_add(1, Ordering::Release);
                                }
                                result
                            })
                            .await;
                            task_cx.checkpoint().expect_err("shutdown delivered");
                            // Acknowledgement is applied after this Pending.
                            // Observe the actual cleanup Cx on the next poll.
                            yield_now().await;
                            (
                                task_cx.region_id(),
                                task_cx.cancel_reason().expect("shutdown reason"),
                                task_cx.budget(),
                            )
                        })
                        .expect("spawn cleanup probe"),
                );
            }
            for _ in 0..100_000 {
                if parked.load(Ordering::Acquire) == probes.len() {
                    break;
                }
                yield_now().await;
            }
            assert_eq!(parked.load(Ordering::Acquire), 3, "all probes parked");
            assert!(probes.iter().all(|probe| !probe.is_finished()));
            // Retain both handles so their Drop cannot request an earlier close.
            ([child, grandchild], probes)
        });

        let report = runtime.shutdown_drained(Duration::from_secs(5));
        assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
        assert_eq!(report.live_tasks, 0);
        assert_eq!(report.live_regions, 0);
        assert_eq!(report.pending_obligations, 0);
        assert_eq!(report.pending_spawns, 0);
        assert_eq!(report.queued_finalizers, 0);
        assert!(!report.has_pending_obligation_posts);
        let completed: Vec<_> = probes
            .iter_mut()
            .map(|probe| {
                probe
                    .try_join()
                    .expect("acknowledged cancellation preserves the typed result")
                    .expect("quiescence published every cleanup result")
            })
            .collect();
        let expected_budget = CancelReason::shutdown().cleanup_budget();
        for (depth, (region, reason, budget)) in completed.iter().enumerate() {
            assert_eq!(*budget, expected_budget, "workers={workers}, depth={depth}");
            if depth == 0 {
                assert_eq!(reason.kind, CancelKind::Shutdown);
            } else {
                assert_eq!(reason.kind, CancelKind::ParentCancelled);
                assert_eq!(reason.origin_region, completed[depth - 1].0);
                assert_eq!(reason.root_cause(), &completed[0].1);
                assert_eq!(*region, regions[depth - 1].region_id());
            }
        }
        drop(regions);
    }
}

#[test]
fn drain_root_region_times_out_within_bound_for_non_cooperative_work() {
    let runtime = RuntimeBuilder::multi_thread()
        .build()
        .expect("build runtime");
    runtime.block_on(async move {
        let cx = Cx::current().expect("root cx");
        let started = Arc::new(AtomicBool::new(false));
        let started_for_task = Arc::clone(&started);
        let _ = cx
            .spawn(move |_task_cx| async move {
                started_for_task.store(true, Ordering::SeqCst);
                // Never checkpoints: cannot be drained cooperatively.
                std::thread::sleep(Duration::from_millis(1500));
            })
            .expect("spawn non-cooperative task");
        wait_started(&started).await;
    });
    let started = Instant::now();
    let outcome = runtime.drain_root_region(Duration::from_millis(200));
    let waited = started.elapsed();
    assert_eq!(outcome, RootDrainOutcome::TimedOut);
    assert!(
        waited < Duration::from_millis(1200),
        "the drain must give up at its bound, not wait for the blocking task; waited {waited:?}"
    );
}

/// A task inside a child region that spawns through the runtime handle
/// spawns into the ROOT region: the child region's close neither waits for
/// nor cancels that task, and only the root drain cancels and drains it
/// (br-asupersync-issue65-criticisms-kpmoy5.2.3).
fn handle_spawn_escapes_the_callers_child_region(runtime: asupersync::runtime::Runtime) {
    let started = Arc::new(AtomicBool::new(false));
    let polls = Arc::new(AtomicUsize::new(0));
    let cancel_kind = Arc::new(std::sync::Mutex::new(None));
    let started_for_task = Arc::clone(&started);
    let polls_for_task = Arc::clone(&polls);
    let kind_for_task = Arc::clone(&cancel_kind);
    let kind_for_check = Arc::clone(&cancel_kind);
    let kind_after_child_close = runtime.block_on(async move {
        let cx = Cx::current().expect("root cx");
        let child = cx
            .open_child_region(asupersync::cx::ChildRegionSpec::inherit())
            .await
            .expect("child region");
        let mut spawner = child
            .cx()
            .spawn(move |_inner| async move {
                let handle = asupersync::runtime::Runtime::current_handle()
                    .expect("a runtime task can reach its runtime handle");
                handle.spawn_with_cx(move |escaped| async move {
                    started_for_task.store(true, Ordering::SeqCst);
                    while escaped.checkpoint().is_ok() {
                        polls_for_task.fetch_add(1, Ordering::SeqCst);
                        yield_now().await;
                    }
                    *kind_for_task.lock().unwrap() = escaped.cancel_reason().map(|r| r.kind);
                });
            })
            .expect("spawn in the child region");
        spawner
            .join(child.cx())
            .await
            .expect("the spawning task finishes");
        wait_started(&started).await;
        child
            .close()
            .await
            .expect("the child region closes without waiting for the escaped task");
        let kind = *kind_for_check.lock().unwrap();
        // Still running after the close: it keeps passing checkpoints.
        let polls_at_close = polls.load(Ordering::SeqCst);
        for _ in 0..100_000 {
            if polls.load(Ordering::SeqCst) > polls_at_close {
                return kind;
            }
            yield_now().await;
        }
        panic!("the escaped task stopped running when its spawner's region closed");
    });
    assert_eq!(
        kind_after_child_close, None,
        "closing the child region must not cancel a root-region task"
    );
    assert_eq!(
        runtime.drain_root_region(Duration::from_secs(5)),
        RootDrainOutcome::Quiescent
    );
    assert_eq!(
        *cancel_kind.lock().unwrap(),
        Some(asupersync::CancelKind::Shutdown),
        "the root drain cancels the escaped task"
    );
}

#[test]
fn handle_spawn_escapes_the_callers_child_region_until_root_drain() {
    handle_spawn_escapes_the_callers_child_region(
        RuntimeBuilder::multi_thread()
            .build()
            .expect("build runtime"),
    );
}

#[test]
fn handle_spawn_escapes_the_callers_child_region_until_root_drain_current_thread() {
    handle_spawn_escapes_the_callers_child_region(
        RuntimeBuilder::current_thread()
            .build()
            .expect("build runtime"),
    );
}

/// Parks until released and ignores cancellation: a task that never reaches
/// a checkpoint or a cancel-aware await.
type Gate = Arc<(AtomicBool, std::sync::Mutex<Option<std::task::Waker>>)>;

struct Released(Gate);

impl Future for Released {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        let (released, waker) = &*self.0;
        *waker.lock().unwrap() = Some(cx.waker().clone());
        if released.load(Ordering::SeqCst) {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    }
}

fn release(gate: &Gate) {
    gate.0.store(true, Ordering::SeqCst);
    if let Some(waker) = gate.1.lock().unwrap().take() {
        waker.wake();
    }
}

/// `ChildRegion::close_within` gives up at its bound and names the task that
/// ignores cancellation. The region keeps owning that task: the cooperative
/// sibling is drained, and once the straggler is released the runtime reaches
/// quiescence (br-asupersync-issue65-criticisms-kpmoy5.2.4).
fn close_within_names_the_straggler_and_keeps_owning_it(runtime: asupersync::runtime::Runtime) {
    use asupersync::cx::{ChildRegionCloseOutcome, ChildRegionSpec};

    let bound = Duration::from_millis(50);
    runtime.block_on(async move {
        let cx = Cx::current().expect("root cx");
        let child = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("child region");
        let cooperative_started = Arc::new(AtomicBool::new(false));
        let cooperative_flag = Arc::clone(&cooperative_started);
        let cooperative_done = Arc::new(AtomicBool::new(false));
        let done_flag = Arc::clone(&cooperative_done);
        let mut cooperative = child
            .cx()
            .spawn(move |task_cx| async move {
                cooperative_flag.store(true, Ordering::SeqCst);
                while task_cx.checkpoint().is_ok() {
                    yield_now().await;
                }
                done_flag.store(true, Ordering::SeqCst);
            })
            .expect("spawn the cooperative task");
        let gate: Gate = Arc::new((AtomicBool::new(false), std::sync::Mutex::new(None)));
        let gate_for_task = Arc::clone(&gate);
        let straggler_started = Arc::new(AtomicBool::new(false));
        let straggler_flag = Arc::clone(&straggler_started);
        let straggler_id = Arc::new(std::sync::Mutex::new(None));
        let id_slot = Arc::clone(&straggler_id);
        let mut straggler = child
            .cx()
            .spawn(move |task_cx| async move {
                *id_slot.lock().unwrap() = Some(task_cx.task_id());
                straggler_flag.store(true, Ordering::SeqCst);
                Released(gate_for_task).await;
            })
            .expect("spawn the straggler");
        wait_started(&cooperative_started).await;
        wait_started(&straggler_started).await;

        let report = child.close_within(bound).await.expect("close report");
        assert_eq!(report.outcome, ChildRegionCloseOutcome::TimedOut);
        let expected = (*straggler_id.lock().unwrap()).expect("the straggler ran");
        assert_eq!(report.stragglers, vec![expected]);
        assert!(
            report.elapsed >= bound && report.elapsed < Duration::from_secs(5),
            "the report comes at the bound, not before and not much later: {:?}",
            report.elapsed
        );
        let _ = cooperative.join(&cx).await;
        assert!(
            cooperative_done.load(Ordering::SeqCst),
            "the cooperative task observed the close and finished"
        );
        release(&gate);
        let _ = straggler.join(&cx).await;
    });
    assert_eq!(
        runtime.drain_root_region(Duration::from_secs(5)),
        RootDrainOutcome::Quiescent
    );
}

#[test]
fn close_within_names_the_straggler_and_keeps_owning_it_multi_thread() {
    close_within_names_the_straggler_and_keeps_owning_it(
        RuntimeBuilder::multi_thread()
            .build()
            .expect("build runtime"),
    );
}

#[test]
fn close_within_names_the_straggler_and_keeps_owning_it_current_thread() {
    close_within_names_the_straggler_and_keeps_owning_it(
        RuntimeBuilder::current_thread()
            .build()
            .expect("build runtime"),
    );
}

/// Without a straggler, `close_within` reports quiescence well inside its
/// bound, with no straggler list.
#[test]
fn close_within_reports_quiescence_when_every_task_cooperates() {
    use asupersync::cx::{ChildRegionCloseOutcome, ChildRegionSpec};

    let runtime = RuntimeBuilder::multi_thread()
        .build()
        .expect("build runtime");
    runtime.block_on(async move {
        let cx = Cx::current().expect("root cx");
        let child = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("child region");
        let started = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&started);
        let _task = child
            .cx()
            .spawn(move |task_cx| async move {
                flag.store(true, Ordering::SeqCst);
                while task_cx.checkpoint().is_ok() {
                    yield_now().await;
                }
            })
            .expect("spawn");
        wait_started(&started).await;
        let report = child
            .close_within(Duration::from_secs(30))
            .await
            .expect("close report");
        assert_eq!(report.outcome, ChildRegionCloseOutcome::Quiescent);
        assert!(report.stragglers.is_empty());
        assert!(report.elapsed < Duration::from_secs(30));
    });
}

/// Public owned-region cleanup must use the production gateway and survive
/// cancellation, rejected admission, and abandonment of the admission waiter.
#[cfg(not(target_arch = "wasm32"))]
mod owned_region_finalizers {
    use super::{Gate, Released, release};
    use asupersync::channel::oneshot;
    use asupersync::cx::cap::{CapSet, CapSetRuntimeMask, HasSpawn};
    use asupersync::cx::{
        ChildRegion, ChildRegionCompletion, ChildRegionError, ChildRegionSpec, Cx,
    };
    use asupersync::runtime::region_table::RegionCreateError;
    use asupersync::runtime::{JoinError, RootDrainOutcome, RuntimeBuilder, yield_now};
    use asupersync::types::{CancelReason, Outcome};
    use std::future::{Future, poll_fn};
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::pin::pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::task::Poll;
    use std::time::Duration;

    type SpawnOnly = CapSet<true, false, false, false, false>;

    fn bounded(test: impl FnOnce() + Send + 'static) {
        let (send, receive) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = send.send(catch_unwind(AssertUnwindSafe(test)));
        });
        let result = receive
            .recv_timeout(Duration::from_secs(45))
            .expect("owned finalizer journey must drain every participant");
        worker.join().unwrap();
        if let Err(payload) = result {
            resume_unwind(payload);
        }
    }

    fn native<F, Fut>(scenario: F)
    where
        F: Fn(Cx, bool) -> Fut + Copy + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        bounded(move || {
            for workers in [1, 2] {
                for sharded in [false, true] {
                    let builder = if workers == 1 {
                        RuntimeBuilder::current_thread()
                    } else {
                        RuntimeBuilder::new().worker_threads(workers)
                    };
                    let runtime = builder.with_sharded_state(sharded).build().unwrap();
                    runtime.block_on(async {
                        let root = Cx::current().unwrap();
                        let mut owner = root.spawn(move |cx| scenario(cx, workers == 1)).unwrap();
                        owner.join(&root).await.unwrap();
                    });
                    let report = runtime.shutdown_drained(Duration::from_secs(5));
                    assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
                    assert_eq!(report.live_tasks, 0);
                    assert_eq!(report.pending_spawns, 0);
                    assert_eq!(report.pending_obligations, 0);
                }
            }
        });
    }

    async fn witness_pending<F: Future>(future: F, witness: oneshot::Sender<()>) -> F::Output {
        let mut future = pin!(future);
        let mut witness = Some(witness);
        poll_fn(|task| {
            let result = future.as_mut().poll(task);
            if result.is_pending()
                && let Some(witness) = witness.take()
            {
                witness.send_blocking(()).unwrap();
            }
            result
        })
        .await
    }

    struct Dropped {
        count: Arc<AtomicUsize>,
        notify: Option<oneshot::Sender<()>>,
        restricted: bool,
    }

    impl Drop for Dropped {
        fn drop(&mut self) {
            if self.restricted {
                assert_spawn_only();
            }
            self.count.fetch_add(1, Ordering::SeqCst);
            if let Some(notify) = self.notify.take() {
                let _ = notify.send_blocking(());
            }
        }
    }

    fn assert_spawn_only() {
        let current = Cx::current().expect("cleanup has an explicit capability context");
        let capabilities = current.capabilities();
        assert!(capabilities.spawn);
        assert!(!capabilities.time);
        assert!(!capabilities.entropy);
        assert!(!capabilities.io);
        assert!(!capabilities.remote);
    }

    async fn ordered_cleanup(cx: Cx, _: bool) {
        let child = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        let region_id = child.region_id();
        let principal_id = child.cx().task_id();
        let events = Arc::new(Mutex::new(Vec::new()));
        let (ready, mut parked) = oneshot::channel();
        let body_events = Arc::clone(&events);
        let _body = child
            .cx()
            .spawn(move |body| async move {
                witness_pending(body.cancelled(), ready).await;
                body.checkpoint().expect_err("closing cancels the body");
                yield_now().await;
                body_events.lock().unwrap().push("body-done");
            })
            .unwrap();
        parked.recv(&cx).await.unwrap();

        let first_events = Arc::clone(&events);
        child
            .defer_sync(move || first_events.lock().unwrap().push("first"))
            .await
            .unwrap();
        let (ready, mut finalizer_parked) = oneshot::channel();
        let (resume, mut resumed) = oneshot::channel();
        let async_events = Arc::clone(&events);
        child
            .defer_async(async move {
                let cleanup = Cx::current().unwrap();
                assert_eq!(cleanup.region_id(), region_id);
                assert_ne!(cleanup.task_id(), principal_id);
                cleanup
                    .checkpoint()
                    .expect("cleanup uses its own masked task");
                async_events.lock().unwrap().push("async-start");
                witness_pending(resumed.recv(&cleanup), ready)
                    .await
                    .unwrap();
                async_events.lock().unwrap().push("async-end");
            })
            .await
            .unwrap();
        let last_events = Arc::clone(&events);
        child
            .defer_sync(move || {
                let cleanup = Cx::current().unwrap();
                assert_eq!(cleanup.region_id(), region_id);
                assert_ne!(cleanup.task_id(), principal_id);
                cleanup
                    .checkpoint()
                    .expect("synchronous cleanup has a masked task");
                last_events.lock().unwrap().push("last");
            })
            .await
            .unwrap();
        assert!(
            events.lock().unwrap().is_empty(),
            "admission is not execution"
        );

        let mut closer = cx.spawn(move |_| child.close()).unwrap();
        finalizer_parked.recv(&cx).await.unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            ["body-done", "last", "async-start"]
        );
        resume.send_blocking(()).unwrap();
        closer.join(&cx).await.unwrap().unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            ["body-done", "last", "async-start", "async-end", "first"]
        );
    }

    #[test]
    fn finalizers_run_once_in_lifo_order_after_body_drain() {
        native(ordered_cleanup);
    }

    async fn cancelled_close(cx: Cx, _: bool) {
        let (ready, mut closing) = oneshot::channel();
        let (observed, mut cancelled) = oneshot::channel();
        let (cleanup_ready, mut cleanup_parked) = oneshot::channel();
        let (resume, mut resumed) = oneshot::channel();
        let completed = Arc::new(AtomicBool::new(false));
        let owner_completed = Arc::clone(&completed);
        let cleanup_completed = Arc::new(AtomicBool::new(false));
        let finalizer_completed = Arc::clone(&cleanup_completed);
        let mut owner = cx
            .spawn(move |owner| async move {
                let child = owner
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                child
                    .defer_async(async move {
                        let cleanup = Cx::current().unwrap();
                        cleanup.checkpoint().expect("finalizer remains masked");
                        witness_pending(resumed.recv(&cleanup), cleanup_ready)
                            .await
                            .unwrap();
                        cleanup
                            .checkpoint()
                            .expect("owner cancellation does not cancel cleanup");
                        finalizer_completed.store(true, Ordering::SeqCst);
                    })
                    .await
                    .unwrap();
                let mut close = pin!(child.close());
                let mut ready = Some(ready);
                let mut observed = Some(observed);
                poll_fn(|task| {
                    if owner.is_cancel_requested()
                        && let Some(observed) = observed.take()
                    {
                        owner
                            .checkpoint()
                            .expect_err("acknowledge the real owner cancellation");
                        observed.send_blocking(()).unwrap();
                    }
                    let result = close.as_mut().poll(task);
                    if result.is_pending()
                        && let Some(ready) = ready.take()
                    {
                        ready.send_blocking(()).unwrap();
                    }
                    result
                })
                .await
                .unwrap();
                owner_completed.store(true, Ordering::SeqCst);
            })
            .unwrap();
        closing.recv(&cx).await.unwrap();
        cleanup_parked.recv(&cx).await.unwrap();
        owner.abort_with_reason(CancelReason::user("cancel a pending region close"));
        cancelled.recv(&cx).await.unwrap();
        assert!(!completed.load(Ordering::SeqCst));
        assert!(!cleanup_completed.load(Ordering::SeqCst));
        resume.send_blocking(()).unwrap();
        let _ = owner.join(&cx).await;
        assert!(completed.load(Ordering::SeqCst));
        assert!(cleanup_completed.load(Ordering::SeqCst));
    }

    #[test]
    fn cancelling_a_pending_close_still_drains_async_finalizers() {
        native(cancelled_close);
    }

    async fn refused_cleanup(cx: Cx, _: bool) {
        let child = cx
            .restrict::<SpawnOnly>()
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        let (ready, mut parked) = oneshot::channel();
        let (observed, mut cancelled) = oneshot::channel();
        let gate: Gate = Arc::new((AtomicBool::new(false), Mutex::new(None)));
        let body_gate = Arc::clone(&gate);
        let _body = child
            .cx()
            .spawn(move |body| async move {
                witness_pending(body.cancelled(), ready).await;
                body.checkpoint()
                    .expect_err("body witnesses region closing");
                observed.send_blocking(()).unwrap();
                Released(body_gate).await;
            })
            .unwrap();
        parked.recv(&cx).await.unwrap();
        child
            .cancel(CancelReason::user("refuse late cleanup"))
            .unwrap();
        cancelled.recv(&cx).await.unwrap();

        let invoked = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let (done, mut destroyed) = oneshot::channel();
        let capture = Dropped {
            count: Arc::clone(&dropped),
            notify: Some(done),
            restricted: true,
        };
        let sync_invoked = Arc::clone(&invoked);
        let error = child
            .defer_sync(move || {
                sync_invoked.fetch_add(1, Ordering::SeqCst);
                drop(capture);
            })
            .await
            .unwrap_err();
        assert!(
            matches!(error, ChildRegionError::Create(RegionCreateError::ParentClosed { region, .. }) if region == child.region_id())
        );
        destroyed.recv(&cx).await.unwrap();

        let (done, mut destroyed) = oneshot::channel();
        let capture = Dropped {
            count: Arc::clone(&dropped),
            notify: Some(done),
            restricted: true,
        };
        let async_invoked = Arc::clone(&invoked);
        let error = child
            .defer_async(async move {
                async_invoked.fetch_add(1, Ordering::SeqCst);
                drop(capture);
            })
            .await
            .unwrap_err();
        assert!(
            matches!(error, ChildRegionError::Create(RegionCreateError::ParentClosed { region, .. }) if region == child.region_id())
        );
        destroyed.recv(&cx).await.unwrap();
        assert_eq!(invoked.load(Ordering::SeqCst), 0);
        assert_eq!(dropped.load(Ordering::SeqCst), 2);
        release(&gate);
        child.close().await.unwrap();
    }

    #[test]
    fn closing_regions_refuse_finalizers_without_invoking_or_leaking_them() {
        native(refused_cleanup);
    }

    async fn abandoned_admission(cx: Cx, current_thread: bool) {
        let child = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let unpolled_events = Arc::clone(&events);
        drop(child.defer_sync(move || unpolled_events.lock().unwrap().push("unpolled")));
        let sync_events = Arc::clone(&events);
        let mut sync_wait =
            Box::pin(child.defer_sync(move || sync_events.lock().unwrap().push("sync")));
        let result = poll_fn(|task| Poll::Ready(sync_wait.as_mut().poll(task))).await;
        if current_thread {
            assert!(
                result.is_pending(),
                "the request was enqueued before admission"
            );
        }
        if let Poll::Ready(result) = result {
            result.unwrap();
        }
        drop(sync_wait);
        let async_events = Arc::clone(&events);
        let mut async_wait = Box::pin(child.defer_async(async move {
            yield_now().await;
            async_events.lock().unwrap().push("async");
        }));
        let result = poll_fn(|task| Poll::Ready(async_wait.as_mut().poll(task))).await;
        if current_thread {
            assert!(
                result.is_pending(),
                "the request was enqueued before admission"
            );
        }
        if let Poll::Ready(result) = result {
            result.unwrap();
        }
        drop(async_wait);
        child.close().await.unwrap();
        assert_eq!(*events.lock().unwrap(), ["async", "sync"]);
    }

    #[test]
    fn dropping_an_enqueued_admission_wait_keeps_region_owned_cleanup() {
        native(abandoned_admission);
    }

    async fn capability_cleanup<Caps>(child: ChildRegion<Caps>)
    where
        Caps: HasSpawn + CapSetRuntimeMask + Send + Sync,
    {
        let dropped = Arc::new(AtomicUsize::new(0));
        let capture = Dropped {
            count: Arc::clone(&dropped),
            notify: None,
            restricted: true,
        };
        child
            .defer_sync(move || {
                assert_spawn_only();
                drop(capture);
            })
            .await
            .unwrap();
        let capture = Dropped {
            count: Arc::clone(&dropped),
            notify: None,
            restricted: true,
        };
        child
            .defer_async(async move {
                assert_spawn_only();
                yield_now().await;
                assert_spawn_only();
                drop(capture);
            })
            .await
            .unwrap();
        child
            .cancel(CancelReason::user("cleanup retains restricted authority"))
            .unwrap();
        child.close().await.unwrap();
        assert_eq!(dropped.load(Ordering::SeqCst), 2);
    }

    async fn restricted_cleanup(cx: Cx, _: bool) {
        let child = cx
            .restrict::<SpawnOnly>()
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        capability_cleanup(child).await;
        let opening = {
            let _restriction = Cx::push_restriction(SpawnOnly::MASK);
            Cx::current()
                .unwrap()
                .open_child_region(ChildRegionSpec::inherit())
        };
        capability_cleanup(opening.await.unwrap()).await;
        assert!(
            Cx::current().unwrap().capabilities().io,
            "cleanup restores ambient authority"
        );
    }

    #[test]
    fn finalizer_polls_and_destructors_preserve_type_and_runtime_capabilities() {
        native(restricted_cleanup);
    }

    #[test]
    fn unpolled_finalizer_capture_drop_outside_a_task_keeps_region_authority() {
        bounded(|| {
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            let child = runtime.block_on(async {
                Cx::current()
                    .unwrap()
                    .restrict::<SpawnOnly>()
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap()
            });
            assert!(Cx::current().is_none());
            let dropped = Arc::new(AtomicUsize::new(0));
            let capture = Dropped {
                count: Arc::clone(&dropped),
                notify: None,
                restricted: true,
            };
            drop(child.defer_sync(move || drop(capture)));
            assert!(
                Cx::current().is_none(),
                "capture drop restores the ambient stack"
            );
            let capture = Dropped {
                count: Arc::clone(&dropped),
                notify: None,
                restricted: true,
            };
            drop(child.defer_async(async move { drop(capture) }));
            assert!(
                Cx::current().is_none(),
                "future drop restores the ambient stack"
            );
            assert_eq!(dropped.load(Ordering::SeqCst), 2);
            runtime.block_on(child.close()).unwrap();
            let report = runtime.shutdown_drained(Duration::from_secs(5));
            assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
        });
    }

    async fn completion_retains_finalizer_panic(cx: Cx, _: bool) {
        const MESSAGE: &str = "owned finalizer completion panic";
        for asynchronous_panic in [false, true] {
            let child = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let region = child.region_id();
            let events = Arc::new(Mutex::new(Vec::new()));
            let (ready, mut parked) = oneshot::channel();
            let (resume, mut resumed) = oneshot::channel();
            let older_events = Arc::clone(&events);
            child
                .defer_async(async move {
                    let cleanup = Cx::current().unwrap();
                    older_events.lock().unwrap().push("older-start");
                    witness_pending(resumed.recv(&cleanup), ready)
                        .await
                        .unwrap();
                    older_events.lock().unwrap().push("older-done");
                })
                .await
                .unwrap();

            let panic_events = Arc::clone(&events);
            if asynchronous_panic {
                child
                    .defer_async(async move {
                        yield_now().await;
                        panic_events.lock().unwrap().push("panic");
                        panic!("{MESSAGE}");
                    })
                    .await
                    .unwrap();
            } else {
                child
                    .defer_sync(move || {
                        panic_events.lock().unwrap().push("panic");
                        panic!("{MESSAGE}");
                    })
                    .await
                    .unwrap();
            }
            let newest_events = Arc::clone(&events);
            child
                .defer_sync(move || newest_events.lock().unwrap().push("newest"))
                .await
                .unwrap();

            let mut closer = cx.spawn(move |_| child.close_with_result()).unwrap();
            parked.recv(&cx).await.unwrap();
            assert_eq!(
                *events.lock().unwrap(),
                ["newest", "panic", "older-start"]
            );
            assert!(
                !closer.is_finished(),
                "a cleanup panic must not publish before older cleanup drains"
            );
            resume.send_blocking(()).unwrap();
            let completion: ChildRegionCompletion = closer.join(&cx).await.unwrap().unwrap();
            assert_eq!(completion.region, region);
            assert!(
                matches!(&completion.outcome, Outcome::Panicked(payload) if payload.message() == MESSAGE)
            );
            assert!(
                matches!(&completion.cleanup_outcome, Some(Outcome::Panicked(payload)) if payload.message() == MESSAGE)
            );
            assert_eq!(
                completion.descendant_panic.as_ref().map(|payload| payload.message()),
                Some(MESSAGE)
            );
            assert_eq!(
                *events.lock().unwrap(),
                ["newest", "panic", "older-start", "older-done"]
            );
        }
    }

    #[test]
    fn completion_retains_sync_and_async_panics_after_remaining_lifo_cleanup() {
        native(completion_retains_finalizer_panic);
    }

    async fn completion_propagates_descendant_panic(cx: Cx, _: bool) {
        const MESSAGE: &str = "nested body completion panic";
        let outer = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        let middle = outer
            .cx()
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        let leaf = middle
            .cx()
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        let regions = [outer.region_id(), middle.region_id(), leaf.region_id()];
        let cleaned = Arc::new(AtomicUsize::new(0));
        let cleanup_count = Arc::clone(&cleaned);
        outer
            .defer_sync(move || {
                cleanup_count.fetch_add(1, Ordering::SeqCst);
            })
            .await
            .unwrap();
        let mut panicking: asupersync::runtime::TaskHandle<()> = leaf
            .cx()
            .spawn(|_| async { panic!("{MESSAGE}") })
            .unwrap();
        assert!(
            matches!(panicking.join(&cx).await, Err(JoinError::Panicked(payload)) if payload.message() == MESSAGE)
        );

        // The join and each close are retirement barriers, so no flag or
        // scheduling delay stands in for completed descendant propagation.
        let leaf_completion = leaf.close_with_result().await.unwrap();
        assert_eq!(leaf_completion.region, regions[2]);
        assert!(
            matches!(&leaf_completion.outcome, Outcome::Panicked(payload) if payload.message() == MESSAGE)
        );
        assert!(leaf_completion.cleanup_outcome.is_none());
        assert_eq!(
            leaf_completion.descendant_panic.as_ref().map(|payload| payload.message()),
            Some(MESSAGE)
        );

        let middle_completion = middle.close_with_result().await.unwrap();
        let outer_completion = outer.close_with_result().await.unwrap();
        for (completion, region) in [
            (&middle_completion, regions[1]),
            (&outer_completion, regions[0]),
        ] {
            assert_eq!(completion.region, region);
            assert!(
                !completion.outcome.is_panicked(),
                "the parent aggregate does not fold descendant task outcomes"
            );
            assert_eq!(
                completion.descendant_panic.as_ref().map(|payload| payload.message()),
                Some(MESSAGE)
            );
        }
        assert!(middle_completion.cleanup_outcome.is_none());
        assert!(matches!(
            &outer_completion.cleanup_outcome,
            Some(Outcome::Ok(()))
        ));
        assert_eq!(cleaned.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn completion_carries_descendant_panic_separately_from_parent_aggregate() {
        native(completion_propagates_descendant_panic);
    }

    async fn completion_separates_body_cancellation(cx: Cx, _: bool) {
        for with_cleanup in [false, true] {
            let child = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let region = child.region_id();
            let cleaned = Arc::new(AtomicUsize::new(0));
            if with_cleanup {
                let cleanup_count = Arc::clone(&cleaned);
                child
                    .defer_async(async move {
                        let cleanup = Cx::current().unwrap();
                        cleanup.checkpoint().expect("cleanup has a masked context");
                        yield_now().await;
                        cleanup_count.fetch_add(1, Ordering::SeqCst);
                    })
                    .await
                    .unwrap();
            }
            let (ready, mut parked) = oneshot::channel();
            let observed = Arc::new(AtomicBool::new(false));
            let body_observed = Arc::clone(&observed);
            let mut body = child
                .cx()
                .spawn(move |body| async move {
                    witness_pending(body.cancelled(), ready).await;
                    body_observed.store(true, Ordering::SeqCst);
                    // cancelled() observes without acknowledging. Returning
                    // here deliberately retains a Cancelled body terminal.
                })
                .unwrap();
            parked.recv(&cx).await.unwrap();
            child
                .cancel(CancelReason::user("separate body and cleanup outcomes"))
                .unwrap();
            assert!(matches!(
                body.join(&cx).await,
                Err(JoinError::Cancelled(_))
            ));
            assert!(observed.load(Ordering::SeqCst));

            // The close receipt survives even when cancellation already
            // finished and retired this region before the close request.
            let completion = child.close_with_result().await.unwrap();
            assert_eq!(completion.region, region);
            assert!(completion.outcome.is_cancelled());
            assert!(completion.descendant_panic.is_none());
            if with_cleanup {
                assert!(matches!(
                    &completion.cleanup_outcome,
                    Some(Outcome::Ok(()))
                ));
                assert_eq!(cleaned.load(Ordering::SeqCst), 1);
            } else {
                assert!(completion.cleanup_outcome.is_none());
                assert_eq!(cleaned.load(Ordering::SeqCst), 0);
            }
        }
    }

    #[test]
    fn completion_distinguishes_successful_or_absent_cleanup_from_body_cancellation() {
        native(completion_separates_body_cancellation);
    }

    async fn cancelled_completion_wait(cx: Cx, _: bool) {
        let (ready, mut closing) = oneshot::channel();
        let (observed, mut cancelled) = oneshot::channel();
        let (cleanup_ready, mut cleanup_parked) = oneshot::channel();
        let (resume, mut resumed) = oneshot::channel();
        let returned = Arc::new(AtomicBool::new(false));
        let owner_returned = Arc::clone(&returned);
        let cleaned = Arc::new(AtomicBool::new(false));
        let finalizer_cleaned = Arc::clone(&cleaned);
        let mut owner = cx
            .spawn(move |owner| async move {
                let child = owner
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                let region = child.region_id();
                child
                    .defer_async(async move {
                        let cleanup = Cx::current().unwrap();
                        witness_pending(resumed.recv(&cleanup), cleanup_ready)
                            .await
                            .unwrap();
                        finalizer_cleaned.store(true, Ordering::SeqCst);
                    })
                    .await
                    .unwrap();
                let mut close = pin!(child.close_with_result());
                let mut ready = Some(ready);
                let mut observed = Some(observed);
                let completion = poll_fn(|task| {
                    let acknowledge = owner.is_cancel_requested() && observed.is_some();
                    if acknowledge {
                        owner
                            .checkpoint()
                            .expect_err("acknowledge cancellation while awaiting completion");
                    }
                    let result = close.as_mut().poll(task);
                    if acknowledge {
                        assert!(
                            result.is_pending(),
                            "cancellation cannot publish while the finalizer is parked"
                        );
                        observed.take().unwrap().send_blocking(()).unwrap();
                    }
                    if result.is_pending()
                        && let Some(ready) = ready.take()
                    {
                        ready.send_blocking(region).unwrap();
                    }
                    result
                })
                .await
                .unwrap();
                owner_returned.store(true, Ordering::SeqCst);
                completion
            })
            .unwrap();

        let region = closing.recv(&cx).await.unwrap();
        cleanup_parked.recv(&cx).await.unwrap();
        owner.abort_with_reason(CancelReason::user("cancel a completion receipt wait"));
        // This acknowledgement is sent only after the cancelled owner has
        // repolled the actual close future and observed another Pending.
        cancelled.recv(&cx).await.unwrap();
        assert!(!returned.load(Ordering::SeqCst));
        assert!(!cleaned.load(Ordering::SeqCst));
        resume.send_blocking(()).unwrap();
        let completion = owner
            .join(&cx)
            .await
            .expect("acknowledged cancellation preserves the completed receipt");
        assert_eq!(completion.region, region);
        assert!(returned.load(Ordering::SeqCst));
        assert!(cleaned.load(Ordering::SeqCst));
        assert!(matches!(
            &completion.cleanup_outcome,
            Some(Outcome::Ok(()))
        ));
        assert!(completion.descendant_panic.is_none());
    }

    #[test]
    fn cancelling_completion_wait_cannot_publish_before_finalizer_quiescence() {
        native(cancelled_completion_wait);
    }
}
