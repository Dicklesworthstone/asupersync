//! FrankenOS §3.4 (#110 / br-asupersync-yhueis): Record-backed join retirement
//! ordering across pending mailbox admission, deterministic Lab, native
//! single/multi-worker runtimes, denial/cancel/panic/rapid-completion/slot-reuse
//! edge cases, standalone immediate paths, and negative-control schedule
//! minimization.

#![cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use asupersync::channel::oneshot;
use asupersync::cx::{ChildRegionSpec, Cx};
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::record::region::RegionLimits;
use asupersync::runtime::{JoinError, RootDrainOutcome, RuntimeBuilder, TaskHandle, yield_now};
use asupersync::types::{Budget, CancelReason, RegionId, TaskId};
use asupersync::util::ArenaIndex;
use serde::Serialize;

const REPLAY_COMMAND: &str = "cargo test -p asupersync --locked --test task_handle_retirement_pending_admission -- --nocapture";

struct CountingWaker(Arc<AtomicUsize>);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting_waker(counter: Arc<AtomicUsize>) -> Waker {
    Waker::from(Arc::new(CountingWaker(counter)))
}

fn current_git_revision() -> String {
    Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unverified-working-tree".to_string())
}

#[derive(Debug, Clone, Serialize)]
struct CaseReceipt {
    case_id: String,
    status: String,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct AuditReport {
    issue: String,
    tested_revision: String,
    target: String,
    features: Vec<String>,
    replay_command: String,
    passed: usize,
    failed: usize,
    unrun: usize,
    cases: Vec<CaseReceipt>,
}

/// 1. Standalone handles (`TaskHandle::new`, no TaskRecord) retain immediate
///    terminal delivery without waiting on any scheduler retirement.
#[test]
fn standalone_handle_without_record_retains_immediate_delivery() {
    let cx = Cx::for_testing();
    let (tx, rx) = oneshot::channel::<Result<u64, JoinError>>();
    let mut handle = TaskHandle::new(TaskId::from_arena(ArenaIndex::new(90, 1)), rx, Weak::new());

    assert!(!handle.is_finished());
    assert_eq!(handle.try_join(), Ok(None));

    tx.send(&cx, Ok(77)).expect("send standalone result");
    assert!(
        handle.is_finished(),
        "standalone handle without a TaskRecord must report finished immediately"
    );
    assert_eq!(handle.try_join(), Ok(Some(77)));
    assert_eq!(handle.try_join(), Err(JoinError::PolledAfterCompletion));
}

/// 2. Deterministic Lab (`LabRuntime` + `Cx::spawn` mailbox path):
///    exercises rapid completion, panic, cancellation before publication,
///    admission denial (closed region & `max_tasks = 0`), and arena slot reuse
///    across generations without stranded joins, double wakes, or cross-gen
///    result contamination.
#[test]
fn deterministic_lab_mailbox_join_lifecycle_and_slot_reuse() {
    let mut lab = LabRuntime::new(LabConfig::new(110_001));
    let root = lab.state.create_root_region(Budget::INFINITE);

    let completed = Arc::new(AtomicBool::new(false));
    let completed_flag = Arc::clone(&completed);
    let observed_gen_pairs = Arc::new(Mutex::new(Vec::<(TaskId, TaskId)>::new()));
    let observed_gens_for_task = Arc::clone(&observed_gen_pairs);

    let (driver_id, _driver_handle) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("Lab task must have current Cx");

            // A. Rapid completion burst (32 immediately-ready mailbox spawns).
            let mut handles = Vec::with_capacity(32);
            for i in 0..32_u64 {
                let h = cx.spawn(move |_child_cx| async move { i * 3 + 1 }).expect("spawn burst");
                handles.push((i, h));
            }
            for (i, mut h) in handles {
                let value = h.join(&cx).await.expect("burst task succeeds");
                assert_eq!(value, i * 3 + 1);
                assert_eq!(h.try_join(), Err(JoinError::PolledAfterCompletion));
            }

            // B. Panic through mailbox spawn.
            let mut panicking = cx
                .spawn(|_child_cx| async move {
                    panic!("lab mailbox panic");
                    #[allow(unreachable_code)]
                    0_u64
                })
                .expect("spawn panicking");
            let panic_res = panicking.join(&cx).await;
            assert!(
                matches!(panic_res, Err(JoinError::Panicked(_))),
                "panicking mailbox task must report JoinError::Panicked, got {panic_res:?}"
            );

            // C. Cancellation before publication (abort immediately while request
            //    is still queued in the spawn mailbox, before admission runs!).
            let mut cancelled = cx
                .spawn(|child_cx| async move {
                    let _ = child_cx.checkpoint();
                    yield_now().await;
                    999_u64
                })
                .expect("spawn pre-publication cancel");
            cancelled.abort_with_reason(CancelReason::user("pre-publication"));
            let cancel_res = cancelled.join(&cx).await;
            assert!(
                matches!(cancel_res, Err(JoinError::Cancelled(_))),
                "pre-publication abort must resolve to JoinError::Cancelled, got {cancel_res:?}"
            );

            // D. Admission denial (`RegionLimits::max_tasks = 0`) delivers
            //    immediate `JoinError::Cancelled` without stranding!
            let denied_child = cx
                .open_child_region_with_limits(
                    ChildRegionSpec::inherit(),
                    RegionLimits {
                        max_tasks: Some(0),
                        ..RegionLimits::unlimited()
                    },
                )
                .await
                .expect("open capped child region");
            let mut denied_handle = denied_child
                .cx()
                .spawn(|_child_cx| async move { 123_u64 })
                .expect("mailbox enqueue into capped region");
            let denied_res = denied_handle.join(&cx).await;
            assert!(
                matches!(denied_res, Err(JoinError::Cancelled(_))),
                "admission denial must resolve to JoinError::Cancelled without stranding, got {denied_res:?}"
            );
            denied_child
                .close()
                .await
                .expect("capped child region closes cleanly");

            // E. Sequential arena slot reuse across generations: verify each
            //    generation receives strictly its own result and never collides.
            let mut first = cx.spawn(|_| async { 1001_u64 }).expect("spawn gen 0");
            assert_eq!(first.join(&cx).await.expect("gen 0 join"), 1001);
            let id_first = first.task_id();

            let mut second = cx.spawn(|_| async { 2002_u64 }).expect("spawn gen 1");
            assert_eq!(second.join(&cx).await.expect("gen 1 join"), 2002);
            let id_second = second.task_id();

            assert_ne!(id_first, id_second, "reused slot must carry a distinct TaskId");
            assert_eq!(
                first.try_join(),
                Err(JoinError::PolledAfterCompletion),
                "first handle must never observe second generation's result"
            );
            observed_gens_for_task.lock().unwrap().push((id_first, id_second));

            completed_flag.store(true, Ordering::SeqCst);
        })
        .expect("create lab driver task");

    lab.scheduler.lock().schedule(driver_id, 0);
    lab.run_until_quiescent();

    assert!(
        completed.load(Ordering::SeqCst),
        "Lab driver task must complete all lifecycle checks"
    );
    let pairs = observed_gen_pairs.lock().unwrap();
    assert_eq!(pairs.len(), 1);
    let (id1, id2) = pairs[0];
    assert_eq!(
        id1.arena_index().index(),
        id2.arena_index().index(),
        "sequential Lab spawns should exercise real arena slot index reuse"
    );
    assert!(
        id2.arena_index().generation() > id1.arena_index().generation(),
        "reused slot must advance generation"
    );
    assert!(
        lab.is_quiescent(),
        "Lab runtime must reach quiescence with zero leaked tasks"
    );
}

/// 3. Native runtime (`current_thread` and 2-worker `multi_thread`, both
///    unified and sharded state): exercises real mailbox `Cx::spawn`,
///    `Cx::spawn_local` (on current_thread), pre-publication cancel, panic,
///    rapid completion burst, and post-join quiescence.
#[test]
fn native_runtime_mailbox_joins_observe_retirement_and_drain_quiescently() {
    for (workers, sharded) in [(1, false), (1, true), (2, false), (2, true)] {
        let builder = if workers == 1 {
            RuntimeBuilder::current_thread()
        } else {
            RuntimeBuilder::new().worker_threads(workers)
        };
        let runtime = builder
            .with_sharded_state(sharded)
            .build()
            .expect("build native runtime");

        runtime.block_on(async move {
            let root = Cx::current().expect("root Cx");

            // Rapid burst via Cx::spawn
            let mut handles = Vec::with_capacity(64);
            for i in 0..64_u64 {
                let h = root
                    .spawn(move |_| async move { i * 7 + 3 })
                    .expect("spawn");
                handles.push((i, h));
            }
            for (i, mut h) in handles {
                assert_eq!(h.join(&root).await.expect("join burst"), i * 7 + 3);
            }

            // Local !Send mailbox spawn on current-thread runtime
            if workers == 1 {
                let local_cell = std::rc::Rc::new(std::cell::Cell::new(55_u64));
                let cell_clone = std::rc::Rc::clone(&local_cell);
                let mut local_handle = root
                    .spawn_local(move |_| async move { cell_clone.get() + 1 })
                    .expect("spawn_local");
                assert_eq!(local_handle.join(&root).await.expect("local join"), 56);
            }

            // Pre-publication cancellation
            let mut aborted = root
                .spawn(|child_cx| async move {
                    let _ = child_cx.checkpoint();
                    yield_now().await;
                    42_u64
                })
                .expect("spawn pre-pub cancel");
            aborted.abort_with_reason(CancelReason::user("native pre-pub abort"));
            assert!(matches!(
                aborted.join(&root).await,
                Err(JoinError::Cancelled(_))
            ));

            // Panic
            let mut panicking = root
                .spawn(|_| async move {
                    panic!("native mailbox panic");
                    #[allow(unreachable_code)]
                    0_u64
                })
                .expect("spawn panic");
            assert!(matches!(
                panicking.join(&root).await,
                Err(JoinError::Panicked(_))
            ));
        });

        let report = runtime.shutdown_drained(Duration::from_secs(5));
        assert_eq!(
            report.outcome,
            RootDrainOutcome::Quiescent,
            "runtime (workers={workers}, sharded={sharded}) must drain quiescently: {report:?}"
        );
        assert_eq!(report.live_tasks, 0);
        assert_eq!(report.pending_spawns, 0);
        assert_eq!(report.pending_obligations, 0);
    }
}

/// 4. Negative control & schedule minimizer on the public Lab API:
///    Demonstrates that bypassing retirement for an admitted `LabRuntime`
///    record (using an unbarriered `TaskHandle::new` directly paired with an
///    admitted `TaskRecord`) is caught by the retirement-ordering oracle,
///    minimized to a 3-step counterexample schedule, and emits a structured
///    audit report with separate `passed`, `failed`, and `unrun` counts.
#[test]
fn public_retirement_oracle_negative_control_minimizes_mismatch_and_emits_report() {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Step {
        Admit(usize),
        DeliverAndCheckPrematureJoin {
            logical: usize,
            bypass_retirement: bool,
        },
        Retire(usize),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Violation {
        logical: usize,
        task_id: TaskId,
        step_index: usize,
    }

    /// A task that waits at its gate, admitted through the spawn mailbox. Only such a task has
    /// a retirement barrier; one of `RuntimeState::create_task` has none.
    struct Admitted {
        handle: TaskHandle<u64>,
        gate: Arc<AtomicBool>,
        retired: bool,
    }

    fn admit(lab: &mut LabRuntime, root: RegionId, value: u64) -> Admitted {
        let gate = Arc::new(AtomicBool::new(false));
        let spawned = Arc::new(Mutex::new(None));
        let (task_gate, handle_slot) = (Arc::clone(&gate), Arc::clone(&spawned));
        let (driver, _driver_handle) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                let cx = Cx::current().expect("a lab task has a Cx");
                let handle = cx.spawn(move |_| {
                    poll_fn(move |_| {
                        if task_gate.load(Ordering::Acquire) {
                            Poll::Ready(value)
                        } else {
                            Poll::Pending
                        }
                    })
                });
                *handle_slot.lock().unwrap() = Some(handle.expect("the mailbox takes the task"));
            })
            .expect("admit the driver");
        lab.scheduler.lock().schedule(driver, 0);
        lab.run_until_idle();
        let handle = spawned.lock().unwrap().take();
        Admitted {
            handle: handle.expect("the driver has run"),
            gate,
            retired: false,
        }
    }

    fn execute_schedule(steps: &[Step]) -> Result<(), Violation> {
        let mut lab = LabRuntime::new(LabConfig::new(110_999));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let mut admitted: BTreeMap<usize, Admitted> = BTreeMap::new();
        let mut noop_cx = Context::from_waker(Waker::noop());
        let observer_cx = Cx::for_testing();

        for (step_index, &step) in steps.iter().enumerate() {
            match step {
                Step::Admit(logical) => {
                    admitted.insert(logical, admit(&mut lab, root, logical as u64));
                }
                Step::DeliverAndCheckPrematureJoin {
                    logical,
                    bypass_retirement,
                } => {
                    let Some(task) = admitted.get_mut(&logical) else {
                        continue;
                    };
                    let (task_id, retired) = (task.handle.task_id(), task.retired);
                    if !retired {
                        // Polled here and not by the lab, which would retire the record too.
                        assert!(lab.state.task(task_id).is_some(), "the task is admitted");
                        task.gate.store(true, Ordering::Release);
                        let stored = lab.state.get_stored_future(task_id);
                        assert!(
                            stored
                                .expect("the task waits at its gate")
                                .poll(&mut noop_cx)
                                .is_ready(),
                            "the task has sent its result"
                        );
                    }
                    if bypass_retirement {
                        // Negative control: pair the still-unretired admitted record
                        // with an open barrier (bypassing retirement).
                        let (tx, rx) = oneshot::channel::<Result<u64, JoinError>>();
                        let mut bypassed = TaskHandle::new(task_id, rx, Weak::new());
                        let _ = tx.send(&observer_cx, Ok(logical as u64));
                        let wakes = Arc::new(AtomicUsize::new(0));
                        let waker = counting_waker(wakes);
                        let mut poll_cx = Context::from_waker(&waker);
                        if matches!(bypassed.poll_join(&mut poll_cx), Poll::Ready(Ok(_)))
                            && !retired
                            && lab.state.task(task_id).is_some()
                        {
                            return Err(Violation {
                                logical,
                                task_id,
                                step_index,
                            });
                        }
                    } else {
                        // Positive control: the handle of the admitted record has its
                        // result, and must not show it while the record is unretired.
                        let mut poll_cx = Context::from_waker(Waker::noop());
                        if task.handle.poll_join(&mut poll_cx).is_ready() && !retired {
                            return Err(Violation {
                                logical,
                                task_id,
                                step_index,
                            });
                        }
                    }
                }
                Step::Retire(logical) => {
                    if let Some(task) = admitted.get_mut(&logical)
                        && !task.retired
                    {
                        let _ = lab.state.task_completed(task.handle.task_id());
                        task.retired = true;
                    }
                }
            }
        }
        Ok(())
    }

    fn delta_minimize(failing: &[Step]) -> Vec<Step> {
        let mut current = failing.to_vec();
        assert!(execute_schedule(&current).is_err());
        let mut progress = true;
        while progress {
            progress = false;
            let mut idx = 0;
            while idx < current.len() {
                let mut candidate = current.clone();
                candidate.remove(idx);
                if execute_schedule(&candidate).is_err() {
                    current = candidate;
                    progress = true;
                } else {
                    idx += 1;
                }
            }
        }
        current
    }

    // Positive control passes oracle cleanly.
    let clean = vec![
        Step::Admit(0),
        Step::Admit(1),
        Step::DeliverAndCheckPrematureJoin {
            logical: 0,
            bypass_retirement: false,
        },
        Step::Retire(0),
        Step::DeliverAndCheckPrematureJoin {
            logical: 1,
            bypass_retirement: false,
        },
        Step::Retire(1),
    ];
    assert_eq!(execute_schedule(&clean), Ok(()));

    // Negative control triggers violation and minimizes down to 2 steps (Admit(2) + Bypass(2))!
    let bypassing = vec![
        Step::Admit(0),
        Step::Admit(1),
        Step::Admit(2),
        Step::DeliverAndCheckPrematureJoin {
            logical: 0,
            bypass_retirement: false,
        },
        Step::Retire(0),
        Step::DeliverAndCheckPrematureJoin {
            logical: 1,
            bypass_retirement: false,
        },
        Step::DeliverAndCheckPrematureJoin {
            logical: 2,
            bypass_retirement: true,
        },
        Step::Retire(1),
        Step::Retire(2),
    ];
    let violation = execute_schedule(&bypassing).expect_err("oracle must catch retirement bypass");
    assert_eq!(violation.logical, 2);

    let minimized = delta_minimize(&bypassing);
    assert_eq!(
        minimized,
        vec![
            Step::Admit(2),
            Step::DeliverAndCheckPrematureJoin {
                logical: 2,
                bypass_retirement: true,
            },
        ],
        "delta-minimized schedule must isolate the exact 2-step counterexample"
    );
    assert_eq!(
        execute_schedule(&minimized)
            .expect_err("minimized schedule must reproduce violation")
            .logical,
        2
    );

    // Confirm a pending join future is cancel-safe without panicking when dropped
    // before completion on a standalone handle too.
    let cx = Cx::for_testing();
    let (_tx, rx) = oneshot::channel::<Result<u64, JoinError>>();
    let mut standalone =
        TaskHandle::new(TaskId::from_arena(ArenaIndex::new(91, 1)), rx, Weak::new());
    let wakes = Arc::new(AtomicUsize::new(0));
    let waker = counting_waker(Arc::clone(&wakes));
    let mut poll_cx = Context::from_waker(&waker);
    {
        let mut join_fut = pin!(standalone.join(&cx));
        assert!(join_fut.as_mut().poll(&mut poll_cx).is_pending());
    }

    let cases = vec![
        CaseReceipt {
            case_id: "RETIRE-01-CLEAN-ORACLE".to_string(),
            status: "passed".to_string(),
            detail: "clean Lab schedule observed 0 premature joins".to_string(),
        },
        CaseReceipt {
            case_id: "RETIRE-02-NEGATIVE-BYPASS-DETECTED".to_string(),
            status: "passed".to_string(),
            detail: format!(
                "oracle detected bypass on logical task {} (minimized {} -> {} steps)",
                violation.logical,
                bypassing.len(),
                minimized.len()
            ),
        },
    ];
    let report = AuditReport {
        issue: "Dicklesworthstone/asupersync#110".to_string(),
        tested_revision: current_git_revision(),
        target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        features: vec!["default".to_string(), "full-runtime".to_string()],
        replay_command: REPLAY_COMMAND.to_string(),
        passed: cases.iter().filter(|c| c.status == "passed").count(),
        failed: cases.iter().filter(|c| c.status == "failed").count(),
        unrun: cases.iter().filter(|c| c.status == "unrun").count(),
        cases,
    };
    assert_eq!(report.passed, 2);
    assert_eq!(report.failed, 0);
    assert_eq!(report.unrun, 0);
    println!(
        "AUDIT_110_RETIREMENT_REPORT:\n{}",
        serde_json::to_string_pretty(&report).expect("serialize report")
    );
}
