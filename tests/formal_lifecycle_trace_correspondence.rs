//! Formal lifecycle trace correspondence acceptance tests (#103 / FrankenOS §3.4).
//!
//! Verifies end-to-end that:
//! 1. Both the real native runtime (`RuntimeBuilder` multi-worker and
//!    current-thread) and the deterministic lab runtime (`LabRuntime`) emit
//!    bounded lifecycle traces covering region state transitions, obligation
//!    acquisition/settlement, cancellation, budget charges, finalization, and
//!    arena `(slot, generation)` identity reuse.
//! 2. An independent JSON decoder + formal transition-rule checker accepts
//!    legal concurrent terminal histories without requiring unrelated
//!    operations to serialize.
//! 3. Negative controls (missing obligation settlement, duplicate obligation
//!    release, premature region close, stale/aliased/regressed slot identity,
//!    unsupported forced retirement vs cooperative cleanup, and truncated /
//!    bounded-overflow logs) each fail closed with a named first mismatch or
//!    explicit `Incomplete` verdict.
//! 4. Seed sweeps preserve the exact seed, full trace, named mismatch, and
//!    replay command for the first divergent schedule, and disabling
//!    observation does not change public execution outcomes.

use asupersync::channel::oneshot;
use asupersync::cx::{ChildRegionSpec, Cx};
use asupersync::io::{AsyncReadExt, AsyncWriteExt, duplex};
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::net::{TcpListener, TcpStream};
use asupersync::runtime::{RootDrainOutcome, RuntimeBuilder, yield_now};
use asupersync::trace::{
    FormalLifecycleCheckOptions, FormalLifecycleVerdict, LifecycleAbortReason,
    LifecycleAuditReport, LifecycleCaseReport, LifecycleCaseStatus, LifecycleEvent,
    LifecycleEventKind, LifecycleObligationKind, LifecycleObservationConfig, LifecycleRegionState,
    LifecycleRuntimeKind, LifecycleSeverity, LifecycleTraceSnapshot, RegionTransitionCause,
    SlotIdentity, TaskRetirementMode, check_lifecycle_trace, decode_and_check_lifecycle_trace_json,
    run_lifecycle_seed_sweep,
};
use asupersync::types::{Budget, CancelReason};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const REPLAY_COMMAND: &str =
    "cargo test -p asupersync --locked --test formal_lifecycle_trace_correspondence";

#[derive(Debug, Clone, PartialEq, Eq)]
struct NestedWorkloadOutcome {
    committed_send_value: u64,
    cancelled_send_was_aborted: bool,
    joined_value: u64,
    io_echo: Vec<u8>,
    reused_region_value: u64,
    finalizer_order: Vec<&'static str>,
}

/// Shared nested-region workload executed identically on BOTH the real native
/// runtime and the deterministic lab runtime:
/// - nested child regions (`outer` -> `inner`) with finite poll-quota budgets;
/// - pending send committed (`oneshot::reserve` -> yield -> `send`);
/// - pending send cooperatively cancelled and aborted (`oneshot::reserve` ->
///   checkpoint -> drop/abort);
/// - concurrent `TaskHandle::join`;
/// - concurrent bidirectional async I/O (`asupersync::io::duplex`);
/// - LIFO sync + async finalizers on both `inner` and `outer`;
/// - cooperative cancellation and structured close;
/// - second sibling region opened after `outer` closes to exercise real arena
///   `(slot, generation)` reuse.
async fn run_nested_region_workload(cx: &Cx) -> NestedWorkloadOutcome {
    let finalizer_log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

    // 1. Open outer child region with finite poll-quota budget so budget charges
    //    are observed on both native and lab runtimes.
    let outer = cx
        .open_child_region(
            ChildRegionSpec::inherit().with_budget(Budget::INFINITE.with_poll_quota(256)),
        )
        .await
        .expect("open outer child region");

    // Register two LIFO finalizers on outer (sync then async -> async runs first, then sync).
    {
        let log = Arc::clone(&finalizer_log);
        outer
            .defer_sync(move || {
                log.lock().unwrap().push("outer_sync_first_registered");
            })
            .await
            .expect("register outer sync finalizer");
    }
    {
        let log = Arc::clone(&finalizer_log);
        outer
            .defer_async(async move {
                yield_now().await;
                log.lock().unwrap().push("outer_async_second_registered");
            })
            .await
            .expect("register outer async finalizer");
    }

    // 2. Open nested inner region inside outer.
    let inner = outer
        .cx()
        .open_child_region(
            ChildRegionSpec::inherit().with_budget(Budget::INFINITE.with_poll_quota(128)),
        )
        .await
        .expect("open inner nested region");

    {
        let log = Arc::clone(&finalizer_log);
        inner
            .defer_sync(move || {
                log.lock().unwrap().push("inner_sync_finalizer");
            })
            .await
            .expect("register inner sync finalizer");
    }

    // 3. Pending send that reserves an obligation, yields while sibling work
    //    runs concurrently, then commits.
    let (tx_commit, mut rx_commit) = oneshot::channel::<u64>();
    let mut commit_sender = inner
        .cx()
        .spawn(move |task_cx| async move {
            let permit = tx_commit.reserve(&task_cx).expect("reserve commit permit");
            yield_now().await;
            yield_now().await;
            permit.send(42).expect("commit send permit");
        })
        .expect("spawn commit sender");

    // 4. Pending send that reserves an obligation and waits at checkpoints
    //    until the nested region cancels it cooperatively (aborting its permit).
    let (tx_cancel, mut rx_cancel) = oneshot::channel::<u64>();
    let (cancel_armed_tx, mut cancel_armed_rx) = oneshot::channel::<()>();
    let _cancel_sender = inner
        .cx()
        .spawn(move |task_cx| async move {
            let _permit = tx_cancel.reserve(&task_cx).expect("reserve cancel permit");
            let _ = cancel_armed_tx.send(&task_cx, ());
            loop {
                if task_cx.checkpoint().is_err() {
                    // Cooperative cleanup: dropping `_permit` aborts SendPermit.
                    break;
                }
                yield_now().await;
            }
        })
        .expect("spawn cancellable pending sender");

    // 5. Concurrent task joined via `TaskHandle::join`.
    let mut join_worker = inner
        .cx()
        .spawn(move |_task_cx| async move {
            yield_now().await;
            yield_now().await;
            77u64
        })
        .expect("spawn join worker");

    let mut joiner = inner
        .cx()
        .spawn(move |task_cx| async move {
            yield_now().await;
            join_worker.join(&task_cx).await.expect("join worker")
        })
        .expect("spawn joiner");

    // 6. Concurrent bidirectional async I/O (`duplex` with backpressure).
    let (mut client_io, mut server_io) = duplex(16);
    let mut io_server = inner
        .cx()
        .spawn(move |_task_cx| async move {
            let mut buf = [0u8; 12];
            server_io.read_exact(&mut buf).await.expect("io read");
            yield_now().await;
            server_io.write_all(&buf).await.expect("io echo write");
            server_io.shutdown().await.expect("io shutdown");
        })
        .expect("spawn io server");

    let mut io_client = inner
        .cx()
        .spawn(move |_task_cx| async move {
            let payload = b"audit-103-io";
            client_io.write_all(payload).await.expect("io write");
            let mut echoed = vec![0u8; payload.len()];
            client_io
                .read_exact(&mut echoed)
                .await
                .expect("io read echo");
            echoed
        })
        .expect("spawn io client");

    // Wait for concurrent non-cancelled operations + armed pending-cancel task.
    let committed_send_value = rx_commit.recv(cx).await.expect("receive committed send");
    commit_sender.join(cx).await.expect("join commit sender");
    let joined_value = joiner.join(cx).await.expect("join joiner");
    let io_echo = io_client.join(cx).await.expect("join io client");
    io_server.join(cx).await.expect("join io server");
    cancel_armed_rx
        .recv(cx)
        .await
        .expect("cancel sender reserved pending send permit");

    // 7. Cooperatively cancel inner region and close inner -> outer.
    inner
        .cancel(CancelReason::user("audit-103-inner-cancel"))
        .expect("cancel inner region");
    inner.close().await.expect("close inner region");
    let cancelled_send_was_aborted = rx_cancel.recv(cx).await.is_err();

    outer.close().await.expect("close outer region");

    // 8. Open a fresh sibling child region AFTER outer closed to force arena
    //    slot reuse (same slot index at generation + 1).
    let reused = cx
        .open_child_region(
            ChildRegionSpec::inherit().with_budget(Budget::INFINITE.with_poll_quota(32)),
        )
        .await
        .expect("open slot-reusing sibling region");
    let mut reused_task = reused
        .cx()
        .spawn(move |_task_cx| async move {
            yield_now().await;
            99u64
        })
        .expect("spawn task in reused region");
    let reused_region_value = reused_task.join(cx).await.expect("join reused task");
    reused.close().await.expect("close reused region");

    let finalizer_order = finalizer_log.lock().unwrap().clone();
    NestedWorkloadOutcome {
        committed_send_value,
        cancelled_send_was_aborted,
        joined_value,
        io_echo,
        reused_region_value,
        finalizer_order,
    }
}

fn assert_expected_outcome(outcome: &NestedWorkloadOutcome) {
    assert_eq!(outcome.committed_send_value, 42);
    assert!(outcome.cancelled_send_was_aborted);
    assert_eq!(outcome.joined_value, 77);
    assert_eq!(outcome.io_echo, b"audit-103-io");
    assert_eq!(outcome.reused_region_value, 99);
    assert_eq!(
        outcome.finalizer_order,
        vec![
            "inner_sync_finalizer",
            "outer_async_second_registered",
            "outer_sync_first_registered",
        ],
        "nested region LIFO finalizer order must match formal CLOSE-RUN-FINALIZER rule"
    );
}

fn run_native_workload(
    worker_threads: Option<usize>,
    observation: Option<LifecycleObservationConfig>,
) -> (NestedWorkloadOutcome, Option<LifecycleTraceSnapshot>) {
    let mut builder = match worker_threads {
        Some(n) => RuntimeBuilder::new().worker_threads(n),
        None => RuntimeBuilder::current_thread(),
    };
    builder = match observation {
        Some(cfg) => builder.lifecycle_observation(cfg),
        None => builder.disable_lifecycle_observation(),
    };
    let runtime = builder.build().expect("build native runtime");
    let outcome = runtime.block_on(async {
        let cx = Cx::current().expect("root cx");
        run_nested_region_workload(&cx).await
    });
    let drain = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(
        drain.outcome,
        RootDrainOutcome::Quiescent,
        "native root drain must finish cleanly: {drain:?}"
    );
    let snapshot = runtime.lifecycle_trace_snapshot();
    (outcome, snapshot)
}

fn run_lab_workload(
    seed: u64,
    worker_count: usize,
    observation: Option<LifecycleObservationConfig>,
) -> (
    NestedWorkloadOutcome,
    Option<LifecycleTraceSnapshot>,
    u64,
    u64,
) {
    let mut config = LabConfig::new(seed).worker_count(worker_count);
    config = match observation {
        Some(cfg) => config.lifecycle_observation(cfg),
        None => config.disable_lifecycle_observation(),
    };
    let mut lab = LabRuntime::new(config);
    let root = lab.state.create_root_region(Budget::INFINITE);
    let outcome_slot: Arc<Mutex<Option<NestedWorkloadOutcome>>> = Arc::new(Mutex::new(None));
    let outcome_writer = Arc::clone(&outcome_slot);
    let (root_task, _handle) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab root cx");
            let outcome = run_nested_region_workload(&cx).await;
            *outcome_writer.lock().unwrap() = Some(outcome);
        })
        .expect("create lab root task");
    lab.scheduler.lock().schedule(root_task, 0);
    let _steps_body = lab.run_until_quiescent();

    // Close the root region cleanly so the lab trace covers terminal root close.
    let cancel_effects = lab
        .state
        .cancel_request(root, &CancelReason::shutdown(), None);
    let (tasks, wakes) = cancel_effects.into_parts();
    for (tid, prio) in tasks {
        lab.scheduler.lock().schedule_cancel(tid, prio);
    }
    wakes.dispatch();
    lab.state.advance_region_state(root);
    let _steps_close = lab.run_until_quiescent();

    assert!(
        lab.is_quiescent(),
        "lab runtime must reach full quiescence for seed {seed}"
    );
    let outcome = outcome_slot
        .lock()
        .unwrap()
        .take()
        .expect("lab workload produced outcome");
    let snapshot = lab.lifecycle_trace_snapshot();
    (outcome, snapshot, lab.steps(), lab.now().as_nanos())
}

fn assert_rich_lifecycle_coverage(snapshot: &LifecycleTraceSnapshot, label: &str) {
    assert!(!snapshot.is_truncated(), "{label}: trace must not truncate");
    let has_region_created = snapshot
        .events
        .iter()
        .any(|e| matches!(e.kind, LifecycleEventKind::RegionCreated { .. }));
    let has_draining_or_closing = snapshot.events.iter().any(|e| {
        matches!(
            e.kind,
            LifecycleEventKind::RegionStateChanged {
                to: LifecycleRegionState::Closing | LifecycleRegionState::Draining,
                ..
            }
        )
    });
    let has_finalizing = snapshot.events.iter().any(|e| {
        matches!(
            e.kind,
            LifecycleEventKind::RegionStateChanged {
                to: LifecycleRegionState::Finalizing,
                ..
            }
        )
    });
    let has_closed = snapshot.events.iter().any(|e| {
        matches!(
            e.kind,
            LifecycleEventKind::RegionStateChanged {
                to: LifecycleRegionState::Closed,
                ..
            }
        )
    });
    let has_obl_commit = snapshot
        .events
        .iter()
        .any(|e| matches!(e.kind, LifecycleEventKind::ObligationCommitted { .. }));
    let has_obl_abort = snapshot
        .events
        .iter()
        .any(|e| matches!(e.kind, LifecycleEventKind::ObligationAborted { .. }));
    let has_cancel_req = snapshot
        .events
        .iter()
        .any(|e| matches!(e.kind, LifecycleEventKind::TaskCancelRequested { .. }));
    let has_cancel_ack = snapshot
        .events
        .iter()
        .any(|e| matches!(e.kind, LifecycleEventKind::TaskCancelAcknowledged { .. }));
    let has_budget_charge = snapshot
        .events
        .iter()
        .any(|e| matches!(e.kind, LifecycleEventKind::BudgetCharged { .. }));
    let has_finalizer_reg = snapshot
        .events
        .iter()
        .any(|e| matches!(e.kind, LifecycleEventKind::FinalizerRegistered { .. }));
    let has_finalizer_start = snapshot
        .events
        .iter()
        .any(|e| matches!(e.kind, LifecycleEventKind::FinalizerStarted { .. }));
    let has_finalizer_done = snapshot
        .events
        .iter()
        .any(|e| matches!(e.kind, LifecycleEventKind::FinalizerCompleted { .. }));

    assert!(has_region_created, "{label}: missing RegionCreated");
    assert!(
        has_draining_or_closing,
        "{label}: missing Closing/Draining region transition"
    );
    assert!(has_finalizing, "{label}: missing Finalizing transition");
    assert!(has_closed, "{label}: missing Closed transition");
    assert!(has_obl_commit, "{label}: missing ObligationCommitted");
    assert!(has_obl_abort, "{label}: missing ObligationAborted");
    assert!(has_cancel_req, "{label}: missing TaskCancelRequested");
    assert!(has_cancel_ack, "{label}: missing TaskCancelAcknowledged");
    assert!(has_budget_charge, "{label}: missing BudgetCharged");
    assert!(has_finalizer_reg, "{label}: missing FinalizerRegistered");
    assert!(has_finalizer_start, "{label}: missing FinalizerStarted");
    assert!(has_finalizer_done, "{label}: missing FinalizerCompleted");
}

#[test]
fn native_runtime_nested_region_traces_satisfy_formal_rules_and_tcp_io() {
    // 1. Multi-worker native runtime (concurrent execution without artificial serialization).
    let (multi_outcome, multi_snapshot) =
        run_native_workload(Some(2), Some(LifecycleObservationConfig::new(4096)));
    assert_expected_outcome(&multi_outcome);
    let multi_snapshot = multi_snapshot.expect("native multi-worker lifecycle snapshot");
    assert_eq!(multi_snapshot.runtime_kind, LifecycleRuntimeKind::Native);
    assert_rich_lifecycle_coverage(&multi_snapshot, "native-multi-worker");

    let json = multi_snapshot.to_json().expect("serialize native trace");
    let verdict =
        decode_and_check_lifecycle_trace_json(&json, FormalLifecycleCheckOptions::terminal())
            .expect("independently decode native trace json");
    match verdict {
        FormalLifecycleVerdict::Legal {
            checked_events,
            regions_observed,
            tasks_observed,
            obligations_observed,
            budget_charges_observed,
            finalizers_observed,
            slot_reuses_observed,
        } => {
            assert!(checked_events > 20);
            assert!(regions_observed >= 4, "root + outer + inner + reused");
            assert!(tasks_observed >= 8);
            assert!(obligations_observed >= 2, "commit + cancel SendPermits");
            assert!(budget_charges_observed >= 1);
            assert!(finalizers_observed >= 3);
            assert!(
                slot_reuses_observed >= 1,
                "closing outer before opening reused sibling must trigger real arena slot reuse"
            );
        }
        other => panic!("multi-worker native trace failed formal check: {other:?}"),
    }

    // 2. Current-thread native runtime with real OS loopback TCP I/O inside a nested region.
    let runtime = RuntimeBuilder::current_thread()
        .lifecycle_observation(LifecycleObservationConfig::new(4096))
        .build()
        .expect("build current-thread native runtime");
    let echoed = runtime.block_on(async {
        let cx = Cx::current().expect("root cx");
        let region = cx
            .open_child_region(
                ChildRegionSpec::inherit().with_budget(Budget::INFINITE.with_poll_quota(128)),
            )
            .await
            .expect("open tcp child region");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback tcp listener");
        let addr = listener.local_addr().expect("listener local addr");

        let mut server = region
            .cx()
            .spawn(move |_task_cx| async move {
                let (mut stream, _) = listener.accept().await.expect("accept tcp");
                let mut buf = [0u8; 10];
                stream.read_exact(&mut buf).await.expect("tcp server read");
                stream.write_all(&buf).await.expect("tcp server write");
                stream
                    .shutdown(std::net::Shutdown::Write)
                    .expect("tcp server shutdown");
            })
            .expect("spawn tcp server");

        let mut client = region
            .cx()
            .spawn(move |_task_cx| async move {
                let mut stream = TcpStream::connect(addr).await.expect("connect tcp");
                stream.write_all(b"real-tcp!0").await.expect("tcp write");
                let mut out = vec![0u8; 10];
                stream.read_exact(&mut out).await.expect("tcp read");
                out
            })
            .expect("spawn tcp client");

        let reply = client.join(&cx).await.expect("join tcp client");
        server.join(&cx).await.expect("join tcp server");
        region.close().await.expect("close tcp region");
        reply
    });
    assert_eq!(echoed, b"real-tcp!0");
    assert_eq!(
        runtime.shutdown_drained(Duration::from_secs(5)).outcome,
        RootDrainOutcome::Quiescent
    );
    let tcp_snapshot = runtime
        .lifecycle_trace_snapshot()
        .expect("tcp native snapshot");
    let tcp_json = tcp_snapshot.to_json().expect("serialize tcp trace");
    let tcp_verdict =
        decode_and_check_lifecycle_trace_json(&tcp_json, FormalLifecycleCheckOptions::terminal())
            .expect("decode tcp trace");
    assert!(
        tcp_verdict.is_legal(),
        "real loopback TCP nested region trace must pass formal check: {tcp_verdict:?}"
    );
}

#[test]
fn lab_runtime_nested_region_sweep_verifies_concurrent_interleavings_and_reports_audit() {
    let seeds: [u64; 6] = [0x1030, 0x1031, 0x1032, 0x1033, 0x1034, 0x1035];
    let mut completion_orders = BTreeSet::new();
    let mut cases = Vec::new();

    for &seed in &seeds {
        let (outcome, snapshot, _steps, _time_ns) =
            run_lab_workload(seed, 2, Some(LifecycleObservationConfig::new(4096)));
        assert_expected_outcome(&outcome);
        let snapshot = snapshot.expect("lab lifecycle snapshot");
        assert_eq!(snapshot.runtime_kind, LifecycleRuntimeKind::Lab);
        assert_eq!(snapshot.seed, Some(seed));
        assert_rich_lifecycle_coverage(&snapshot, &format!("lab-seed-{seed:#x}"));

        // Extract task completion order (slot, generation) to verify concurrent
        // schedules are accepted without forcing unrelated tasks to serialize.
        let order: Vec<SlotIdentity> = snapshot
            .events
            .iter()
            .filter_map(|e| match e.kind {
                LifecycleEventKind::TaskCompleted { task, .. } => Some(task),
                _ => None,
            })
            .collect();
        completion_orders.insert(order);

        let json = snapshot.to_json().expect("serialize lab trace");
        let verdict =
            decode_and_check_lifecycle_trace_json(&json, FormalLifecycleCheckOptions::terminal())
                .expect("decode lab trace json");
        match &verdict {
            FormalLifecycleVerdict::Legal {
                obligations_observed,
                budget_charges_observed,
                finalizers_observed,
                slot_reuses_observed,
                ..
            } => {
                assert!(*obligations_observed >= 2);
                assert!(*budget_charges_observed >= 1);
                assert!(*finalizers_observed >= 3);
                assert!(*slot_reuses_observed >= 1);
            }
            other => panic!("lab seed {seed:#x} failed formal check: {other:?}"),
        }

        cases.push(LifecycleCaseReport {
            name: format!("lab_nested_region_seed_{seed:#x}"),
            status: LifecycleCaseStatus::Passed,
            seed: Some(seed),
            replay_command: format!(
                "ASUPERSYNC_LIFECYCLE_SEED={seed} {REPLAY_COMMAND} -- --exact lab_runtime_nested_region_sweep_verifies_concurrent_interleavings_and_reports_audit"
            ),
            verdict: Some(verdict),
            detail: "legal terminal history verified via independent JSON decode".to_owned(),
        });
    }

    assert!(
        completion_orders.len() >= 2,
        "expected distinct concurrent completion orders across lab seeds without forced serialization, observed {} order(s)",
        completion_orders.len()
    );

    let report = LifecycleAuditReport {
        tested_revision: option_env!("ASUPERSYNC_TESTED_REV")
            .unwrap_or("workspace-head")
            .to_owned(),
        target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        features: vec!["default".to_owned(), "full-runtime".to_owned()],
        replay_command: REPLAY_COMMAND.to_owned(),
        passed: cases.len(),
        failed: 0,
        unrun: 0,
        first_divergent_schedule: None,
        cases,
    };
    let report_json = serde_json::to_string(&report).expect("serialize audit report");
    assert!(report_json.contains("\"failed\":0"));
    assert!(report_json.contains("\"unrun\":0"));
    assert!(report_json.contains("\"passed\":6"));
}

#[test]
fn negative_controls_detect_every_illegal_transition_and_truncation() {
    let (_outcome, base_snapshot, _steps, _time_ns) =
        run_lab_workload(0x1030, 2, Some(LifecycleObservationConfig::new(4096)));
    let base = base_snapshot.expect("base lab trace");
    assert!(
        check_lifecycle_trace(&base, FormalLifecycleCheckOptions::terminal()).is_legal(),
        "unmutated baseline trace must be legal"
    );

    // (a1) Missing obligation settlement before task completion.
    {
        let mut missing_settle = base.clone();
        let commit_pos = missing_settle
            .events
            .iter()
            .position(|e| matches!(e.kind, LifecycleEventKind::ObligationCommitted { .. }))
            .expect("base trace has ObligationCommitted");
        missing_settle.events.remove(commit_pos);
        missing_settle.total_observed = missing_settle.events.len() as u64;

        let verdict = decode_and_check_lifecycle_trace_json(
            &missing_settle.to_json().unwrap(),
            FormalLifecycleCheckOptions::terminal(),
        )
        .unwrap();
        let m = verdict
            .mismatch()
            .expect("missing settlement must produce named mismatch");
        assert_eq!(m.rule_id, "FML-OBL-005");
        assert_eq!(m.rule_name, "TaskCompletedWithUnsettledObligation");
    }

    // (a2) Missing obligation settlement at end of trace (even when task did not complete yet).
    {
        let r0 = SlotIdentity::new(0, 0);
        let t0 = SlotIdentity::new(0, 0);
        let o0 = SlotIdentity::new(0, 0);
        let synthetic = LifecycleTraceSnapshot {
            runtime_kind: LifecycleRuntimeKind::Synthetic,
            seed: None,
            capacity: 16,
            total_observed: 3,
            dropped_events: 0,
            events: vec![
                LifecycleEvent {
                    seq: 0,
                    time_ns: 0,
                    kind: LifecycleEventKind::RegionCreated {
                        region: r0,
                        parent: None,
                    },
                },
                LifecycleEvent {
                    seq: 1,
                    time_ns: 1,
                    kind: LifecycleEventKind::TaskSpawned {
                        task: t0,
                        region: r0,
                        is_finalizer: false,
                    },
                },
                LifecycleEvent {
                    seq: 2,
                    time_ns: 2,
                    kind: LifecycleEventKind::ObligationReserved {
                        obligation: o0,
                        holder: t0,
                        region: r0,
                        kind: LifecycleObligationKind::SendPermit,
                    },
                },
            ],
        };
        let verdict = check_lifecycle_trace(&synthetic, FormalLifecycleCheckOptions::terminal());
        let m = verdict
            .mismatch()
            .expect("missing terminal settlement must fail");
        assert_eq!(m.rule_id, "FML-OBL-006");
        assert_eq!(m.rule_name, "MissingObligationSettlement");
        assert!(m.event_index.is_none());
    }

    // (b) Duplicate obligation release.
    {
        let mut dup_release = base.clone();
        let commit_pos = dup_release
            .events
            .iter()
            .position(|e| matches!(e.kind, LifecycleEventKind::ObligationCommitted { .. }))
            .expect("base trace has ObligationCommitted");
        let (obligation, holder, region, kind) = match dup_release.events[commit_pos].kind {
            LifecycleEventKind::ObligationCommitted {
                obligation,
                holder,
                region,
                kind,
            } => (obligation, holder, region, kind),
            _ => unreachable!(),
        };
        let inserted = LifecycleEvent {
            seq: 0,
            time_ns: dup_release.events[commit_pos].time_ns,
            kind: LifecycleEventKind::ObligationAborted {
                obligation,
                holder,
                region,
                kind,
                reason: LifecycleAbortReason::Explicit,
            },
        };
        dup_release.events.insert(commit_pos + 1, inserted);
        for (i, e) in dup_release.events.iter_mut().enumerate() {
            e.seq = i as u64;
        }
        dup_release.total_observed = dup_release.events.len() as u64;

        let verdict = decode_and_check_lifecycle_trace_json(
            &dup_release.to_json().unwrap(),
            FormalLifecycleCheckOptions::terminal(),
        )
        .unwrap();
        let m = verdict
            .mismatch()
            .expect("duplicate release must fail with named mismatch");
        assert_eq!(m.rule_id, "FML-OBL-003");
        assert_eq!(m.rule_name, "DuplicateObligationRelease");
        assert_eq!(m.event_index, Some(commit_pos + 1));
    }

    // (c) Premature region close: (1) Open -> Closed skipping phases, (2) Closed with live task,
    //     (3) Closed with pending obligation, (4) Closed with unclosed child region.
    {
        let r0 = SlotIdentity::new(0, 0);
        let r1 = SlotIdentity::new(1, 0);
        let t0 = SlotIdentity::new(0, 0);
        let o0 = SlotIdentity::new(0, 0);

        // (c1) Illegal edge Open -> Closed.
        let skip_phases = LifecycleTraceSnapshot {
            runtime_kind: LifecycleRuntimeKind::Synthetic,
            seed: None,
            capacity: 16,
            total_observed: 2,
            dropped_events: 0,
            events: vec![
                LifecycleEvent {
                    seq: 0,
                    time_ns: 0,
                    kind: LifecycleEventKind::RegionCreated {
                        region: r0,
                        parent: None,
                    },
                },
                LifecycleEvent {
                    seq: 1,
                    time_ns: 1,
                    kind: LifecycleEventKind::RegionStateChanged {
                        region: r0,
                        parent: None,
                        from: LifecycleRegionState::Open,
                        to: LifecycleRegionState::Closed,
                        cause: RegionTransitionCause::CompleteClose,
                    },
                },
            ],
        };
        let m = check_lifecycle_trace(&skip_phases, FormalLifecycleCheckOptions::terminal())
            .mismatch()
            .expect("Open->Closed must fail")
            .clone();
        assert_eq!(m.rule_id, "FML-REGION-003");
        assert_eq!(m.rule_name, "IllegalRegionStateTransition");

        // (c2) Premature Finalizing -> Closed with live task (caught at Finalizing gate FML-REGION-006).
        let premature_with_task = LifecycleTraceSnapshot {
            runtime_kind: LifecycleRuntimeKind::Synthetic,
            seed: None,
            capacity: 16,
            total_observed: 4,
            dropped_events: 0,
            events: vec![
                LifecycleEvent {
                    seq: 0,
                    time_ns: 0,
                    kind: LifecycleEventKind::RegionCreated {
                        region: r0,
                        parent: None,
                    },
                },
                LifecycleEvent {
                    seq: 1,
                    time_ns: 1,
                    kind: LifecycleEventKind::TaskSpawned {
                        task: t0,
                        region: r0,
                        is_finalizer: false,
                    },
                },
                LifecycleEvent {
                    seq: 2,
                    time_ns: 2,
                    kind: LifecycleEventKind::RegionStateChanged {
                        region: r0,
                        parent: None,
                        from: LifecycleRegionState::Open,
                        to: LifecycleRegionState::Closing,
                        cause: RegionTransitionCause::CloseBegin,
                    },
                },
                LifecycleEvent {
                    seq: 3,
                    time_ns: 3,
                    kind: LifecycleEventKind::RegionStateChanged {
                        region: r0,
                        parent: None,
                        from: LifecycleRegionState::Closing,
                        to: LifecycleRegionState::Finalizing,
                        cause: RegionTransitionCause::BeginFinalize,
                    },
                },
            ],
        };
        let m = check_lifecycle_trace(
            &premature_with_task,
            FormalLifecycleCheckOptions::terminal(),
        )
        .mismatch()
        .expect("premature finalize with live task must fail")
        .clone();
        assert_eq!(m.rule_id, "FML-REGION-006");
        assert_eq!(m.rule_name, "PrematureRegionFinalizeWithLiveTasks");

        // (c3) Premature Finalizing -> Closed while an obligation reserved by a finalizer is unsettled.
        let tf = SlotIdentity::new(1, 0);
        let premature_with_obl = LifecycleTraceSnapshot {
            runtime_kind: LifecycleRuntimeKind::Synthetic,
            seed: None,
            capacity: 16,
            total_observed: 9,
            dropped_events: 0,
            events: vec![
                LifecycleEvent {
                    seq: 0,
                    time_ns: 0,
                    kind: LifecycleEventKind::RegionCreated {
                        region: r0,
                        parent: None,
                    },
                },
                LifecycleEvent {
                    seq: 1,
                    time_ns: 1,
                    kind: LifecycleEventKind::FinalizerRegistered {
                        region: r0,
                        finalizer_id: 1,
                        is_async: true,
                    },
                },
                LifecycleEvent {
                    seq: 2,
                    time_ns: 2,
                    kind: LifecycleEventKind::RegionStateChanged {
                        region: r0,
                        parent: None,
                        from: LifecycleRegionState::Open,
                        to: LifecycleRegionState::Closing,
                        cause: RegionTransitionCause::CloseBegin,
                    },
                },
                LifecycleEvent {
                    seq: 3,
                    time_ns: 3,
                    kind: LifecycleEventKind::RegionStateChanged {
                        region: r0,
                        parent: None,
                        from: LifecycleRegionState::Closing,
                        to: LifecycleRegionState::Finalizing,
                        cause: RegionTransitionCause::BeginFinalize,
                    },
                },
                LifecycleEvent {
                    seq: 4,
                    time_ns: 4,
                    kind: LifecycleEventKind::TaskSpawned {
                        task: tf,
                        region: r0,
                        is_finalizer: true,
                    },
                },
                LifecycleEvent {
                    seq: 5,
                    time_ns: 5,
                    kind: LifecycleEventKind::FinalizerStarted {
                        region: r0,
                        finalizer_id: 1,
                        task: Some(tf),
                        is_async: true,
                    },
                },
                LifecycleEvent {
                    seq: 6,
                    time_ns: 6,
                    kind: LifecycleEventKind::ObligationReserved {
                        obligation: o0,
                        holder: tf,
                        region: r0,
                        kind: LifecycleObligationKind::IoOp,
                    },
                },
                LifecycleEvent {
                    seq: 7,
                    time_ns: 7,
                    kind: LifecycleEventKind::FinalizerCompleted {
                        region: r0,
                        finalizer_id: 1,
                        task: Some(tf),
                        succeeded: true,
                    },
                },
                LifecycleEvent {
                    seq: 8,
                    time_ns: 8,
                    kind: LifecycleEventKind::RegionStateChanged {
                        region: r0,
                        parent: None,
                        from: LifecycleRegionState::Finalizing,
                        to: LifecycleRegionState::Closed,
                        cause: RegionTransitionCause::CompleteClose,
                    },
                },
            ],
        };
        let m = check_lifecycle_trace(&premature_with_obl, FormalLifecycleCheckOptions::terminal())
            .mismatch()
            .expect("premature close with live finalizer task/obligation must fail")
            .clone();
        assert_eq!(m.rule_id, "FML-REGION-007");

        // (c4) Premature finalize with unclosed child region.
        let premature_with_child = LifecycleTraceSnapshot {
            runtime_kind: LifecycleRuntimeKind::Synthetic,
            seed: None,
            capacity: 16,
            total_observed: 4,
            dropped_events: 0,
            events: vec![
                LifecycleEvent {
                    seq: 0,
                    time_ns: 0,
                    kind: LifecycleEventKind::RegionCreated {
                        region: r0,
                        parent: None,
                    },
                },
                LifecycleEvent {
                    seq: 1,
                    time_ns: 1,
                    kind: LifecycleEventKind::RegionCreated {
                        region: r1,
                        parent: Some(r0),
                    },
                },
                LifecycleEvent {
                    seq: 2,
                    time_ns: 2,
                    kind: LifecycleEventKind::RegionStateChanged {
                        region: r0,
                        parent: None,
                        from: LifecycleRegionState::Open,
                        to: LifecycleRegionState::Closing,
                        cause: RegionTransitionCause::CloseBegin,
                    },
                },
                LifecycleEvent {
                    seq: 3,
                    time_ns: 3,
                    kind: LifecycleEventKind::RegionStateChanged {
                        region: r0,
                        parent: None,
                        from: LifecycleRegionState::Closing,
                        to: LifecycleRegionState::Finalizing,
                        cause: RegionTransitionCause::BeginFinalize,
                    },
                },
            ],
        };
        let m = check_lifecycle_trace(
            &premature_with_child,
            FormalLifecycleCheckOptions::terminal(),
        )
        .mismatch()
        .expect("premature finalize with live child must fail")
        .clone();
        assert_eq!(m.rule_id, "FML-REGION-005");
        assert_eq!(m.rule_name, "PrematureRegionFinalizeWithLiveChildren");
    }

    // (d) Stale / reused slot identity confusion on a real trace containing slot reuse.
    {
        let mut stale_trace = base.clone();
        // Find a region created with generation > 0 (a genuinely reused slot!) and rewrite a
        // subsequent event on that region to reference generation 0 (stale identity).
        let reused_region = stale_trace
            .events
            .iter()
            .find_map(|e| match e.kind {
                LifecycleEventKind::RegionCreated { region, .. } if region.generation > 0 => {
                    Some(region)
                }
                _ => None,
            })
            .expect("base trace must contain a real reused region slot (generation > 0)");
        let stale_region = SlotIdentity::new(reused_region.slot, 0);
        let mutated_pos = stale_trace
            .events
            .iter()
            .position(|e| {
                matches!(
                    e.kind,
                    LifecycleEventKind::TaskSpawned { region, .. } if region == reused_region
                )
            })
            .expect("task spawned inside reused region");
        if let LifecycleEventKind::TaskSpawned { ref mut region, .. } =
            stale_trace.events[mutated_pos].kind
        {
            *region = stale_region;
        }
        let verdict = decode_and_check_lifecycle_trace_json(
            &stale_trace.to_json().unwrap(),
            FormalLifecycleCheckOptions::terminal(),
        )
        .unwrap();
        let m = verdict
            .mismatch()
            .expect("stale slot identity must fail with FML-ID-004");
        assert_eq!(m.rule_id, "FML-ID-004");
        assert_eq!(m.rule_name, "StaleSlotIdentityReference");
        assert_eq!(m.event_index, Some(mutated_pos));

        // Also verify live slot aliasing (FML-ID-002) when two generations occupy the same slot simultaneously.
        let alias_trace = LifecycleTraceSnapshot {
            runtime_kind: LifecycleRuntimeKind::Synthetic,
            seed: None,
            capacity: 8,
            total_observed: 2,
            dropped_events: 0,
            events: vec![
                LifecycleEvent {
                    seq: 0,
                    time_ns: 0,
                    kind: LifecycleEventKind::RegionCreated {
                        region: SlotIdentity::new(0, 0),
                        parent: None,
                    },
                },
                LifecycleEvent {
                    seq: 1,
                    time_ns: 1,
                    kind: LifecycleEventKind::RegionCreated {
                        region: SlotIdentity::new(0, 1),
                        parent: None,
                    },
                },
            ],
        };
        let m = check_lifecycle_trace(&alias_trace, FormalLifecycleCheckOptions::terminal())
            .mismatch()
            .expect("live slot aliasing must fail")
            .clone();
        assert_eq!(m.rule_id, "FML-ID-002");
        assert_eq!(m.rule_name, "LiveSlotAliasing");
    }

    // (e) Unsupported forced retirement vs cooperative cleanup.
    {
        let mut forced = base.clone();
        let cancel_complete_pos = forced
            .events
            .iter()
            .position(|e| {
                matches!(
                    e.kind,
                    LifecycleEventKind::TaskCompleted {
                        severity: LifecycleSeverity::Cancelled,
                        retirement: TaskRetirementMode::Cooperative,
                        ..
                    }
                )
            })
            .expect("base trace has cooperative cancelled task completion");
        if let LifecycleEventKind::TaskCompleted {
            ref mut retirement, ..
        } = forced.events[cancel_complete_pos].kind
        {
            *retirement = TaskRetirementMode::ForcedRetirement;
        }
        let verdict = decode_and_check_lifecycle_trace_json(
            &forced.to_json().unwrap(),
            FormalLifecycleCheckOptions::terminal(),
        )
        .unwrap();
        let m = verdict
            .mismatch()
            .expect("forced retirement must be rejected separately from cooperative cleanup");
        assert_eq!(m.rule_id, "FML-RETIRE-001");
        assert_eq!(m.rule_name, "UnsupportedForcedRetirement");
        assert_eq!(m.event_index, Some(cancel_complete_pos));
    }

    // (f) Real bounded overflow / truncated log on BOTH native runtime and lab runtime.
    {
        let (_native_outcome, native_small) =
            run_native_workload(None, Some(LifecycleObservationConfig::new(8)));
        let native_small = native_small.expect("bounded native snapshot");
        assert_eq!(native_small.events.len(), 8);
        assert!(native_small.dropped_events > 0);
        assert!(native_small.is_truncated());
        let native_verdict = decode_and_check_lifecycle_trace_json(
            &native_small.to_json().unwrap(),
            FormalLifecycleCheckOptions::terminal(),
        )
        .unwrap();
        assert!(
            matches!(
                native_verdict,
                FormalLifecycleVerdict::Incomplete {
                    ref rule_id,
                    retained_events: 8,
                    dropped_events,
                    ..
                } if rule_id == "FML-TRUNC-001" && dropped_events > 0
            ),
            "truncated native trace must return explicit Incomplete: {native_verdict:?}"
        );

        let (_lab_outcome, lab_small, _, _) =
            run_lab_workload(0x1030, 1, Some(LifecycleObservationConfig::new(8)));
        let lab_small = lab_small.expect("bounded lab snapshot");
        assert_eq!(lab_small.events.len(), 8);
        assert!(lab_small.dropped_events > 0);
        assert!(lab_small.is_truncated());
        let lab_verdict = decode_and_check_lifecycle_trace_json(
            &lab_small.to_json().unwrap(),
            FormalLifecycleCheckOptions::terminal(),
        )
        .unwrap();
        assert!(
            matches!(
                lab_verdict,
                FormalLifecycleVerdict::Incomplete {
                    ref rule_id,
                    retained_events: 8,
                    dropped_events,
                    ..
                } if rule_id == "FML-TRUNC-001" && dropped_events > 0
            ),
            "truncated lab trace must return explicit Incomplete: {lab_verdict:?}"
        );
    }
}

#[test]
fn first_divergent_schedule_is_preserved_and_disabling_observation_preserves_public_outcome() {
    // 1. Disabling observation on LabRuntime preserves public outcome, virtual time,
    //    and step count identically.
    let seed = 0x1030;
    let (lab_enabled_outcome, lab_enabled_snapshot, lab_enabled_steps, lab_enabled_time) =
        run_lab_workload(seed, 2, Some(LifecycleObservationConfig::new(4096)));
    let (lab_disabled_outcome, lab_disabled_snapshot, lab_disabled_steps, lab_disabled_time) =
        run_lab_workload(seed, 2, None);

    assert!(lab_enabled_snapshot.is_some());
    assert!(
        lab_disabled_snapshot.is_none(),
        "disabled lab observation must return None"
    );
    assert_eq!(
        lab_enabled_outcome, lab_disabled_outcome,
        "disabling lab observation must not change public outcome"
    );
    assert_eq!(
        lab_enabled_steps, lab_disabled_steps,
        "disabling lab observation must not perturb deterministic lab scheduling steps"
    );
    assert_eq!(
        lab_enabled_time, lab_disabled_time,
        "disabling lab observation must not perturb virtual time"
    );

    // 2. Disabling observation on native Runtime preserves public outcome identically.
    let (native_enabled_outcome, native_enabled_snapshot) =
        run_native_workload(None, Some(LifecycleObservationConfig::new(4096)));
    let (native_disabled_outcome, native_disabled_snapshot) = run_native_workload(None, None);
    assert!(native_enabled_snapshot.is_some());
    assert!(
        native_disabled_snapshot.is_none(),
        "disabled native observation must return None"
    );
    assert_eq!(
        native_enabled_outcome, native_disabled_outcome,
        "disabling native observation must not change public outcome"
    );

    // 3. Seed sweep preserves the FIRST divergent schedule (seed, trace, named
    //    mismatch, and replay command) and reproduces it deterministically.
    let sweep_seeds = [0x2001u64, 0x2002, 0x2003, 0x2004, 0x2005];
    let make_seed_trace = |s: u64| {
        let (_outcome, snap, _, _) =
            run_lab_workload(s, 2, Some(LifecycleObservationConfig::new(4096)));
        let mut trace = snap.expect("trace enabled");
        if s == 0x2003 {
            // Plant first divergence: duplicate obligation release on seed 0x2003.
            let pos = trace
                .events
                .iter()
                .position(|e| matches!(e.kind, LifecycleEventKind::ObligationCommitted { .. }))
                .expect("commit event");
            let dup = trace.events[pos].clone();
            trace.events.insert(pos + 1, dup);
            for (i, e) in trace.events.iter_mut().enumerate() {
                e.seq = i as u64;
            }
            trace.total_observed = trace.events.len() as u64;
        } else if s == 0x2005 {
            // Plant a second later divergence to verify FIRST divergent schedule is kept.
            let pos = trace
                .events
                .iter()
                .position(|e| matches!(e.kind, LifecycleEventKind::TaskCompleted { .. }))
                .expect("complete event");
            if let LifecycleEventKind::TaskCompleted {
                ref mut retirement, ..
            } = trace.events[pos].kind
            {
                *retirement = TaskRetirementMode::ForcedRetirement;
            }
        }
        trace
    };

    let sweep = run_lifecycle_seed_sweep(
        &sweep_seeds,
        FormalLifecycleCheckOptions::terminal(),
        |s| {
            format!(
                "ASUPERSYNC_LIFECYCLE_SEED={s} {REPLAY_COMMAND} -- --exact first_divergent_schedule_is_preserved_and_disabling_observation_preserves_public_outcome"
            )
        },
        make_seed_trace,
    );

    assert_eq!(sweep.total_seeds, 5);
    assert_eq!(sweep.passed, 3);
    assert_eq!(sweep.failed, 2);
    assert_eq!(sweep.unrun, 0);

    let first = sweep
        .first_divergent_schedule
        .expect("first divergent schedule must be preserved");
    assert_eq!(
        first.seed,
        Some(0x2003),
        "must preserve the FIRST divergent seed (0x2003), not overwrite with 0x2005"
    );
    assert_eq!(first.runtime_kind, LifecycleRuntimeKind::Lab);
    assert!(
        first
            .replay_command
            .contains(&format!("ASUPERSYNC_LIFECYCLE_SEED={}", 0x2003u64)),
        "replay command must carry exact seed: {}",
        first.replay_command
    );
    let m = first
        .verdict
        .mismatch()
        .expect("first divergence must have named mismatch");
    assert_eq!(m.rule_id, "FML-OBL-003");
    assert_eq!(m.rule_name, "DuplicateObligationRelease");

    // Replaying the preserved seed produces the byte-identical trace and verdict.
    let replayed_trace = make_seed_trace(first.seed.unwrap());
    assert_eq!(
        replayed_trace.to_json().unwrap(),
        first.trace.to_json().unwrap(),
        "replaying preserved seed must reproduce identical serialized trace"
    );
    let replayed_verdict = decode_and_check_lifecycle_trace_json(
        &replayed_trace.to_json().unwrap(),
        FormalLifecycleCheckOptions::terminal(),
    )
    .unwrap();
    assert_eq!(replayed_verdict, first.verdict);
}
