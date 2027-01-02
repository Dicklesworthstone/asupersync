use super::*;
use crate::runtime::{Runtime, RuntimeBuilder};
use std::sync::mpsc as std_mpsc;
use std::thread;

fn build_test_runtime() -> Runtime {
    RuntimeBuilder::multi_thread()
        .worker_threads(2)
        .enable_platform_reactor(true)
        .build()
        .expect("bonded sdk test runtime")
}

fn bonded_sdk_tmp(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "atp_sdk_bonded_{label}_{}_{nanos}",
        std::process::id()
    ))
}

fn bonded_sdk_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
        .collect()
}

fn loopback_listen() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback listen addr")
}

/// (a)-(c): drive the receiver through the SDK handle (spawn + live
/// progress) and two donor legs through the SDK `run()` builder, asserting a
/// byte-identical commit, both donors enrolled + contributing, and live
/// progress with per-donor ingress + aggregate symbols + blocks_remaining
/// reaching 0 + a Completed terminal snapshot.
#[test]
fn bonded_sdk_two_donor_loopback_reports_progress_and_commits() {
    let root = bonded_sdk_tmp("two_donor_progress");
    let donor_a_dir = root.join("donor-a");
    let donor_b_dir = root.join("donor-b");
    let recv_copy_dir = root.join("recv-copy");
    let dst_dir = root.join("dst");
    for dir in [&donor_a_dir, &donor_b_dir, &recv_copy_dir, &dst_dir] {
        std::fs::create_dir_all(dir).expect("create e2e dir");
    }
    let payload = bonded_sdk_payload(200_003);
    for dir in [&donor_a_dir, &donor_b_dir, &recv_copy_dir] {
        std::fs::write(dir.join("payload.bin"), &payload).expect("write e2e payload");
    }

    type ReceiverOutput = Result<(BondedReceiveReport, Vec<BondedTransferProgress>), String>;
    let (ready_tx, ready_rx) = std_mpsc::channel::<SocketAddr>();
    let receiver = {
        let recv_source = recv_copy_dir.join("payload.bin");
        let dest = dst_dir.clone();
        thread::spawn(move || -> ReceiverOutput {
            let runtime = build_test_runtime();
            runtime.block_on(runtime.handle().spawn(async move {
                let cx = Cx::current().expect("bonded sdk receiver cx");
                let mut handle = match BondedTransfer::receive(dest, recv_source)
                    .expect_donors(2)
                    .listen(loopback_listen())
                    .udp_bind("127.0.0.1")
                    .allow_unauthenticated_lab(true)
                    .max_block_size(64 * 1024)
                    .accept_timeout(Duration::from_secs(30))
                    .spawn(&cx)
                {
                    AtpOutcome::Ok(handle) => handle,
                    AtpOutcome::Err(err) => return Err(format!("spawn error: {err:?}")),
                    AtpOutcome::Cancelled(reason) => {
                        return Err(format!("spawn cancelled: {reason:?}"));
                    }
                    AtpOutcome::Panicked(payload) => {
                        return Err(format!("spawn panicked: {payload:?}"));
                    }
                };
                let control = handle
                    .control_addr()
                    .await
                    .ok_or_else(|| "receiver never bound its control listener".to_string())?;
                ready_tx
                    .send(control)
                    .map_err(|_| "send bonded control addr".to_string())?;
                let mut snapshots = Vec::new();
                while let Some(snapshot) = handle.next_progress().await {
                    snapshots.push(snapshot);
                }
                match handle.wait_for_completion().await {
                    AtpOutcome::Ok(report) => Ok((report, snapshots)),
                    other => Err(format!("receiver did not commit: {other:?}")),
                }
            }))
        })
    };
    let control = ready_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("bonded receiver bound its control listener");

    let spawn_donor = |source: PathBuf| {
        thread::spawn(move || -> Result<BondedDonateReport, String> {
            let runtime = build_test_runtime();
            runtime.block_on(runtime.handle().spawn(async move {
                let cx = Cx::current().expect("bonded sdk donor cx");
                match BondedTransfer::donate(source, control)
                    .allow_unauthenticated_lab(true)
                    .max_block_size(64 * 1024)
                    .accept_timeout(Duration::from_secs(30))
                    .run(&cx)
                    .await
                {
                    AtpOutcome::Ok(BondedReport::Donate(report)) => Ok(report),
                    other => Err(format!("donor failed: {other:?}")),
                }
            }))
        })
    };
    let donor_a = spawn_donor(donor_a_dir.join("payload.bin"));
    let donor_b = spawn_donor(donor_b_dir.join("payload.bin"));

    let report_a = donor_a
        .join()
        .expect("donor A thread")
        .expect("donor A succeeds");
    let report_b = donor_b
        .join()
        .expect("donor B thread")
        .expect("donor B succeeds");
    let (report, snapshots) = receiver
        .join()
        .expect("receiver thread")
        .expect("bonded sdk receive commits");

    // (a) byte-identical commit through the SDK.
    assert!(report.committed, "bonded receive must commit: {report:?}");
    assert_eq!(report.bytes_received, payload.len() as u64);
    assert_eq!(report.files, 1);
    assert_eq!(report.enrolled_donors, 2);
    let received = std::fs::read(dst_dir.join("payload.bin")).expect("read committed file");
    assert_eq!(received, payload, "commit must be byte-identical");

    // (b) both donors enrolled with distinct identities and contributed.
    assert_ne!(report_a.donor_index, report_b.donor_index);
    assert_eq!(report_a.donor_count, 2);
    assert_eq!(report_b.donor_count, 2);
    assert!(report_a.receipt.committed && report_b.receipt.committed);
    assert_eq!(
        report.donor_ingress.len(),
        2,
        "both donors must appear in terminal ingress: {:?}",
        report.donor_ingress
    );
    for (donor_index, stats) in &report.donor_ingress {
        assert!(
            stats.symbols_accepted > 0,
            "donor {donor_index} must contribute accepted symbols: {stats:?}"
        );
    }

    // (c) live progress: per-donor ingress + aggregate symbols + blocks
    // remaining reaching 0 + a Completed terminal snapshot.
    assert!(
        !snapshots.is_empty(),
        "receiver must emit at least one live progress snapshot"
    );
    let completed = snapshots
        .iter()
        .rev()
        .find(|snapshot| snapshot.is_complete())
        .expect("a Completed terminal snapshot must be observed");
    assert_eq!(completed.phase, TransferPhase::Completed);
    assert_eq!(
        completed.blocks_remaining, 0,
        "blocks_remaining must reach 0: {completed:?}"
    );
    assert!(completed.blocks_total >= 1);
    assert!(
        completed.symbols_accepted > 0,
        "aggregate symbols_accepted must be positive: {completed:?}"
    );
    assert!((completed.progress_percent() - 100.0).abs() < f64::EPSILON);
    assert_eq!(completed.transfer_id, report.transfer_id);

    let with_donors = snapshots
        .iter()
        .find(|snapshot| !snapshot.donor_ingress.is_empty())
        .expect("a snapshot carrying per-donor ingress must be observed");
    assert!(
        with_donors
            .donor_ingress
            .iter()
            .any(|(_, stats)| stats.symbols_accepted > 0),
        "a live snapshot must carry a contributing donor: {:?}",
        with_donors.donor_ingress
    );
}

/// Spawn a receiver that waits for donors, stop it with `stop`, and return the
/// reason that it reports. It must unwind cleanly (no hang, no commit).
fn reason_of_a_stopped_receiver(
    label: &str,
    stop: impl FnOnce(&BondedReceiveHandle) + Send + 'static,
) -> CancelReason {
    let root = bonded_sdk_tmp(label);
    let recv_copy_dir = root.join("recv-copy");
    let dst_dir = root.join("dst");
    for dir in [&recv_copy_dir, &dst_dir] {
        std::fs::create_dir_all(dir).expect("create cancel dir");
    }
    std::fs::write(
        recv_copy_dir.join("payload.bin"),
        bonded_sdk_payload(96_007),
    )
    .expect("write cancel payload");

    let committed_path = dst_dir.join("payload.bin");
    let runtime = build_test_runtime();
    let report = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("bonded sdk cancel cx");
        let mut handle = match BondedTransfer::receive(dst_dir, recv_copy_dir.join("payload.bin"))
            .expect_donors(2)
            .listen(loopback_listen())
            .udp_bind("127.0.0.1")
            .allow_unauthenticated_lab(true)
            .max_block_size(64 * 1024)
            .accept_timeout(Duration::from_secs(30))
            .spawn(&cx)
        {
            AtpOutcome::Ok(handle) => handle,
            other => panic!(
                "bonded receiver spawn must succeed: {}",
                outcome_label(&other)
            ),
        };
        // Wait until the receiver has bound + entered its donor-accept wait,
        // then cancel: no donors will ever connect.
        let bound = handle.control_addr().await;
        assert!(bound.is_some(), "receiver must bind before cancel");
        stop(&handle);
        handle.wait_for_completion().await
    }));

    assert!(
        !committed_path.exists(),
        "a cancelled bonded transfer must commit nothing"
    );
    // The cancellation surfaces as Cancelled, whether a checkpoint or the
    // interrupted accept noticed it first.
    match report {
        AtpOutcome::Cancelled(reason) => reason,
        other => panic!("cancelled receiver must unwind clean, got {other:?}"),
    }
}

/// (d) cancel-correctness through the handle.
#[test]
fn bonded_sdk_receiver_cancel_unwinds_clean() {
    let reason = reason_of_a_stopped_receiver("cancel", |handle| {
        let cancel = futures_lite::future::block_on(handle.cancel());
        assert!(
            matches!(cancel, AtpOutcome::Ok(())),
            "cancel request must succeed"
        );
    });
    assert_eq!(reason.kind, crate::types::CancelKind::User);
    assert_eq!(reason.message.as_deref(), Some("bonded transfer cancelled"));
}

/// br-asupersync-bi2462.358: whatever else stops the receiver, the report
/// gives that reason. It always said "bonded transfer cancelled".
#[test]
fn bonded_sdk_receiver_reports_why_its_task_was_stopped() {
    for stopped_by in [
        CancelReason::deadline().with_message("the transfer took too long"),
        CancelReason::shutdown().with_message("the host goes down"),
    ] {
        let given = stopped_by.clone();
        let reason = reason_of_a_stopped_receiver("stopped", move |handle| {
            handle.task.abort_with_reason(given);
        });
        assert_eq!(reason.kind, stopped_by.kind);
        assert_eq!(reason.message, stopped_by.message);
    }
}

/// Small helper so a spawn-failure panic can name the outcome without
/// requiring `Debug` on the handle inside the `Ok` arm.
fn outcome_label(outcome: &AtpOutcome<BondedReceiveHandle>) -> String {
    match outcome {
        AtpOutcome::Ok(_) => "ok".to_string(),
        AtpOutcome::Err(err) => format!("err: {err:?}"),
        AtpOutcome::Cancelled(reason) => format!("cancelled: {reason:?}"),
        AtpOutcome::Panicked(payload) => format!("panicked: {payload:?}"),
    }
}

#[test]
fn bonded_transfer_defaults_match_cli() {
    let receive = BondedTransfer::receive("/dst", "/src");
    assert_eq!(receive.listen.port(), DEFAULT_BONDED_CONTROL_PORT);
    assert!(receive.listen.ip().is_unspecified());
    assert_eq!(receive.expect_donors, 1);
    assert_eq!(receive.donor_bandwidth_limit, None);
    assert_eq!(receive.peer_id, "atp-bond-receiver");
    assert_eq!(receive.max_block_size, DEFAULT_BONDED_MAX_BLOCK_SIZE);
    assert!(receive.symbol_size.is_none());
    assert_eq!(receive.effective_symbol_size(), DEFAULT_SYMBOL_SIZE);

    // Unauthenticated lab config resolves with no descriptor key id.
    let lab = BondedTransfer::receive("/dst", "/src").allow_unauthenticated_lab(true);
    assert!(lab.build_config().is_ok());
    assert_eq!(lab.resolved_auth_key_id().expect("auth id"), None);

    // A valid high-entropy key + the lab flag conflict; the same key alone
    // yields a stable fingerprint.
    const VALID_KEY_HEX: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let conflict = BondedTransfer::receive("/dst", "/src")
        .auth_key_hex(VALID_KEY_HEX)
        .allow_unauthenticated_lab(true);
    assert!(conflict.build_config().is_err());

    let keyed = BondedTransfer::receive("/dst", "/src").auth_key_hex(VALID_KEY_HEX);
    let key_id = keyed.resolved_auth_key_id().expect("auth id");
    assert!(
        key_id
            .as_deref()
            .is_some_and(|id| id.starts_with("rq-auth-sha256:")),
        "auth key id must be a stable fingerprint: {key_id:?}"
    );

    // Missing auth with no lab opt-out fails closed.
    assert!(
        BondedTransfer::receive("/dst", "/src")
            .build_config()
            .is_err()
    );
}

#[test]
fn bonded_donor_bandwidth_limit_defaults_sets_and_clears() {
    let donor = BondedTransfer::donate("/src", loopback_listen()).allow_unauthenticated_lab(true);
    assert_eq!(
        donor
            .build_send_options()
            .expect("default options")
            .bandwidth_limit(),
        None
    );
    for limit in [1, 65_536, u64::MAX] {
        let capped = donor.clone().donor_bandwidth_limit(Some(limit));
        assert_eq!(
            capped
                .build_send_options()
                .expect("capped options")
                .bandwidth_limit(),
            Some(limit)
        );
        assert!(
            capped.build_config().is_ok(),
            "cap must preserve the explicit lab auth configuration"
        );
        assert_eq!(
            capped
                .donor_bandwidth_limit(None)
                .build_send_options()
                .expect("cleared options")
                .bandwidth_limit(),
            None
        );
    }
    let zero = donor.donor_bandwidth_limit(Some(0));
    let error = zero.build_send_options().expect_err("zero cap must fail");
    assert!(
        matches!(&error, RqError::Source(message) if message.contains("must be greater than zero")),
        "zero cap must explain the invalid setting: {error}"
    );
    assert_eq!(
        zero.donor_bandwidth_limit(None)
            .build_send_options()
            .expect("cleared zero cap")
            .bandwidth_limit(),
        None
    );
}

#[test]
fn bonded_donor_zero_bandwidth_fails_before_auth_and_source_access() {
    let root = bonded_sdk_tmp("donor-bandwidth-validation");
    let source = root.join("missing.bin");
    let runtime = build_test_runtime();
    runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("donor bandwidth validation cx");
        // No authentication or source exists. Zero must fail before either is
        // examined; the other configurations must retain normal auth validation.
        let donor = BondedTransfer::donate(source, loopback_listen());
        let outcome = donor.clone().donor_bandwidth_limit(Some(0)).run(&cx).await;
        assert!(
            matches!(outcome, AtpOutcome::Err(AtpError::Disk(DiskError::IoError))),
            "zero cap must use the existing source/configuration error mapping: {outcome:?}"
        );
        for limit in [None, Some(1), Some(u64::MAX)] {
            let outcome = donor
                .clone()
                .donor_bandwidth_limit(Some(0))
                .donor_bandwidth_limit(limit)
                .run(&cx)
                .await;
            assert!(
                matches!(
                    outcome,
                    AtpOutcome::Err(AtpError::Auth(AuthError::InvalidSignature))
                ),
                "valid or cleared cap must preserve authentication checks: {outcome:?}"
            );
        }
    }));
    assert!(
        !root.exists(),
        "invalid donor settings must not create files"
    );
}

#[test]
fn bonded_receiver_rejects_donor_bandwidth_before_run_or_spawn() {
    let root = bonded_sdk_tmp("receiver-bandwidth-validation");
    let source = root.join("missing.bin");
    let destination = root.join("destination");
    let runtime = build_test_runtime();
    runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("receiver bandwidth validation cx");
        for limit in [0, 1, u64::MAX] {
            let receiver =
                BondedTransfer::receive(&destination, &source).donor_bandwidth_limit(Some(limit));
            let run = receiver.clone().run(&cx).await;
            assert!(
                matches!(
                    run,
                    AtpOutcome::Err(AtpError::Protocol(ProtocolError::SessionStateMismatch))
                ),
                "receiver must reject a donor cap before auth or source access: {run:?}"
            );
            let spawn = receiver.spawn(&cx);
            assert!(
                matches!(
                    &spawn,
                    AtpOutcome::Err(AtpError::Protocol(ProtocolError::SessionStateMismatch))
                ),
                "receiver must reject a donor cap before spawning: {}",
                outcome_label(&spawn)
            );
        }
        let cleared = BondedTransfer::receive(destination, source)
            .donor_bandwidth_limit(Some(1))
            .donor_bandwidth_limit(None)
            .run(&cx)
            .await;
        assert!(
            matches!(
                cleared,
                AtpOutcome::Err(AtpError::Auth(AuthError::InvalidSignature))
            ),
            "clearing a receiver cap must restore normal authentication checks: {cleared:?}"
        );
    }));
    assert!(
        !root.exists(),
        "rejected receiver cap must not create the destination"
    );
}

#[test]
fn bonded_progress_percent_is_block_ratio() {
    let mut progress = BondedTransferProgress {
        transfer_id: "t".to_string(),
        symbols_accepted: 0,
        bytes_total: 0,
        blocks_total: 4,
        blocks_remaining: 4,
        feedback_rounds: 0,
        reallocated_repair_windows: 0,
        enrolled_donors: 0,
        donor_ingress: Vec::new(),
        phase: TransferPhase::DataTransfer,
    };
    assert!((progress.progress_percent() - 0.0).abs() < f64::EPSILON);
    assert!(!progress.is_complete());
    progress.blocks_remaining = 1;
    assert!((progress.progress_percent() - 75.0).abs() < f64::EPSILON);
    progress.blocks_remaining = 0;
    progress.phase = TransferPhase::Completed;
    assert!((progress.progress_percent() - 100.0).abs() < f64::EPSILON);
    assert!(progress.is_complete());
}
