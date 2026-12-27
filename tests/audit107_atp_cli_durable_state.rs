//! Integration acceptance tests for GitHub issue #107:
//! Connect `asupersync atp` `resume`, `cancel`, `transfer-status`, and
//! `inbox {list, accept, reject, clear}` commands to durable authenticated
//! transfer state.
//!
//! Exercises the real compiled `asupersync` CLI binary against isolated live
//! `AtpTransferService` endpoints over real loopback TCP sockets and durable
//! on-disk checkpoints.

#![cfg(all(feature = "cli", not(target_arch = "wasm32")))]

use asupersync::atp::transfer_service::{
    AtpTransferClient, AtpTransferService, CallerCredential, CallerScope, ControlRequest,
    ControlResponse, StageInboxEntryRequest, StartTransferRequest, TransferLifecycleState,
    TransferServiceConfig, TransferServiceError,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::{NamedTempFile, tempdir};

fn asupersync_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_asupersync"))
}

fn run_cli(args: &[&str]) -> Output {
    run_cli_with_token_variable(args, "")
}

fn run_cli_with_token_variable(args: &[&str], token: &str) -> Output {
    Command::new(asupersync_bin())
        .env_remove("ASUPERSYNC_ATP_SERVICE")
        .env_remove("ASUPERSYNC_ATP_CALLER")
        .env_remove("ASUPERSYNC_ATP_TX_ID")
        .env("ASUPERSYNC_ATP_AUTH_TOKEN", token)
        .args(args)
        .output()
        .expect("spawn asupersync CLI binary")
}

/// Every kind of command that asks the transfer control service.
const CONTROL_COMMANDS: [&[&str]; 4] = [
    &["inbox", "list"],
    &["transfer-status"],
    &["resume", "inbox-item-a"],
    &["cancel", "inbox-item-a"],
];

/// A file with `token` for `--auth-token-file`.
fn token_file(token: &str) -> String {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let path = dir.join(format!("audit107-{}", &sha256_hex(token.as_bytes())[..16]));
    // Private from the start, and complete as soon as it has its name.
    let mut file = NamedTempFile::new_in(dir).expect("create token file");
    file.write_all(token.as_bytes()).expect("write token file");
    file.persist(&path).expect("name token file");
    path.to_str().expect("utf8 path").to_owned()
}

fn parse_stdout_json(output: &Output) -> Value {
    let text = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(text.trim()).unwrap_or_else(|err| {
        panic!(
            "expected valid JSON on stdout ({err}); status={:?}; stdout={:?}; stderr={:?}",
            output.status,
            text,
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn parse_stderr_json(output: &Output) -> Value {
    let text = String::from_utf8_lossy(&output.stderr);
    serde_json::from_str(text.trim()).unwrap_or_else(|err| {
        panic!(
            "expected valid JSON on stderr ({err}); status={:?}; stdout={:?}; stderr={:?}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            text
        )
    })
}

fn make_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add(((i * 31) ^ (i >> 5)) as u8))
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn build_service_config(
    data_dir: &Path,
    control_listen: SocketAddr,
    data_listen: SocketAddr,
    staged_inbox: bool,
    clock_secs: Option<u64>,
) -> TransferServiceConfig {
    // The directory of the test. A caller can send and write only what lies below its roots.
    let root = data_dir.parent().expect("a directory beside others");
    let with_roots =
        |caller: CallerCredential| caller.with_source_root(root).with_destination_root(root);
    let mut cfg = TransferServiceConfig::loopback_with_caller(
        data_dir,
        with_roots(CallerCredential::standard("alice", "alice-secret-key")),
    );
    cfg.control_listen = control_listen;
    cfg.data_listen = data_listen;
    cfg.chunk_size = 16 * 1024;
    cfg.staged_inbox = staged_inbox;
    cfg.initial_clock_override_secs = clock_secs;
    cfg.add_caller(with_roots(CallerCredential::standard(
        "bob",
        "bob-secret-key",
    )));
    cfg.add_caller(CallerCredential::with_scopes(
        "auditor-no-inbox",
        "auditor-secret-key",
        [CallerScope::TransferOwner],
    ));
    cfg
}

/// Acceptance test 1:
/// Start a real transfer between isolated endpoints. Interrupt after a verified
/// checkpoint, restart the service and resume by ID via the real `asupersync` CLI.
/// Verify exact content, resumed progress, and exactly one final publication.
#[test]
fn acceptance_1_interrupt_after_verified_checkpoint_restart_and_resume_by_id() {
    let tmp = tempdir().expect("tempdir");
    let sender_dir = tmp.path().join("sender-endpoint");
    let receiver_dir = tmp.path().join("receiver-endpoint");
    let source_path = tmp.path().join("telemetry-snapshot.bin");

    // 8 chunks of 16 KiB = 128 KiB real payload.
    let payload = make_payload(128 * 1024, 0x3A);
    let expected_sha = sha256_hex(&payload);
    fs::write(&source_path, &payload).expect("write source payload");

    let ephemeral = SocketAddr::from(([127, 0, 0, 1], 0));
    let receiver = AtpTransferService::start(build_service_config(
        &receiver_dir,
        ephemeral,
        ephemeral,
        false,
        Some(1_700_000_000),
    ))
    .expect("start receiver endpoint");
    let sender = AtpTransferService::start(build_service_config(
        &sender_dir,
        ephemeral,
        ephemeral,
        false,
        Some(1_700_000_000),
    ))
    .expect("start sender endpoint");

    let transfer_id = "xfer-audit107-resume-001";
    let sender_client = AtpTransferClient::new(
        sender.control_addr().to_string(),
        "alice",
        "alice-secret-key",
    );

    // Stream 3 verified chunks (48 KiB) across real loopback TCP, then cut connection.
    let start_resp = sender_client
        .call(
            "tx-start-001",
            &ControlRequest::StartTransfer(StartTransferRequest {
                transfer_id: transfer_id.to_string(),
                recipient: "alice".to_string(),
                source_path: source_path.clone(),
                remote_data_addr: receiver.data_addr().to_string(),
                chunk_size: Some(16 * 1024),
                expires_at_epoch_secs: None,
                stop_after_chunks: Some(3),
            }),
        )
        .expect("start interrupted transfer");

    let ControlResponse::TransferOperation(op) = start_resp else {
        panic!("expected TransferOperation response, got {start_resp:?}");
    };
    assert_eq!(op.status, "interrupted_checkpointed");
    assert_eq!(op.bytes_checkpointed, 48 * 1024);
    assert_eq!(op.chunks_checkpointed, 3);
    assert!(!op.published);
    assert_eq!(op.publication_count, 0);

    // Confirm receiver durably checkpointed 48 KiB and published NOTHING yet.
    let receiver_rec = receiver
        .inspect_transfer(transfer_id)
        .expect("receiver checkpoint exists");
    assert_eq!(receiver_rec.bytes_checkpointed, 48 * 1024);
    assert_eq!(receiver_rec.publication_count, 0);
    assert!(receiver_rec.published_path.is_none());

    // Stop BOTH isolated services completely and append uncheckpointed junk tail
    // to receiver staging file to prove restart recovery truncates uncheckpointed
    // trailing bytes while preserving the verified 48 KiB prefix.
    let receiver_staging = receiver_rec
        .staging_path
        .clone()
        .expect("receiver staging path");
    sender.shutdown();
    receiver.shutdown();
    {
        let mut staged = fs::OpenOptions::new()
            .append(true)
            .open(&receiver_staging)
            .expect("open staging file");
        use std::io::Write;
        staged
            .write_all(b"UNCHECKPOINTED_TORN_TAIL_BYTES")
            .expect("write torn tail");
    }

    // Restart BOTH isolated endpoints from disk.
    let receiver_restarted = AtpTransferService::start(build_service_config(
        &receiver_dir,
        ephemeral,
        ephemeral,
        false,
        Some(1_700_000_010),
    ))
    .expect("restart receiver endpoint");
    let sender_restarted = AtpTransferService::start(build_service_config(
        &sender_dir,
        ephemeral,
        ephemeral,
        false,
        Some(1_700_000_010),
    ))
    .expect("restart sender endpoint");

    // Verify transfer-status via the real `asupersync` CLI shows the recovered checkpoint.
    let sender_ctrl = sender_restarted.control_addr().to_string();
    let status_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "transfer-status",
        transfer_id,
        "--service",
        &sender_ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
    ]);
    assert!(status_out.status.success(), "status failed: {status_out:?}");
    let status_json = parse_stdout_json(&status_out);
    assert_eq!(status_json["visibility_state"], "populated");
    assert_eq!(status_json["transfers"][0]["stage"], "checkpointed");
    assert_eq!(status_json["transfers"][0]["bytes_checkpointed"], 48 * 1024);
    assert_eq!(status_json["transfers"][0]["publication_count"], 0);

    // Resume by ID via the real `asupersync` CLI pointing at the restarted receiver data port.
    let receiver_new_data = receiver_restarted.data_addr().to_string();
    let resume_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "resume",
        transfer_id,
        "--remote-data-addr",
        &receiver_new_data,
        "--service",
        &sender_ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
        "--transaction-id",
        "tx-resume-cli-001",
    ]);
    assert!(
        resume_out.status.success(),
        "resume failed: stdout={} stderr={}",
        String::from_utf8_lossy(&resume_out.stdout),
        String::from_utf8_lossy(&resume_out.stderr)
    );
    let resume_json = parse_stdout_json(&resume_out);
    assert_eq!(resume_json["status"], "completed");
    assert_eq!(resume_json["resumed_from_bytes"], 48 * 1024);
    assert_eq!(resume_json["bytes_transferred_this_attempt"], 80 * 1024);
    assert_eq!(resume_json["bytes_checkpointed"], 128 * 1024);
    assert_eq!(resume_json["total_bytes"], 128 * 1024);
    assert_eq!(resume_json["published"], true);
    assert_eq!(resume_json["publication_count"], 1);
    assert_eq!(resume_json["expected_sha256"], expected_sha);

    // Verify exact published content on the receiver endpoint and single publication.
    let published_path = PathBuf::from(
        resume_json["published_path"]
            .as_str()
            .expect("published_path present"),
    );
    let published_bytes = fs::read(&published_path).expect("read published file");
    assert_eq!(published_bytes, payload);
    assert_eq!(sha256_hex(&published_bytes), expected_sha);

    let receiver_final = receiver_restarted
        .inspect_transfer(transfer_id)
        .expect("receiver final record");
    assert_eq!(receiver_final.state, TransferLifecycleState::Published);
    assert_eq!(receiver_final.publication_count, 1);

    // Re-running resume with a fresh transaction_id must remain idempotent and NEVER publish twice.
    let resume_again = run_cli(&[
        "--format",
        "json",
        "atp",
        "resume",
        transfer_id,
        "--service",
        &sender_ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
        "--transaction-id",
        "tx-resume-cli-002",
    ]);
    assert!(resume_again.status.success());
    let resume_again_json = parse_stdout_json(&resume_again);
    assert_eq!(resume_again_json["status"], "already_published");
    assert_eq!(resume_again_json["bytes_transferred_this_attempt"], 0);
    assert_eq!(resume_again_json["publication_count"], 1);
    assert_eq!(
        receiver_restarted
            .inspect_transfer(transfer_id)
            .expect("receiver record")
            .publication_count,
        1
    );

    sender_restarted.shutdown();
    receiver_restarted.shutdown();
}

/// Acceptance test 2:
/// Cancel before and after publication and lose one reply. Read back the original
/// outcome without incorrectly treating acceptance of cancellation as proof of rollback.
#[test]
fn acceptance_2_cancel_before_and_after_publication_with_lost_reply_readback() {
    let tmp = tempdir().expect("tempdir");
    let sender_dir = tmp.path().join("sender-cancel");
    let receiver_dir = tmp.path().join("receiver-cancel");
    let file_before = tmp.path().join("before-pub.bin");
    let file_after = tmp.path().join("after-pub.bin");

    let bytes_before = make_payload(64 * 1024, 0x11);
    let bytes_after = make_payload(48 * 1024, 0x77);
    let sha_after = sha256_hex(&bytes_after);
    fs::write(&file_before, &bytes_before).expect("write file_before");
    fs::write(&file_after, &bytes_after).expect("write file_after");

    let ephemeral = SocketAddr::from(([127, 0, 0, 1], 0));
    let receiver = AtpTransferService::start(build_service_config(
        &receiver_dir,
        ephemeral,
        ephemeral,
        false,
        Some(1_700_001_000),
    ))
    .expect("start receiver");
    let sender = AtpTransferService::start(build_service_config(
        &sender_dir,
        ephemeral,
        ephemeral,
        false,
        Some(1_700_001_000),
    ))
    .expect("start sender");

    let sender_ctrl = sender.control_addr().to_string();
    let client = AtpTransferClient::new(sender_ctrl.clone(), "alice", "alice-secret-key");

    // --- Part A: Cancel BEFORE publication (interrupted after 1 verified chunk) ---
    let id_before = "xfer-cancel-before-pub";
    let start_before = client
        .call(
            "tx-start-before",
            &ControlRequest::StartTransfer(StartTransferRequest {
                transfer_id: id_before.to_string(),
                recipient: "alice".to_string(),
                source_path: file_before,
                remote_data_addr: receiver.data_addr().to_string(),
                chunk_size: Some(16 * 1024),
                expires_at_epoch_secs: None,
                stop_after_chunks: Some(1),
            }),
        )
        .expect("start before-pub transfer");
    assert!(matches!(
        start_before,
        ControlResponse::TransferOperation(ref r) if !r.published && r.publication_count == 0
    ));

    let cancel_before_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "cancel",
        id_before,
        "--reason",
        "operator_abort_early",
        "--service",
        &sender_ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
        "--transaction-id",
        "tx-cancel-before-1",
    ]);
    assert!(
        cancel_before_out.status.success(),
        "cancel before pub failed: {cancel_before_out:?}"
    );
    let cb_json = parse_stdout_json(&cancel_before_out);
    assert_eq!(cb_json["final_outcome"], "cancelled_before_publication");
    assert_eq!(cb_json["cancel_accepted"], true);
    assert_eq!(cb_json["published"], false);
    assert_eq!(cb_json["publication_count"], 0);
    assert_eq!(cb_json["rolled_back"], false);
    assert_eq!(cb_json["rollback_proven"], false);

    // Attempting to resume a transfer cancelled before publication must fail closed.
    let resume_cancelled = run_cli(&[
        "--format",
        "json",
        "atp",
        "resume",
        id_before,
        "--service",
        &sender_ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
        "--transaction-id",
        "tx-resume-after-cancel",
    ]);
    assert!(!resume_cancelled.status.success());
    let rc_err = parse_stderr_json(&resume_cancelled);
    assert_eq!(rc_err["type"], "atp_invalid_state_transition");

    // --- Part B: Cancel AFTER publication WITH A LOST TCP REPLY ---
    let id_after = "xfer-cancel-after-pub";
    let start_after = client
        .call(
            "tx-start-after",
            &ControlRequest::StartTransfer(StartTransferRequest {
                transfer_id: id_after.to_string(),
                recipient: "alice".to_string(),
                source_path: file_after,
                remote_data_addr: receiver.data_addr().to_string(),
                chunk_size: Some(16 * 1024),
                expires_at_epoch_secs: None,
                stop_after_chunks: None,
            }),
        )
        .expect("complete after-pub transfer");
    let published_path = match start_after {
        ControlResponse::TransferOperation(r) => {
            assert!(r.published);
            assert_eq!(r.publication_count, 1);
            PathBuf::from(r.published_path.expect("published path"))
        }
        other => panic!("unexpected start_after: {other:?}"),
    };

    // Inject deterministic lost reply on tx-cancel-after-lost: server commits durably
    // and drops the TCP connection right before writing response bytes.
    let lost_tx = "tx-cancel-after-lost";
    sender.inject_drop_next_reply(lost_tx);

    let lost_cancel = run_cli(&[
        "--format",
        "json",
        "atp",
        "cancel",
        id_after,
        "--reason",
        "late_cancel_after_publish",
        "--service",
        &sender_ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
        "--transaction-id",
        lost_tx,
    ]);
    assert!(
        !lost_cancel.status.success(),
        "first call must observe lost reply error"
    );
    let lost_err = parse_stderr_json(&lost_cancel);
    assert_eq!(lost_err["type"], "atp_service_lost_reply");
    assert_eq!(lost_err["context"]["transaction_id"], lost_tx);

    // Retry the SAME transaction_id: service replays the exact durable original outcome.
    let replay_cancel = run_cli(&[
        "--format",
        "json",
        "atp",
        "cancel",
        id_after,
        "--reason",
        "late_cancel_after_publish",
        "--service",
        &sender_ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
        "--transaction-id",
        lost_tx,
    ]);
    assert!(
        replay_cancel.status.success(),
        "idempotent replay failed: {replay_cancel:?}"
    );
    let replay_json = parse_stdout_json(&replay_cancel);
    assert_eq!(replay_json["idempotent_replay"], true);
    assert_eq!(replay_json["cancel_accepted"], true);
    assert_eq!(replay_json["final_outcome"], "published_before_cancel");
    assert_eq!(replay_json["cancel_effect"], "already_published_no_rollback");
    assert_eq!(replay_json["published"], true);
    assert_eq!(replay_json["publication_count"], 1);
    assert_eq!(replay_json["published_sha256"], sha_after);
    assert_eq!(replay_json["rolled_back"], false);
    assert_eq!(replay_json["rollback_proven"], false);

    // Independent read-back via `transfer-status` confirms the original published outcome
    // and that the published file on disk was NOT rolled back or corrupted.
    let readback = run_cli(&[
        "--format",
        "json",
        "atp",
        "transfer-status",
        id_after,
        "--service",
        &sender_ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
    ]);
    assert!(readback.status.success());
    let rb_json = parse_stdout_json(&readback);
    assert_eq!(rb_json["transfers"][0]["outcome"], "published_before_cancel");
    assert_eq!(rb_json["transfers"][0]["published"], true);
    assert_eq!(rb_json["transfers"][0]["publication_count"], 1);
    assert_eq!(rb_json["transfers"][0]["cancel_recorded_after_publication"], true);
    assert_eq!(rb_json["transfers"][0]["rolled_back"], false);
    assert_eq!(rb_json["transfers"][0]["rollback_proven"], false);
    assert_eq!(fs::read(&published_path).expect("published intact"), bytes_after);

    sender.shutdown();
    receiver.shutdown();
}

/// Acceptance test 3:
/// Exercise inbox transitions on real entries, including duplicates, expired entries,
/// unauthorized readers, and a disconnected daemon. Check robot JSON output cleanly
/// distinguishes `empty`, `hidden`, and `unavailable` states.
#[test]
fn acceptance_3_inbox_transitions_duplicates_expiry_unauthorized_and_disconnected_robot_states() {
    let tmp = tempdir().expect("tempdir");
    let svc_dir = tmp.path().join("inbox-service");
    let doc_a = tmp.path().join("report-a.txt");
    let doc_b = tmp.path().join("report-b.txt");
    let doc_c = tmp.path().join("report-expiring.txt");
    let doc_conflict = tmp.path().join("report-a-tampered.txt");
    fs::write(&doc_a, b"verified-inbox-payload-alpha").expect("write doc_a");
    fs::write(&doc_b, b"verified-inbox-payload-beta").expect("write doc_b");
    fs::write(&doc_c, b"verified-inbox-payload-expiring").expect("write doc_c");
    fs::write(&doc_conflict, b"different-bytes-conflict").expect("write doc_conflict");

    let ephemeral = SocketAddr::from(([127, 0, 0, 1], 0));
    let t0 = 1_700_005_000u64;
    let service = AtpTransferService::start(build_service_config(
        &svc_dir,
        ephemeral,
        ephemeral,
        true,
        Some(t0),
    ))
    .expect("start inbox service");
    let ctrl = service.control_addr().to_string();

    // 1. Robot state: EMPTY for authorized reader when inbox has zero entries.
    let empty_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "inbox",
        "list",
        "--service",
        &ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
    ]);
    assert!(empty_out.status.success(), "empty list failed: {empty_out:?}");
    let empty_json = parse_stdout_json(&empty_out);
    assert_eq!(empty_json["visibility_state"], "empty");
    assert_eq!(empty_json["service_reachable"], true);
    assert_eq!(empty_json["count"], 0);
    assert_eq!(empty_json["hidden_entries_present"], false);

    // Stage real entries owned by / addressed to alice.
    let alice_client = AtpTransferClient::new(ctrl.clone(), "alice", "alice-secret-key");
    let stage_a = alice_client
        .call(
            "tx-stage-a",
            &ControlRequest::StageInboxEntry(StageInboxEntryRequest {
                transfer_id: "inbox-item-a".to_string(),
                recipient: "alice".to_string(),
                source_peer: "peer-1".to_string(),
                file_name: "report-a.txt".to_string(),
                source_path: doc_a.clone(),
                expires_at_epoch_secs: Some(t0 + 3600),
            }),
        )
        .expect("stage item a");
    assert!(matches!(
        stage_a,
        ControlResponse::StageInboxEntry(ref r) if !r.deduplicated && r.state == "pending"
    ));

    // 2. Duplicate handling: identical offer deduplicates cleanly; conflicting digest fails closed.
    let dup_same = alice_client
        .call(
            "tx-stage-a-dup-same",
            &ControlRequest::StageInboxEntry(StageInboxEntryRequest {
                transfer_id: "inbox-item-a".to_string(),
                recipient: "alice".to_string(),
                source_peer: "peer-1".to_string(),
                file_name: "report-a.txt".to_string(),
                source_path: doc_a.clone(),
                expires_at_epoch_secs: Some(t0 + 3600),
            }),
        )
        .expect("idempotent duplicate offer");
    assert!(matches!(
        dup_same,
        ControlResponse::StageInboxEntry(ref r) if r.deduplicated
    ));

    let dup_conflict = alice_client
        .call(
            "tx-stage-a-dup-conflict",
            &ControlRequest::StageInboxEntry(StageInboxEntryRequest {
                transfer_id: "inbox-item-a".to_string(),
                recipient: "alice".to_string(),
                source_peer: "peer-1".to_string(),
                file_name: "report-a.txt".to_string(),
                source_path: doc_conflict,
                expires_at_epoch_secs: Some(t0 + 3600),
            }),
        )
        .expect_err("conflicting duplicate must fail closed");
    assert!(matches!(
        dup_conflict,
        TransferServiceError::DuplicateConflict { .. }
    ));

    // Stage item-b (to reject) and item-c (to expire at t0 + 60).
    alice_client
        .call(
            "tx-stage-b",
            &ControlRequest::StageInboxEntry(StageInboxEntryRequest {
                transfer_id: "inbox-item-b".to_string(),
                recipient: "alice".to_string(),
                source_peer: "peer-2".to_string(),
                file_name: "report-b.txt".to_string(),
                source_path: doc_b,
                expires_at_epoch_secs: Some(t0 + 3600),
            }),
        )
        .expect("stage item b");
    alice_client
        .call(
            "tx-stage-c",
            &ControlRequest::StageInboxEntry(StageInboxEntryRequest {
                transfer_id: "inbox-item-c".to_string(),
                recipient: "alice".to_string(),
                source_peer: "peer-3".to_string(),
                file_name: "report-expiring.txt".to_string(),
                source_path: doc_c,
                expires_at_epoch_secs: Some(t0 + 60),
            }),
        )
        .expect("stage item c");

    // 3. Unauthorized readers -> robot state: HIDDEN (never empty, never leaks IDs/paths).
    let bob_list = run_cli(&[
        "--format",
        "json",
        "atp",
        "inbox",
        "list",
        "--service",
        &ctrl,
        "--caller",
        "bob",
        "--auth-token-file",
        &token_file("bob-secret-key"),
    ]);
    assert!(bob_list.status.success(), "bob list: {bob_list:?}");
    let bob_json = parse_stdout_json(&bob_list);
    assert_eq!(bob_json["visibility_state"], "hidden");
    assert_eq!(bob_json["service_reachable"], true);
    assert_eq!(bob_json["count"], 0);
    assert_eq!(bob_json["hidden_entries_present"], true);
    assert_eq!(bob_json["entries"].as_array().unwrap().len(), 0);

    // Caller without InboxRead scope also gets `hidden`.
    let auditor_list = run_cli(&[
        "--format",
        "json",
        "atp",
        "inbox",
        "list",
        "--service",
        &ctrl,
        "--caller",
        "auditor-no-inbox",
        "--auth-token-file",
        &token_file("auditor-secret-key"),
    ]);
    assert!(auditor_list.status.success());
    let auditor_json = parse_stdout_json(&auditor_list);
    assert_eq!(auditor_json["visibility_state"], "hidden");
    assert_eq!(auditor_json["hidden_entries_present"], true);

    // Unauthorized accept attempt by bob fails closed with atp_forbidden_hidden.
    let bob_accept = run_cli(&[
        "--format",
        "json",
        "atp",
        "inbox",
        "accept",
        "inbox-item-a",
        "--service",
        &ctrl,
        "--caller",
        "bob",
        "--auth-token-file",
        &token_file("bob-secret-key"),
    ]);
    assert!(!bob_accept.status.success());
    let bob_accept_err = parse_stderr_json(&bob_accept);
    assert_eq!(bob_accept_err["type"], "atp_forbidden_hidden");
    assert_eq!(bob_accept_err["context"]["visibility_state"], "hidden");

    // Wrong auth token fails closed with atp_unauthenticated.
    let bad_auth = run_cli(&[
        "--format",
        "json",
        "atp",
        "inbox",
        "list",
        "--service",
        &ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("wrong-token"),
    ]);
    assert!(!bad_auth.status.success());
    let bad_auth_err = parse_stderr_json(&bad_auth);
    assert_eq!(bad_auth_err["type"], "atp_unauthenticated");

    // 4. Real accept, reject, expired refusal, and clear transitions for authorized owner alice.
    let accept_dest = tmp.path().join("accepted-report-a.txt");
    let accept_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "inbox",
        "accept",
        "inbox-item-a",
        accept_dest.to_str().expect("utf8 path"),
        "--service",
        &ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
        "--transaction-id",
        "tx-accept-a",
    ]);
    assert!(accept_out.status.success(), "accept a failed: {accept_out:?}");
    let accept_json = parse_stdout_json(&accept_out);
    assert_eq!(accept_json["status"], "accepted");
    assert_eq!(accept_json["publication_count"], 1);
    assert_eq!(
        fs::read(&accept_dest).expect("accepted bytes"),
        b"verified-inbox-payload-alpha"
    );

    // Duplicate accept with new transaction_id fails closed (single publication).
    let dup_accept = run_cli(&[
        "--format",
        "json",
        "atp",
        "inbox",
        "accept",
        "inbox-item-a",
        "--service",
        &ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
        "--transaction-id",
        "tx-accept-a-again",
    ]);
    assert!(!dup_accept.status.success());
    assert_eq!(
        parse_stderr_json(&dup_accept)["type"],
        "atp_duplicate_conflict"
    );

    // Reject item-b.
    let reject_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "inbox",
        "reject",
        "inbox-item-b",
        "unneeded_snapshot",
        "--service",
        &ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
        "--transaction-id",
        "tx-reject-b",
    ]);
    assert!(reject_out.status.success(), "reject b failed: {reject_out:?}");
    assert_eq!(parse_stdout_json(&reject_out)["status"], "rejected");

    // Advance service clock past item-c's expiry (t0 + 120 > t0 + 60) and verify accept fails closed.
    service.set_clock_override(Some(t0 + 120));
    let expired_accept = run_cli(&[
        "--format",
        "json",
        "atp",
        "inbox",
        "accept",
        "inbox-item-c",
        "--service",
        &ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
        "--transaction-id",
        "tx-accept-expired-c",
    ]);
    assert!(!expired_accept.status.success());
    assert_eq!(
        parse_stderr_json(&expired_accept)["type"],
        "atp_inbox_entry_expired"
    );

    // Clear removes ONLY rejected (item-b) and expired (item-c), preserving accepted (item-a).
    let clear_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "inbox",
        "clear",
        "--service",
        &ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("alice-secret-key"),
        "--transaction-id",
        "tx-clear-1",
    ]);
    assert!(clear_out.status.success(), "clear failed: {clear_out:?}");
    let clear_json = parse_stdout_json(&clear_out);
    assert_eq!(clear_json["cleared_count"], 2);
    assert_eq!(clear_json["remaining_visible_count"], 1);
    let cleared_ids: Vec<&str> = clear_json["cleared_transfer_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(cleared_ids.contains(&"inbox-item-b"));
    assert!(cleared_ids.contains(&"inbox-item-c"));

    // 5. Disconnected daemon -> robot state: UNAVAILABLE across inbox & transfer commands.
    service.shutdown();
    let token = token_file("alice-secret-key");
    let alice = [
        "--service",
        &ctrl,
        "--caller",
        "alice",
        "--auth-token-file",
        &token,
    ];
    for command in CONTROL_COMMANDS {
        let out = run_cli(&[["--format", "json", "atp"].as_slice(), command, &alice].concat());
        assert!(
            !out.status.success(),
            "disconnected daemon must fail closed for {command:?}"
        );
        let err_json = parse_stderr_json(&out);
        assert_eq!(err_json["type"], "atp_service_unavailable", "{err_json}");
        assert_eq!(
            err_json["context"]["visibility_state"], "unavailable",
            "{err_json}"
        );
        assert_eq!(
            err_json["context"]["service_reachable"], false,
            "{err_json}"
        );
    }
}

/// Every local user can read the arguments of a process.
#[test]
fn control_commands_take_the_token_from_a_file_or_the_environment() {
    let tmp = tempdir().expect("tempdir");
    let ephemeral = SocketAddr::from(([127, 0, 0, 1], 0));
    let config = build_service_config(tmp.path(), ephemeral, ephemeral, true, None);
    let service = AtpTransferService::start(config).expect("start service");
    let ctrl = service.control_addr().to_string();
    let token = token_file("alice-secret-key");

    for command in CONTROL_COMMANDS {
        let ask = |token_args: &[&str], variable: &str| {
            let alice = ["--service", &ctrl, "--caller", "alice"];
            let args = [
                ["--format", "json", "atp"].as_slice(),
                command,
                &alice,
                token_args,
            ];
            run_cli_with_token_variable(&args.concat(), variable)
        };

        let on_the_command_line = ask(&["--auth-token", "alice-secret-key"], "");
        let refusal = String::from_utf8_lossy(&on_the_command_line.stderr);
        assert_eq!(
            on_the_command_line.status.code(),
            Some(2),
            "{command:?}: {refusal}"
        );
        assert!(
            refusal.contains("unexpected argument '--auth-token'"),
            "{command:?}: {refusal}"
        );

        for known in [
            ask(&[], "alice-secret-key"),
            ask(&["--auth-token-file", &token], "other"),
        ] {
            // There is no transfer to resume or to cancel.
            assert!(
                known.status.success()
                    || parse_stderr_json(&known)["type"] == "atp_transfer_not_found",
                "{command:?}: {known:?}"
            );
        }
        for unknown in [ask(&[], ""), ask(&[], "other")] {
            assert!(!unknown.status.success(), "{command:?}: {unknown:?}");
            assert_eq!(
                parse_stderr_json(&unknown)["type"],
                "atp_unauthenticated",
                "{command:?}"
            );
        }
    }
    service.shutdown();
}
