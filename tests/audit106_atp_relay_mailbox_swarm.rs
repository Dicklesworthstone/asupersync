//! End-to-end separate-process acceptance suite for GH #106:
//! Live ATP relay, deferred mailbox, and multi-donor swarm transfer paths.
//!
//! Spawns actual separate `asupersync` CLI OS processes for intermediaries,
//! senders, disconnected/reconnected mailbox recipients, adversarial/honest
//! swarm donors, and crash+resume recovery.

#![cfg(not(target_arch = "wasm32"))]
#![forbid(unsafe_code)]

use asupersync::atp::remote_transfer_service::{
    IntermediaryAcceptanceReceipt, IntermediaryStatusSnapshot, IntermediaryTransferSummary,
    ModeNegotiationDecision, RemotePeerAccount, RemoteServiceProfile, RemoteTransferError,
    RemoteTransferMode, RemoteTransferReceipt, RemoteTransferStage, TransferEvidenceProvenance,
    build_sealed_swarm_dataset, direct_transfer_receipt, verify_remote_mode_evidence,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

const ALICE_TOKEN: &str = "tok-alice-audit106-secret-a";
const BOB_TOKEN: &str = "tok-bob-audit106-secret-b";
const MALLORY_TOKEN: &str = "tok-mallory-audit106-secret-m";
const E2E_SECRET: &str = "e2e-shared-secret-alice-bob-audit106";

fn asup_bin() -> &'static str {
    env!("CARGO_BIN_EXE_asupersync")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn write_accounts(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("accounts.json");
    let accounts = vec![
        RemotePeerAccount {
            peer_id: "alice".to_owned(),
            auth_token: ALICE_TOKEN.to_owned(),
        },
        RemotePeerAccount {
            peer_id: "bob".to_owned(),
            auth_token: BOB_TOKEN.to_owned(),
        },
        RemotePeerAccount {
            peer_id: "mallory".to_owned(),
            auth_token: MALLORY_TOKEN.to_owned(),
        },
    ];
    fs::write(&path, serde_json::to_vec_pretty(&accounts).unwrap()).unwrap();
    path
}

struct SpawnedDaemon {
    child: Child,
    listen_addr: String,
    pid: u32,
}

impl SpawnedDaemon {
    fn kill_and_wait(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for SpawnedDaemon {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn spawn_daemon(args: &[&str]) -> SpawnedDaemon {
    let mut child = Command::new(asup_bin())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn asupersync daemon process");
    let stdout = child.stdout.take().expect("daemon stdout piped");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("read daemon listening JSON line");
    assert!(
        !line.trim().is_empty(),
        "daemon exited before emitting listening JSON line"
    );
    let val: serde_json::Value =
        serde_json::from_str(line.trim()).expect("parse daemon ready JSON");
    assert_eq!(val["status"].as_str(), Some("listening"));
    let listen_addr = val["listen_addr"]
        .as_str()
        .expect("listen_addr string")
        .to_owned();
    let pid = u32::try_from(val["pid"].as_u64().expect("pid u64")).expect("pid fits u32");
    SpawnedDaemon {
        child,
        listen_addr,
        pid,
    }
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(asup_bin())
        .args(args)
        .output()
        .expect("run asupersync CLI process")
}

fn parse_json_stdout<T: for<'de> serde::Deserialize<'de>>(out: &Output) -> T {
    assert!(
        out.status.success(),
        "CLI command failed (status={:?})\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "failed to parse JSON stdout ({err}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn collect_all_bytes_in_dir(root: &Path) -> Vec<u8> {
    let mut all = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Ok(data) = fs::read(&p) {
                    all.extend_from_slice(&data);
                }
            }
        }
    }
    all
}

/// Acceptance 1:
/// Separate endpoint processes through an actual relay, then disconnect and
/// reconnect a mailbox recipient. Verify explicit mode negotiation, visible
/// refusal of unsupported combinations, metadata opacity, recipient auth,
/// quota + cancellation, and that intermediary acceptance remains distinct
/// from recipient delivery and verified commit.
#[test]
fn acceptance_1_separate_process_relay_and_disconnected_mailbox_distinction() {
    let tmp = TempDir::new().unwrap();
    let accounts = write_accounts(tmp.path());
    let relay_data = tmp.path().join("interm_relay_mailbox");
    let relay_only_data = tmp.path().join("interm_relay_only");
    let accounts_s = accounts.to_str().unwrap();

    // Start a real relay+mailbox intermediary OS process with tight quota to test quota enforcement.
    let interm = spawn_daemon(&[
        "atp",
        "relay",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--profile",
        "relay-mailbox",
        "--data-dir",
        relay_data.to_str().unwrap(),
        "--accounts",
        accounts_s,
        "--max-total-bytes",
        "40000",
        "--max-recipient-bytes",
        "40000",
    ]);

    // Also start a relay-only process to prove unsupported combinations are visibly refused.
    let relay_only = spawn_daemon(&[
        "atp",
        "relay",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--profile",
        "relay",
        "--data-dir",
        relay_only_data.to_str().unwrap(),
        "--accounts",
        accounts_s,
    ]);

    // 1a. Explicit negotiation succeeds for supported mode and refuses unsupported / plaintext.
    let neg_ok: ModeNegotiationDecision = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "relay",
        "negotiate",
        "--service",
        &interm.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
        "--mode",
        "relay",
    ]));
    assert_eq!(neg_ok.negotiated_mode, RemoteTransferMode::Relay);
    assert_eq!(neg_ok.service_profile, RemoteServiceProfile::RelayAndMailbox);
    assert!(neg_ok.durable_acceptance_distinct_from_commit);
    assert!(
        neg_ok
            .unavailable_modes
            .iter()
            .any(|u| u.mode == RemoteTransferMode::Swarm)
    );

    let neg_unsupported = run_cli(&[
        "--format",
        "json",
        "atp",
        "relay",
        "negotiate",
        "--service",
        &relay_only.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
        "--mode",
        "mailbox",
    ]);
    assert!(
        !neg_unsupported.status.success(),
        "mailbox mode must be visibly refused on relay-only profile"
    );

    let neg_plaintext = run_cli(&[
        "--format",
        "json",
        "atp",
        "relay",
        "negotiate",
        "--service",
        &interm.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
        "--mode",
        "relay",
        "--allow-plaintext",
    ]);
    assert!(
        !neg_plaintext.status.success(),
        "plaintext downgrade must be refused under #100 policy"
    );

    // 1b. Live separate-process opaque relay transfer.
    let sentinel_plaintext = b"SENSITIVE_RELAY_PAYLOAD_MARKER_XYZ_987654321\n".repeat(400);
    let source_file = tmp.path().join("secret_design_doc.txt");
    fs::write(&source_file, &sentinel_plaintext).unwrap();
    let expected_sha = sha256_hex(&sentinel_plaintext);

    let relay_accept: IntermediaryAcceptanceReceipt = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "relay",
        "send",
        "--service",
        &interm.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
        "--recipient",
        "bob",
        "--source",
        source_file.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
        "--chunk-size",
        "4096",
        "--ttl-ms",
        "60000",
    ]));
    assert_eq!(relay_accept.mode, RemoteTransferMode::Relay);
    assert_eq!(relay_accept.stage, RemoteTransferStage::IntermediaryAccepted);
    assert!(!relay_accept.delivered_to_recipient);
    assert!(!relay_accept.verified_commit);
    assert_eq!(relay_accept.verified_bytes, 0);
    assert_eq!(relay_accept.intermediary_pid, interm.pid);

    // Metadata opacity check: intermediary disk store must NOT contain plaintext payload or filename!
    let interm_disk_bytes = collect_all_bytes_in_dir(&relay_data);
    let interm_disk_str = String::from_utf8_lossy(&interm_disk_bytes);
    assert!(
        !interm_disk_str.contains("SENSITIVE_RELAY_PAYLOAD_MARKER"),
        "intermediary must not store plaintext payload"
    );
    assert!(
        !interm_disk_str.contains("secret_design_doc.txt"),
        "intermediary must not observe plaintext logical filename"
    );
    assert!(
        !interm_disk_str.contains(&expected_sha),
        "intermediary must not observe plaintext SHA-256"
    );

    // Unauthorized peer (mallory) must be rejected before receiving any chunk.
    let mallory_dest = tmp.path().join("mallory_dest");
    let mallory_state = tmp.path().join("mallory_state");
    let mallory_attempt = run_cli(&[
        "--format",
        "json",
        "atp",
        "relay",
        "recv",
        "--service",
        &interm.listen_addr,
        "--peer",
        "mallory",
        "--auth-token",
        MALLORY_TOKEN,
        "--transfer-id",
        &relay_accept.transfer_id,
        "--dest",
        mallory_dest.to_str().unwrap(),
        "--state-dir",
        mallory_state.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
    ]);
    assert!(
        !mallory_attempt.status.success(),
        "unauthorized recipient must be rejected by relay"
    );
    assert!(!mallory_dest.join("secret_design_doc.txt").exists());

    // Authorized recipient (bob) in separate OS process pulls, decrypts, verifies, and commits.
    let bob_relay_dest = tmp.path().join("bob_relay_dest");
    let bob_relay_state = tmp.path().join("bob_relay_state");
    let relay_receipt: RemoteTransferReceipt = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "relay",
        "recv",
        "--service",
        &interm.listen_addr,
        "--peer",
        "bob",
        "--auth-token",
        BOB_TOKEN,
        "--transfer-id",
        &relay_accept.transfer_id,
        "--dest",
        bob_relay_dest.to_str().unwrap(),
        "--state-dir",
        bob_relay_state.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
    ]));
    assert_eq!(relay_receipt.stage, RemoteTransferStage::RecipientVerifiedCommit);
    assert_eq!(
        relay_receipt.intermediary_acceptance_id.as_deref(),
        Some(relay_accept.acceptance_id.as_str())
    );
    assert_eq!(relay_receipt.plaintext_sha256, expected_sha);
    assert_eq!(
        relay_receipt.verified_bytes,
        u64::try_from(sentinel_plaintext.len()).unwrap()
    );
    verify_remote_mode_evidence(RemoteTransferMode::Relay, &relay_receipt)
        .expect("live relay receipt must pass remote-mode evidence gate");
    if let TransferEvidenceProvenance::LiveRelayIntermediary {
        intermediary_pid,
        sender_pid,
        receiver_pid,
        ..
    } = &relay_receipt.evidence_provenance
    {
        assert_eq!(*intermediary_pid, interm.pid);
        assert_ne!(*sender_pid, *intermediary_pid);
        assert_ne!(*receiver_pid, *intermediary_pid);
        assert_ne!(*sender_pid, *receiver_pid);
    } else {
        panic!("expected LiveRelayIntermediary provenance");
    }
    assert_eq!(
        fs::read(bob_relay_dest.join("secret_design_doc.txt")).unwrap(),
        sentinel_plaintext
    );

    // 1c. Deferred mailbox with disconnected recipient + quota enforcement + cancellation.
    let mbx_payload = b"DEFERRED_MAILBOX_OFFLINE_RECIPIENT_PAYLOAD_".repeat(500);
    let mbx_src = tmp.path().join("offline_report.bin");
    fs::write(&mbx_src, &mbx_payload).unwrap();
    let mbx_sha = sha256_hex(&mbx_payload);

    // Recipient process is completely disconnected/absent while sender deposits.
    let mbx_accept: IntermediaryAcceptanceReceipt = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "send",
        "--service",
        &interm.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
        "--recipient",
        "bob",
        "--source",
        mbx_src.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
        "--chunk-size",
        "4096",
        "--ttl-ms",
        "60000",
    ]));
    assert_eq!(mbx_accept.mode, RemoteTransferMode::DeferredMailbox);
    assert_eq!(mbx_accept.stage, RemoteTransferStage::IntermediaryAccepted);
    assert!(!mbx_accept.delivered_to_recipient);
    assert!(!mbx_accept.verified_commit);
    assert_eq!(mbx_accept.verified_bytes, 0);

    // Quota check: depositing a second ~22 KB file exceeds max-total-bytes=40000 and must be refused.
    let quota_fail = run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "send",
        "--service",
        &interm.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
        "--recipient",
        "bob",
        "--source",
        mbx_src.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
        "--chunk-size",
        "4096",
        "--ttl-ms",
        "60000",
    ]);
    assert!(
        !quota_fail.status.success(),
        "second deposit exceeding intermediary quota must be refused"
    );

    // Small deposit that fits remaining quota, then cancel to prove cancellation reclaims quota.
    let small_src = tmp.path().join("cancel_me.bin");
    fs::write(&small_src, b"small-cancel-test-payload").unwrap();
    let cancel_accept: IntermediaryAcceptanceReceipt = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "send",
        "--service",
        &interm.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
        "--recipient",
        "bob",
        "--source",
        small_src.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
        "--ttl-ms",
        "60000",
    ]));
    let cancel_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "cancel",
        "--service",
        &interm.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
        "--transfer-id",
        &cancel_accept.transfer_id,
    ]);
    assert!(cancel_out.status.success(), "cancel must succeed");

    // Recipient reconnects later in a fresh process: sees accepted mailbox item, NOT yet committed.
    let listed: Vec<IntermediaryTransferSummary> = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "list",
        "--service",
        &interm.listen_addr,
        "--peer",
        "bob",
        "--auth-token",
        BOB_TOKEN,
    ]));
    let mbx_entry = listed
        .iter()
        .find(|t| t.transfer_id == mbx_accept.transfer_id)
        .expect("bob must see accepted mailbox transfer");
    assert_eq!(mbx_entry.stage, RemoteTransferStage::IntermediaryAccepted);
    assert!(!mbx_entry.recipient_commit_acknowledged);

    // Bob retrieves, verifies, and commits from mailbox.
    let bob_mbx_dest = tmp.path().join("bob_mbx_dest");
    let bob_mbx_state = tmp.path().join("bob_mbx_state");
    let mbx_receipt: RemoteTransferReceipt = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "recv",
        "--service",
        &interm.listen_addr,
        "--peer",
        "bob",
        "--auth-token",
        BOB_TOKEN,
        "--transfer-id",
        &mbx_accept.transfer_id,
        "--dest",
        bob_mbx_dest.to_str().unwrap(),
        "--state-dir",
        bob_mbx_state.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
    ]));
    assert_eq!(mbx_receipt.stage, RemoteTransferStage::RecipientVerifiedCommit);
    assert_eq!(
        mbx_receipt.intermediary_acceptance_id.as_deref(),
        Some(mbx_accept.acceptance_id.as_str())
    );
    assert_eq!(mbx_receipt.plaintext_sha256, mbx_sha);
    verify_remote_mode_evidence(RemoteTransferMode::DeferredMailbox, &mbx_receipt)
        .expect("live mailbox receipt must pass remote-mode evidence gate");
    assert_eq!(
        fs::read(bob_mbx_dest.join("offline_report.bin")).unwrap(),
        mbx_payload
    );

    // Post-commit cancel must refuse claiming rollback of an already-committed transfer.
    let post_commit_cancel = run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "cancel",
        "--service",
        &interm.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
        "--transfer-id",
        &mbx_accept.transfer_id,
    ]);
    assert!(
        !post_commit_cancel.status.success(),
        "post-commit cancel must not claim rollback"
    );
}

/// Acceptance 2:
/// Multiple live swarm donor processes with duplicate, late, and inconsistent
/// content. Verify exactly one verified result, bounded retry exhaustion on
/// all-bad donors, and rejection of unauthorized or expired transfers.
#[test]
fn acceptance_2_multi_donor_swarm_duplicate_late_inconsistent_auth_and_expiry() {
    let tmp = TempDir::new().unwrap();
    let accounts = write_accounts(tmp.path());
    let accounts_s = accounts.to_str().unwrap();

    let payload = b"MULTI_DONOR_SWARM_VERIFIED_CONTENT_BLOCK_".repeat(600);
    let src_file = tmp.path().join("swarm_artifact.dat");
    fs::write(&src_file, &payload).unwrap();
    let expected_sha = sha256_hex(&payload);

    let dataset =
        build_sealed_swarm_dataset(&src_file, "alice", "bob", E2E_SECRET.as_bytes(), 60_000, 4096)
            .expect("build sealed swarm dataset");
    assert!(dataset.total_chunks >= 6);
    let ds_path = tmp.path().join("swarm_dataset.json");
    fs::write(&ds_path, serde_json::to_vec_pretty(&dataset).unwrap()).unwrap();
    let ds_s = ds_path.to_str().unwrap();

    // Also create a short-TTL expired dataset to verify expiry refusal on swarm donors.
    let expired_ds =
        build_sealed_swarm_dataset(&src_file, "alice", "bob", E2E_SECRET.as_bytes(), 1, 4096)
            .expect("build expired swarm dataset");
    let expired_ds_path = tmp.path().join("expired_swarm_dataset.json");
    fs::write(&expired_ds_path, serde_json::to_vec_pretty(&expired_ds).unwrap()).unwrap();
    thread::sleep(Duration::from_millis(25));

    // Spawn 4 separate live donor OS processes: corrupt, duplicate, late, honest.
    let donor_corrupt = spawn_daemon(&[
        "atp",
        "swarm",
        "donor",
        "--listen",
        "127.0.0.1:0",
        "--dataset",
        ds_s,
        "--accounts",
        accounts_s,
        "--behavior",
        "corrupt",
    ]);
    let donor_dup = spawn_daemon(&[
        "atp",
        "swarm",
        "donor",
        "--listen",
        "127.0.0.1:0",
        "--dataset",
        ds_s,
        "--accounts",
        accounts_s,
        "--behavior",
        "duplicate",
        "--dup-target",
        "1",
        "--dup-sub",
        "0",
    ]);
    let donor_late = spawn_daemon(&[
        "atp",
        "swarm",
        "donor",
        "--listen",
        "127.0.0.1:0",
        "--dataset",
        ds_s,
        "--accounts",
        accounts_s,
        "--behavior",
        "late",
        "--delay-ms",
        "1200",
    ]);
    let donor_honest = spawn_daemon(&[
        "atp",
        "swarm",
        "donor",
        "--listen",
        "127.0.0.1:0",
        "--dataset",
        ds_s,
        "--accounts",
        accounts_s,
        "--behavior",
        "honest",
    ]);
    let donor_expired = spawn_daemon(&[
        "atp",
        "swarm",
        "donor",
        "--listen",
        "127.0.0.1:0",
        "--dataset",
        expired_ds_path.to_str().unwrap(),
        "--accounts",
        accounts_s,
        "--behavior",
        "honest",
    ]);

    // 2a. Multi-donor pull succeeds with ONE verified result despite corrupt, duplicate & late donors.
    let dest = tmp.path().join("swarm_dest");
    let state = tmp.path().join("swarm_state");
    let receipt: RemoteTransferReceipt = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "swarm",
        "get",
        "--donor",
        &donor_corrupt.listen_addr,
        "--donor",
        &donor_dup.listen_addr,
        "--donor",
        &donor_late.listen_addr,
        "--donor",
        &donor_honest.listen_addr,
        "--peer",
        "bob",
        "--auth-token",
        BOB_TOKEN,
        "--transfer-id",
        &dataset.transfer_id,
        "--dest",
        dest.to_str().unwrap(),
        "--state-dir",
        state.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
        "--timeout-ms",
        "250",
        "--max-retries-per-chunk",
        "5",
        "--max-total-attempts",
        "64",
    ]));
    assert_eq!(receipt.mode, RemoteTransferMode::Swarm);
    assert_eq!(receipt.stage, RemoteTransferStage::RecipientVerifiedCommit);
    assert_eq!(receipt.plaintext_sha256, expected_sha);
    assert_eq!(receipt.verified_bytes, u64::try_from(payload.len()).unwrap());
    assert!(
        receipt.corrupt_chunks_rejected >= 1,
        "must reject corrupt donor chunks (got {})",
        receipt.corrupt_chunks_rejected
    );
    assert!(
        receipt.duplicate_chunks_ignored >= 1,
        "must ignore duplicate wrong-index chunks (got {})",
        receipt.duplicate_chunks_ignored
    );
    assert!(
        receipt.timeout_retries >= 1,
        "must retry timed-out late donor responses (got {})",
        receipt.timeout_retries
    );
    verify_remote_mode_evidence(RemoteTransferMode::Swarm, &receipt)
        .expect("live swarm receipt must pass remote-mode evidence gate");
    assert_eq!(fs::read(dest.join("swarm_artifact.dat")).unwrap(), payload);

    // Confirm exactly one verified file published in dest directory.
    let published_files: Vec<_> = fs::read_dir(&dest)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(published_files, vec!["swarm_artifact.dat".to_owned()]);

    // 2b. Bounded retry policy refuses to hang or publish when only corrupt/late donors exist.
    let bad_dest = tmp.path().join("swarm_bad_dest");
    let bad_state = tmp.path().join("swarm_bad_state");
    let bad_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "swarm",
        "get",
        "--donor",
        &donor_corrupt.listen_addr,
        "--donor",
        &donor_late.listen_addr,
        "--peer",
        "bob",
        "--auth-token",
        BOB_TOKEN,
        "--transfer-id",
        &dataset.transfer_id,
        "--dest",
        bad_dest.to_str().unwrap(),
        "--state-dir",
        bad_state.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
        "--timeout-ms",
        "150",
        "--max-retries-per-chunk",
        "2",
        "--max-total-attempts",
        "6",
    ]);
    assert!(
        !bad_out.status.success(),
        "swarm retrieval must fail closed within bounded retries when no honest donor exists"
    );
    assert!(!bad_dest.join("swarm_artifact.dat").exists());

    // 2c. Unauthorized peer (mallory) rejected by honest swarm donor.
    let unauth_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "swarm",
        "get",
        "--donor",
        &donor_honest.listen_addr,
        "--peer",
        "mallory",
        "--auth-token",
        MALLORY_TOKEN,
        "--transfer-id",
        &dataset.transfer_id,
        "--dest",
        tmp.path().join("mallory_swarm").to_str().unwrap(),
        "--state-dir",
        tmp.path().join("mallory_swarm_state").to_str().unwrap(),
        "--secret",
        E2E_SECRET,
    ]);
    assert!(
        !unauth_out.status.success(),
        "unauthorized peer must be rejected by swarm donor"
    );

    // 2d. Expired transfer rejected by honest swarm donor.
    let expired_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "swarm",
        "get",
        "--donor",
        &donor_expired.listen_addr,
        "--peer",
        "bob",
        "--auth-token",
        BOB_TOKEN,
        "--transfer-id",
        &expired_ds.transfer_id,
        "--dest",
        tmp.path().join("expired_swarm").to_str().unwrap(),
        "--state-dir",
        tmp.path().join("expired_swarm_state").to_str().unwrap(),
        "--secret",
        E2E_SECRET,
    ]);
    assert!(
        !expired_out.status.success(),
        "expired swarm transfer must be rejected"
    );
}

/// Acceptance 3:
/// Crash (SIGKILL) and resume the intermediary AND crash and resume the
/// receiver mid-transfer. Verify recorded progress, expiry cleanup, quota
/// reclamation, receipt continuity across intermediary PIDs, and prove that a
/// local direct transfer cannot be counted as evidence for any remote mode.
#[test]
fn acceptance_3_crash_resume_intermediary_and_receiver_plus_direct_evidence_rejection() {
    let tmp = TempDir::new().unwrap();
    let accounts = write_accounts(tmp.path());
    let accounts_s = accounts.to_str().unwrap();
    let interm_data = tmp.path().join("crash_interm_data");

    // 3a. Start intermediary process #1, deposit a 6-chunk live transfer AND a short-TTL transfer.
    let mut interm1 = spawn_daemon(&[
        "atp",
        "relay",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--profile",
        "relay-mailbox",
        "--data-dir",
        interm_data.to_str().unwrap(),
        "--accounts",
        accounts_s,
    ]);
    let accept_pid_1 = interm1.pid;

    let payload = b"CRASH_RESUME_CONTINUITY_DATA_".repeat(900);
    let src = tmp.path().join("resumable_archive.bin");
    fs::write(&src, &payload).unwrap();
    let expected_sha = sha256_hex(&payload);

    let keep_accept: IntermediaryAcceptanceReceipt = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "send",
        "--service",
        &interm1.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
        "--recipient",
        "bob",
        "--source",
        src.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
        "--chunk-size",
        "4096",
        "--ttl-ms",
        "60000",
    ]));
    assert!(keep_accept.total_chunks >= 6);

    let short_src = tmp.path().join("will_expire.bin");
    fs::write(&short_src, b"ephemeral-expiry-test-payload").unwrap();
    let expire_accept: IntermediaryAcceptanceReceipt = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "send",
        "--service",
        &interm1.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
        "--recipient",
        "bob",
        "--source",
        short_src.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
        "--ttl-ms",
        "120",
    ]));

    // Hard-kill (SIGKILL) intermediary process #1!
    interm1.kill_and_wait();

    // Wait past short-TTL transfer expiry before restarting intermediary #2.
    thread::sleep(Duration::from_millis(200));

    // Restart intermediary process #2 on the exact same --data-dir!
    let interm2 = spawn_daemon(&[
        "atp",
        "relay",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--profile",
        "relay-mailbox",
        "--data-dir",
        interm_data.to_str().unwrap(),
        "--accounts",
        accounts_s,
    ]);
    assert_ne!(interm2.pid, accept_pid_1, "restarted intermediary must be a new OS process");

    // Verify recovery from disk, expiry cleanup, and quota reclamation.
    let status_after: IntermediaryStatusSnapshot = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "status",
        "--service",
        &interm2.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
    ]));
    assert!(status_after.recovered_from_disk);
    assert_eq!(status_after.pid, interm2.pid);
    assert_eq!(status_after.expired_cleaned_count, 1);
    assert_eq!(status_after.active_transfers, 1);
    assert_eq!(status_after.used_bytes, keep_accept.accepted_ciphertext_bytes);

    // Expired transfer must be refused and its chunk directory removed.
    assert!(!interm_data.join("chunks").join(&expire_accept.transfer_id).exists());
    let expired_recv = run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "recv",
        "--service",
        &interm2.listen_addr,
        "--peer",
        "bob",
        "--auth-token",
        BOB_TOKEN,
        "--transfer-id",
        &expire_accept.transfer_id,
        "--dest",
        tmp.path().join("exp_dest").to_str().unwrap(),
        "--state-dir",
        tmp.path().join("exp_state").to_str().unwrap(),
        "--secret",
        E2E_SECRET,
    ]);
    assert!(!expired_recv.status.success(), "expired transfer must be refused after restart");

    // 3b. Crash receiver mid-transfer after staging 3 verified chunks, then resume.
    let recv_dest = tmp.path().join("resume_dest");
    let recv_state = tmp.path().join("resume_state");
    let partial_crash = run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "recv",
        "--service",
        &interm2.listen_addr,
        "--peer",
        "bob",
        "--auth-token",
        BOB_TOKEN,
        "--transfer-id",
        &keep_accept.transfer_id,
        "--dest",
        recv_dest.to_str().unwrap(),
        "--state-dir",
        recv_state.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
        "--stop-after-chunks",
        "3",
    ]);
    assert!(
        !partial_crash.status.success(),
        "simulated mid-transfer receiver crash must exit non-zero"
    );
    assert!(
        !recv_dest.join("resumable_archive.bin").exists(),
        "no partial/unverified file may be published to destination before full verification"
    );

    // Resume in a fresh receiver OS process with the same --state-dir.
    let resumed_receipt: RemoteTransferReceipt = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "recv",
        "--service",
        &interm2.listen_addr,
        "--peer",
        "bob",
        "--auth-token",
        BOB_TOKEN,
        "--transfer-id",
        &keep_accept.transfer_id,
        "--dest",
        recv_dest.to_str().unwrap(),
        "--state-dir",
        recv_state.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
    ]));
    assert_eq!(resumed_receipt.resumed_chunks, 3);
    assert_eq!(resumed_receipt.verified_chunks, keep_accept.total_chunks);
    assert_eq!(resumed_receipt.total_chunk_attempts, u64::from(keep_accept.total_chunks));
    assert_eq!(resumed_receipt.plaintext_sha256, expected_sha);
    assert_eq!(
        resumed_receipt.intermediary_acceptance_id.as_deref(),
        Some(keep_accept.acceptance_id.as_str()),
        "receipt continuity must preserve durable acceptance_id across intermediary & receiver restarts"
    );
    if let TransferEvidenceProvenance::LiveDeferredMailbox {
        intermediary_accept_pid,
        intermediary_deliver_pid,
        ..
    } = &resumed_receipt.evidence_provenance
    {
        assert_eq!(*intermediary_accept_pid, accept_pid_1);
        assert_eq!(*intermediary_deliver_pid, interm2.pid);
        assert_ne!(*intermediary_accept_pid, *intermediary_deliver_pid);
    } else {
        panic!("expected LiveDeferredMailbox provenance");
    }
    verify_remote_mode_evidence(RemoteTransferMode::DeferredMailbox, &resumed_receipt)
        .expect("resumed mailbox receipt must pass remote-mode evidence gate");
    assert_eq!(fs::read(recv_dest.join("resumable_archive.bin")).unwrap(), payload);

    // Intermediary reclaimed storage after verified commit acknowledgement.
    let final_status: IntermediaryStatusSnapshot = parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "status",
        "--service",
        &interm2.listen_addr,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
    ]));
    assert_eq!(final_status.active_transfers, 0);
    assert_eq!(final_status.used_bytes, 0);
    assert_eq!(final_status.committed_count, 1);

    // 3c. Prove a local direct transfer cannot be counted as evidence for ANY remote mode.
    let direct_receipt = direct_transfer_receipt(
        "atp-direct-local-001",
        "alice",
        "bob",
        "127.0.0.1:8080",
        recv_dest.join("resumable_archive.bin").display().to_string(),
        "resumable_archive.bin",
        u64::try_from(payload.len()).unwrap(),
        expected_sha,
    );
    for remote_mode in [
        RemoteTransferMode::Relay,
        RemoteTransferMode::DeferredMailbox,
        RemoteTransferMode::Swarm,
    ] {
        let err = verify_remote_mode_evidence(remote_mode, &direct_receipt)
            .expect_err("local direct transfer must NEVER count as remote-mode evidence");
        assert!(
            matches!(err, RemoteTransferError::InvalidModeEvidence { .. }),
            "expected InvalidModeEvidence for {remote_mode:?}, got {err:?}"
        );
    }
    // Also verify cross-mode misattribution is rejected (e.g. mailbox receipt claimed as relay).
    let cross_err = verify_remote_mode_evidence(RemoteTransferMode::Relay, &resumed_receipt)
        .expect_err("mailbox receipt must not pass as relay evidence");
    assert!(matches!(
        cross_err,
        RemoteTransferError::InvalidModeEvidence { .. }
    ));
}
