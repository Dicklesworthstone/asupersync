//! Integration acceptance tests for GitHub issue #109:
//! Finish `asupersync atp` `get`, `share`, `pair`, and `seed` commands against
//! real peer discovery (`PeerDirectory`), scoped sharing, and bounded donor
//! seeding services.

#![cfg(all(feature = "cli", not(target_arch = "wasm32")))]

use asupersync::atp::discovery_service::{
    AtpDiscoveryService, DiscoveryPeerAccount, DiscoveryServiceConfig, SeedState,
};
use asupersync::atp::identity::PeerDirectory;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::{NamedTempFile, tempdir};

fn asupersync_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_asupersync"))
}

fn run_cli(args: &[&str]) -> Output {
    run_cli_with_token_variable(args, "")
}

fn run_cli_with_token_variable(args: &[&str], token: &str) -> Output {
    Command::new(asupersync_bin())
        .env_remove("ASUPERSYNC_ATP_DISCOVERY_SERVICE")
        .env_remove("ASUPERSYNC_ATP_CALLER")
        .env("ASUPERSYNC_ATP_AUTH_TOKEN", token)
        .args(args)
        .output()
        .expect("spawn asupersync CLI binary")
}

/// A file with `token` for `--auth-token-file`.
fn token_file(token: &str) -> String {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let path = dir.join(format!("audit109-{}", &sha256_hex(token.as_bytes())[..16]));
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

fn assert_no_secret_leaked(output: &Output, secrets: &[&str]) {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for secret in secrets {
        assert!(
            !combined.contains(secret),
            "diagnostic output leaked peer secret/identity material '{secret}': {combined}"
        );
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn count_entries_in_dir(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    fs::read_dir(dir)
        .map(|it| it.count())
        .unwrap_or(0)
}

fn start_controlled_service(
    data_dir: &Path,
    clock_secs: u64,
) -> (AtpDiscoveryService, PathBuf, Vec<&'static str>) {
    let alice = DiscoveryPeerAccount::from_public_material(
        "alice",
        b"alice-public-identity-key-material-001",
        "SECRET_TOKEN_ALICE_9911",
        true,
    )
    .expect("alice account");
    let bob = DiscoveryPeerAccount::from_public_material(
        "bob",
        b"bob-public-identity-key-material-002",
        "SECRET_TOKEN_BOB_8822",
        false,
    )
    .expect("bob account");
    let carol = DiscoveryPeerAccount::from_public_material(
        "carol",
        b"carol-public-identity-key-material-003",
        "SECRET_TOKEN_CAROL_7733",
        false,
    )
    .expect("carol account");
    let charlie = DiscoveryPeerAccount::from_public_material(
        "charlie",
        b"charlie-public-identity-key-material-004",
        "SECRET_TOKEN_CHARLIE_6644",
        false,
    )
    .expect("charlie account");
    let dave = DiscoveryPeerAccount::from_public_material(
        "dave",
        b"dave-public-identity-key-material-005",
        "SECRET_TOKEN_DAVE_5555",
        false,
    )
    .expect("dave account");

    let mut cfg = DiscoveryServiceConfig::loopback_with_owner(data_dir, alice);
    cfg.initial_clock_override_secs = Some(clock_secs);
    cfg.add_account(bob);
    cfg.add_account(carol);
    cfg.add_account(charlie);
    cfg.add_account(dave);
    let dir_path = cfg.directory_path.clone();
    let svc = AtpDiscoveryService::start(cfg).expect("start discovery service");
    let secrets = vec![
        "SECRET_TOKEN_ALICE_9911",
        "SECRET_TOKEN_BOB_8822",
        "SECRET_TOKEN_CAROL_7733",
        "SECRET_TOKEN_CHARLIE_6644",
        "SECRET_TOKEN_DAVE_5555",
        "alice-public-identity-key-material-001",
        "bob-public-identity-key-material-002",
    ];
    (svc, dir_path, secrets)
}

/// Acceptance test 1:
/// Pair two controlled peers, list accepted identities, cancel an incomplete
/// pairing, and expire another. Confirm that only a completed, current
/// authorization can resolve the intended object, and keep peer identity
/// material out of diagnostics.
#[test]
fn acceptance_1_pair_peers_list_identities_cancel_expire_and_enforce_current_auth() {
    let tmp = tempdir().expect("tempdir");
    let (svc, dir_path, secrets) = start_controlled_service(&tmp.path().join("svc1"), 1_700_000_000);
    let addr = svc.addr().to_string();

    // 1. Initiate pairing for Bob and confirm it properly.
    let init_bob = run_cli(&[
        "--format",
        "json",
        "atp",
        "pair",
        "initiate",
        "--peer-hint",
        "bob",
        "--method",
        "visual",
        "--timeout",
        "300",
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(init_bob.status.success(), "init bob failed: {init_bob:?}");
    assert_no_secret_leaked(&init_bob, &secrets);
    let init_bob_json = parse_stdout_json(&init_bob);
    let bob_token = init_bob_json["pairing_token"].as_str().unwrap().to_string();
    let bob_phrase = init_bob_json["confirmation_phrase"]
        .as_str()
        .unwrap()
        .to_string();

    // Wrong confirmation phrase MUST fail closed.
    let bad_confirm = run_cli(&[
        "--format",
        "json",
        "atp",
        "pair",
        "confirm",
        &bob_token,
        "wrong wrong wrong",
        "--service",
        &addr,
        "--caller",
        "bob",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_BOB_8822"),
    ]);
    assert!(!bad_confirm.status.success());
    assert_no_secret_leaked(&bad_confirm, &secrets);
    assert_eq!(
        parse_stderr_json(&bad_confirm)["type"],
        "atp_pair_confirmation_mismatch"
    );

    // Exact confirmation phrase commits Bob into PeerDirectory.
    let confirm_bob = run_cli(&[
        "--format",
        "json",
        "atp",
        "pair",
        "confirm",
        &bob_token,
        &bob_phrase,
        "--service",
        &addr,
        "--caller",
        "bob",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_BOB_8822"),
    ]);
    assert!(
        confirm_bob.status.success(),
        "confirm bob failed: {confirm_bob:?}"
    );
    assert_no_secret_leaked(&confirm_bob, &secrets);
    let confirm_bob_json = parse_stdout_json(&confirm_bob);
    assert_eq!(confirm_bob_json["status"], "confirmed");
    assert_eq!(confirm_bob_json["directory_committed"], true);

    // 2. Initiate pairing for Charlie and CANCEL it before completion.
    let init_charlie = run_cli(&[
        "--format",
        "json",
        "atp",
        "pair",
        "initiate",
        "--peer-hint",
        "charlie",
        "--method",
        "manual",
        "--timeout",
        "300",
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(init_charlie.status.success());
    let init_charlie_json = parse_stdout_json(&init_charlie);
    let charlie_sid = init_charlie_json["session_id"].as_str().unwrap().to_string();
    let charlie_token = init_charlie_json["pairing_token"]
        .as_str()
        .unwrap()
        .to_string();
    let charlie_phrase = init_charlie_json["confirmation_phrase"]
        .as_str()
        .unwrap()
        .to_string();

    let cancel_charlie = run_cli(&[
        "--format",
        "json",
        "atp",
        "pair",
        "cancel",
        &charlie_sid,
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(cancel_charlie.status.success());
    assert_eq!(parse_stdout_json(&cancel_charlie)["status"], "cancelled");

    // Attempting to confirm cancelled pairing MUST fail closed.
    let confirm_cancelled = run_cli(&[
        "--format",
        "json",
        "atp",
        "pair",
        "confirm",
        &charlie_token,
        &charlie_phrase,
        "--service",
        &addr,
        "--caller",
        "charlie",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_CHARLIE_6644"),
    ]);
    assert!(!confirm_cancelled.status.success());
    assert_eq!(
        parse_stderr_json(&confirm_cancelled)["type"],
        "atp_discovery_invalid_state"
    );

    // 3. Initiate pairing for Dave with 60s timeout, then advance clock past expiry.
    let init_dave = run_cli(&[
        "--format",
        "json",
        "atp",
        "pair",
        "initiate",
        "--peer-hint",
        "dave",
        "--method",
        "audio",
        "--timeout",
        "60",
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(init_dave.status.success());
    let init_dave_json = parse_stdout_json(&init_dave);
    let dave_token = init_dave_json["pairing_token"].as_str().unwrap().to_string();
    let dave_phrase = init_dave_json["confirmation_phrase"]
        .as_str()
        .unwrap()
        .to_string();

    svc.set_clock_override(Some(1_700_000_120));
    let confirm_expired = run_cli(&[
        "--format",
        "json",
        "atp",
        "pair",
        "confirm",
        &dave_token,
        &dave_phrase,
        "--service",
        &addr,
        "--caller",
        "dave",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_DAVE_5555"),
    ]);
    assert!(!confirm_expired.status.success());
    assert_no_secret_leaked(&confirm_expired, &secrets);
    assert_eq!(parse_stderr_json(&confirm_expired)["type"], "atp_grant_expired");

    // 4. List accepted identities & sessions via CLI.
    let list_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "pair",
        "list",
        "--detailed",
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(list_out.status.success());
    assert_no_secret_leaked(&list_out, &secrets);
    let list_json = parse_stdout_json(&list_out);
    let accepted = list_json["accepted_peers"].as_array().unwrap();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0]["display_name"], "bob");
    let states: Vec<&str> = list_json["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["state"].as_str().unwrap())
        .collect();
    assert!(states.contains(&"confirmed"));
    assert!(states.contains(&"cancelled"));
    assert!(states.contains(&"expired"));

    // Confirm real PeerDirectory on disk has ONLY Bob.
    let dir = PeerDirectory::load_json(&dir_path).expect("load PeerDirectory");
    assert_eq!(dir.peers.len(), 1);
    assert_eq!(dir.peers.values().next().unwrap().display_name, "bob");

    // 5. Mint a peers-only share; verify ONLY Bob (completed, current) can resolve it,
    //    while Charlie (cancelled) and Dave (expired) are refused with zero publication.
    let src_file = tmp.path().join("paired-only.txt");
    let payload = b"authorized-paired-peer-object-bytes";
    fs::write(&src_file, payload).expect("write src_file");

    let share_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "share",
        src_file.to_str().unwrap(),
        "--policy",
        "peers-only",
        "--max-downloads",
        "5",
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(share_out.status.success());
    let share_code = parse_stdout_json(&share_out)["share_code"]
        .as_str()
        .unwrap()
        .to_string();

    let bob_dst = tmp.path().join("bob-dst");
    let charlie_dst = tmp.path().join("charlie-dst");
    let dave_dst = tmp.path().join("dave-dst");

    let get_bob = run_cli(&[
        "--format",
        "json",
        "atp",
        "get",
        &share_code,
        bob_dst.to_str().unwrap(),
        "--policy",
        "allow-listed",
        "--accept",
        "--service",
        &addr,
        "--caller",
        "bob",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_BOB_8822"),
    ]);
    assert!(get_bob.status.success(), "bob get failed: {get_bob:?}");
    assert_no_secret_leaked(&get_bob, &secrets);
    assert_eq!(fs::read(bob_dst.join("paired-only.txt")).unwrap(), payload);

    for (caller, tok, dst) in [
        ("charlie", "SECRET_TOKEN_CHARLIE_6644", &charlie_dst),
        ("dave", "SECRET_TOKEN_DAVE_5555", &dave_dst),
    ] {
        let denied = run_cli(&[
            "--format",
            "json",
            "atp",
            "get",
            &share_code,
            dst.to_str().unwrap(),
            "--policy",
            "allow-listed",
            "--accept",
            "--service",
            &addr,
            "--caller",
            caller,
            "--auth-token-file",
            &token_file(tok),
        ]);
        assert!(!denied.status.success(), "{caller} must be denied");
        assert_no_secret_leaked(&denied, &secrets);
        assert_eq!(parse_stderr_json(&denied)["type"], "atp_discovery_forbidden");
        assert_eq!(count_entries_in_dir(dst), 0, "no unintended publication for {caller}");
    }

    svc.shutdown();
}

/// Acceptance test 2:
/// Share and retrieve a harmless file, verify its digest independently, and
/// repeat under revocation, a wrong recipient, and a missing directory.
/// Require no unintended publication.
#[test]
fn acceptance_2_share_retrieve_independent_digest_revocation_wrong_recipient_missing_dir() {
    let tmp = tempdir().expect("tempdir");
    let (svc, dir_path, secrets) = start_controlled_service(&tmp.path().join("svc2"), 1_700_010_000);
    let addr = svc.addr().to_string();

    // Pair BOTH Bob and Carol cleanly so Carol is a valid paired peer, making
    // the wrong-recipient test genuinely test recipient scope (not just unpaired).
    for (peer, tok) in [
        ("bob", "SECRET_TOKEN_BOB_8822"),
        ("carol", "SECRET_TOKEN_CAROL_7733"),
    ] {
        let init = run_cli(&[
            "--format",
            "json",
            "atp",
            "pair",
            "initiate",
            "--peer-hint",
            peer,
            "--service",
            &addr,
            "--caller",
            "alice",
            "--auth-token-file",
            &token_file("SECRET_TOKEN_ALICE_9911"),
        ]);
        assert!(init.status.success());
        let j = parse_stdout_json(&init);
        let conf = run_cli(&[
            "--format",
            "json",
            "atp",
            "pair",
            "confirm",
            j["pairing_token"].as_str().unwrap(),
            j["confirmation_phrase"].as_str().unwrap(),
            "--service",
            &addr,
            "--caller",
            peer,
            "--auth-token-file",
            &token_file(tok),
        ]);
        assert!(conf.status.success());
    }

    // Create harmless 64 KiB payload and independently compute SHA-256.
    let src_file = tmp.path().join("harmless-notes.bin");
    let payload: Vec<u8> = (0..64 * 1024).map(|i| ((i * 23 + 11) & 0xFF) as u8).collect();
    let expected_sha = sha256_hex(&payload);
    fs::write(&src_file, &payload).expect("write harmless payload");

    // Share specifically to Bob, revocable, max 5 downloads.
    let share_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "share",
        src_file.to_str().unwrap(),
        "--policy",
        "specific-peer",
        "--peer-id",
        "bob",
        "--max-downloads",
        "5",
        "--revocable",
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(share_out.status.success(), "share failed: {share_out:?}");
    assert_no_secret_leaked(&share_out, &secrets);
    let share_json = parse_stdout_json(&share_out);
    let share_code = share_json["share_code"].as_str().unwrap().to_string();
    assert_eq!(share_json["sha256"], expected_sha);

    // 1. Authorized recipient Bob retrieves and independently matches digest.
    let bob_dst = tmp.path().join("bob-ok");
    let bob_get = run_cli(&[
        "--format",
        "json",
        "atp",
        "get",
        &share_code,
        bob_dst.to_str().unwrap(),
        "--policy",
        "allow-listed",
        "--accept",
        "--service",
        &addr,
        "--caller",
        "bob",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_BOB_8822"),
    ]);
    assert!(bob_get.status.success(), "bob get failed: {bob_get:?}");
    let bob_json = parse_stdout_json(&bob_get);
    assert_eq!(bob_json["digest_verified"], true);
    assert_eq!(bob_json["published"], true);
    assert_eq!(bob_json["verified_sha256"], expected_sha);
    let disk_bytes = fs::read(bob_dst.join("harmless-notes.bin")).expect("read published file");
    assert_eq!(sha256_hex(&disk_bytes), expected_sha);
    assert_eq!(disk_bytes, payload);

    // 2. Wrong recipient (paired Carol) MUST be refused with ZERO publication.
    let carol_dst = tmp.path().join("carol-wrong-recipient");
    let carol_get = run_cli(&[
        "--format",
        "json",
        "atp",
        "get",
        &share_code,
        carol_dst.to_str().unwrap(),
        "--policy",
        "allow-listed",
        "--accept",
        "--service",
        &addr,
        "--caller",
        "carol",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_CAROL_7733"),
    ]);
    assert!(!carol_get.status.success());
    assert_no_secret_leaked(&carol_get, &secrets);
    assert_eq!(parse_stderr_json(&carol_get)["type"], "atp_discovery_forbidden");
    assert_eq!(count_entries_in_dir(&carol_dst), 0);

    // 3. Revoke share and repeat as Bob -> MUST fail closed with ZERO publication.
    let revoke_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "share",
        &share_code,
        "--revoke",
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(revoke_out.status.success());
    assert_eq!(parse_stdout_json(&revoke_out)["revoked"], true);

    let bob_revoked_dst = tmp.path().join("bob-after-revoke");
    let bob_after_revoke = run_cli(&[
        "--format",
        "json",
        "atp",
        "get",
        &share_code,
        bob_revoked_dst.to_str().unwrap(),
        "--policy",
        "allow-listed",
        "--accept",
        "--service",
        &addr,
        "--caller",
        "bob",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_BOB_8822"),
    ]);
    assert!(!bob_after_revoke.status.success());
    assert_eq!(
        parse_stderr_json(&bob_after_revoke)["type"],
        "atp_share_revoked"
    );
    assert_eq!(count_entries_in_dir(&bob_revoked_dst), 0);

    // 4. Mint a fresh active share, then remove the peer directory file from its expected path
    //    (by renaming it aside) -> MUST fail closed with ZERO publication!
    let share2_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "share",
        src_file.to_str().unwrap(),
        "--policy",
        "peers-only",
        "--max-downloads",
        "3",
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(share2_out.status.success());
    let share2_code = parse_stdout_json(&share2_out)["share_code"]
        .as_str()
        .unwrap()
        .to_string();

    let moved_dir = dir_path.with_extension("json.absent");
    fs::rename(&dir_path, &moved_dir).expect("move directory file aside");

    let bob_missing_dir_dst = tmp.path().join("bob-missing-dir");
    let bob_missing_dir = run_cli(&[
        "--format",
        "json",
        "atp",
        "get",
        &share2_code,
        bob_missing_dir_dst.to_str().unwrap(),
        "--policy",
        "allow-listed",
        "--accept",
        "--service",
        &addr,
        "--caller",
        "bob",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_BOB_8822"),
    ]);
    assert!(!bob_missing_dir.status.success());
    assert_no_secret_leaked(&bob_missing_dir, &secrets);
    assert_eq!(
        parse_stderr_json(&bob_missing_dir)["type"],
        "atp_peer_directory_missing"
    );
    assert_eq!(count_entries_in_dir(&bob_missing_dir_dst), 0);

    // 5. Missing service (no --service) MUST fail closed with ZERO publication.
    let no_svc_dst = tmp.path().join("no-service-dst");
    let no_svc_get = run_cli(&[
        "--format",
        "json",
        "atp",
        "get",
        &share2_code,
        no_svc_dst.to_str().unwrap(),
        "--policy",
        "allow-listed",
        "--accept",
    ]);
    assert!(!no_svc_get.status.success());
    assert_eq!(
        parse_stderr_json(&no_svc_get)["type"],
        "atp_discovery_service_unavailable"
    );
    assert_eq!(count_entries_in_dir(&no_svc_dst), 0);

    svc.shutdown();
}

/// Acceptance test 3:
/// Advertise a bounded seed and have a second peer retrieve it. Stop the seed
/// and verify withdrawal, stopped background work, and a terminal accounting
/// record.
#[test]
fn acceptance_3_bounded_seed_second_peer_retrieve_stop_withdrawal_and_terminal_accounting() {
    let tmp = tempdir().expect("tempdir");
    let (svc, _dir_path, secrets) = start_controlled_service(&tmp.path().join("svc3"), 1_700_020_000);
    let addr = svc.addr().to_string();

    // Pair Bob so second peer is authorized under `peers-only` seed policy.
    let init = run_cli(&[
        "--format",
        "json",
        "atp",
        "pair",
        "initiate",
        "--peer-hint",
        "bob",
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(init.status.success());
    let j = parse_stdout_json(&init);
    let conf = run_cli(&[
        "--format",
        "json",
        "atp",
        "pair",
        "confirm",
        j["pairing_token"].as_str().unwrap(),
        j["confirmation_phrase"].as_str().unwrap(),
        "--service",
        &addr,
        "--caller",
        "bob",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_BOB_8822"),
    ]);
    assert!(conf.status.success());

    let seed_file = tmp.path().join("bounded-dataset.bin");
    let payload: Vec<u8> = (0..48 * 1024).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let expected_sha = sha256_hex(&payload);
    fs::write(&seed_file, &payload).expect("write seed file");

    // Size bound enforcement: max-size smaller than payload fails closed.
    let oversize = run_cli(&[
        "--format",
        "json",
        "atp",
        "seed",
        seed_file.to_str().unwrap(),
        "--policy",
        "peers-only",
        "--max-size",
        "1024",
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(!oversize.status.success());
    assert_eq!(parse_stderr_json(&oversize)["type"], "size_limit_exceeded");
    assert_eq!(svc.active_seed_worker_count(), 0);

    // Advertise bounded seed (max-size 128 KiB, max-bandwidth 4 MiB/s, TTL 3600s, verified).
    let start_seed = run_cli(&[
        "--format",
        "json",
        "atp",
        "seed",
        seed_file.to_str().unwrap(),
        "--policy",
        "peers-only",
        "--ttl",
        "3600",
        "--max-size",
        "131072",
        "--max-bandwidth",
        "4194304",
        "--priority",
        "high",
        "--verify",
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(
        start_seed.status.success(),
        "seed start failed: {start_seed:?}"
    );
    assert_no_secret_leaked(&start_seed, &secrets);
    let seed_json = parse_stdout_json(&start_seed);
    assert_eq!(seed_json["status"], "seeding");
    assert_eq!(seed_json["active_workers"], 1);
    assert_eq!(seed_json["sha256"], expected_sha);
    assert_eq!(svc.active_seed_worker_count(), 1);
    let seed_id = seed_json["seed_id"].as_str().unwrap().to_string();
    let seed_uri = seed_json["seed_uri"].as_str().unwrap().to_string();

    // Second peer Bob retrieves the advertised seed and verifies exact bytes & SHA-256.
    let bob_seed_dst = tmp.path().join("bob-seed-get");
    let bob_fetch = run_cli(&[
        "--format",
        "json",
        "atp",
        "get",
        &seed_uri,
        bob_seed_dst.to_str().unwrap(),
        "--policy",
        "allow-listed",
        "--accept",
        "--service",
        &addr,
        "--caller",
        "bob",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_BOB_8822"),
    ]);
    assert!(bob_fetch.status.success(), "bob seed fetch failed: {bob_fetch:?}");
    assert_no_secret_leaked(&bob_fetch, &secrets);
    let bob_fetch_json = parse_stdout_json(&bob_fetch);
    assert_eq!(bob_fetch_json["object_kind"], "seed");
    assert_eq!(bob_fetch_json["digest_verified"], true);
    assert_eq!(bob_fetch_json["bytes_received"], 48 * 1024);
    let fetched_bytes = fs::read(bob_seed_dst.join("bounded-dataset.bin")).unwrap();
    assert_eq!(sha256_hex(&fetched_bytes), expected_sha);
    assert_eq!(fetched_bytes, payload);

    // Advance clock slightly and stop the seed -> verify withdrawal, stopped background
    // work, and complete terminal accounting record.
    svc.set_clock_override(Some(1_700_020_045));
    let stop_seed = run_cli(&[
        "--format",
        "json",
        "atp",
        "seed",
        &seed_id,
        "--stop",
        "--service",
        &addr,
        "--caller",
        "alice",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_ALICE_9911"),
    ]);
    assert!(stop_seed.status.success(), "seed stop failed: {stop_seed:?}");
    assert_no_secret_leaked(&stop_seed, &secrets);
    let stop_json = parse_stdout_json(&stop_seed);
    let acc = &stop_json["accounting"];
    assert_eq!(acc["seed_id"], seed_id);
    assert_eq!(acc["state"], "withdrawn");
    assert_eq!(acc["background_work_stopped"], true);
    assert_eq!(acc["active_workers_remaining"], 0);
    assert_eq!(acc["retrievals_succeeded"], 1);
    assert_eq!(acc["bytes_served_total"], 48 * 1024);
    assert_eq!(acc["withdrawn_at_epoch_secs"], 1_700_020_045);
    assert_eq!(svc.active_seed_worker_count(), 0);
    assert_eq!(svc.in_flight_transfer_count(), 0);

    // Subsequent retrieval after withdrawal MUST be refused with ZERO publication.
    let bob_after_stop = tmp.path().join("bob-after-stop");
    let fetch_after_stop = run_cli(&[
        "--format",
        "json",
        "atp",
        "get",
        &seed_uri,
        bob_after_stop.to_str().unwrap(),
        "--policy",
        "allow-listed",
        "--accept",
        "--service",
        &addr,
        "--caller",
        "bob",
        "--auth-token-file",
        &token_file("SECRET_TOKEN_BOB_8822"),
    ]);
    assert!(!fetch_after_stop.status.success());
    assert_eq!(
        parse_stderr_json(&fetch_after_stop)["type"],
        "atp_seed_withdrawn"
    );
    assert_eq!(count_entries_in_dir(&bob_after_stop), 0);

    // Confirm durable terminal accounting record on the service matches.
    let final_rec = svc.inspect_seed(&seed_id).expect("seed record persisted");
    assert_eq!(final_rec.state, SeedState::Withdrawn);
    assert_eq!(final_rec.retrievals_succeeded, 1);
    assert_eq!(final_rec.retrievals_rejected, 1);
    assert_eq!(final_rec.bytes_served_total, 48 * 1024);
    assert!(final_rec.terminal_accounting.is_some());

    svc.shutdown();
}

/// The file is replaced all the time, so the command and the service read different bytes sooner or
/// later. Then `--verify` fails, and nobody can fetch what the command has not seen.
#[test]
fn seed_verify_withdraws_a_seed_of_other_bytes() {
    let tmp = tempdir().expect("tempdir");
    let (svc, _dir_path, _secrets) =
        start_controlled_service(&tmp.path().join("svc"), 1_700_030_000);
    let addr = svc.addr().to_string();
    let source = tmp.path().join("changing.bin");
    fs::write(&source, "0").expect("write the source");
    let token = token_file("SECRET_TOKEN_ALICE_9911");
    let seed = || {
        run_cli(&[
            "--format",
            "json",
            "atp",
            "seed",
            source.to_str().unwrap(),
            "--policy",
            "peers-only",
            "--verify",
            "--service",
            &addr,
            "--caller",
            "alice",
            "--auth-token-file",
            &token,
        ])
    };
    let steady = seed();
    assert!(steady.status.success(), "{steady:?}");
    assert_eq!(parse_stdout_json(&steady)["sha256"], sha256_hex(b"0"));
    assert_eq!(svc.active_seed_worker_count(), 1);

    let stop = AtomicBool::new(false);
    let (refused, accepted) = std::thread::scope(|scope| {
        scope.spawn(|| {
            for number in 1_u64.. {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let next = tmp.path().join("next.bin");
                fs::write(&next, number.to_string()).expect("write the next source");
                fs::rename(&next, &source).expect("replace the source");
            }
        });
        let mut accepted = 0;
        let refused = (0..500).find_map(|_| {
            let answer = seed();
            accepted += usize::from(answer.status.success());
            (!answer.status.success()).then_some(answer)
        });
        stop.store(true, Ordering::Relaxed);
        (refused, accepted)
    });
    let refused = parse_stderr_json(&refused.expect("500 times both have read the same"));
    assert_eq!(refused["type"], "seed_integrity_mismatch", "{refused}");
    let detail = refused["detail"].as_str().expect("a detail");
    assert!(detail.ends_with("The seed was withdrawn"), "{detail}");
    assert_eq!(svc.active_seed_worker_count(), 1 + accepted);
    svc.shutdown();
}

/// Every local user can read the arguments of a process.
#[test]
fn discovery_commands_take_the_token_from_a_file_or_the_environment() {
    let tmp = tempdir().expect("tempdir");
    let (svc, _dir_path, secrets) =
        start_controlled_service(&tmp.path().join("svc"), 1_700_000_000);
    let addr = svc.addr().to_string();
    let token = token_file("SECRET_TOKEN_ALICE_9911");
    let source = tmp.path().join("notes.txt");
    fs::write(&source, b"notes").expect("write source");
    let source = source.to_str().expect("utf8 path");
    let dest = tmp.path().join("dest");
    let dest = dest.to_str().expect("utf8 path");

    let get = [
        "get",
        "atp://share/unknown",
        dest,
        "--policy",
        "allow-listed",
        "--accept",
    ];
    let commands: [&[&str]; 5] = [
        &["pair", "list"],
        &["share", source],
        &["seed", source],
        &["seed", "unknown", "--stop"],
        &get,
    ];
    for command in commands {
        let ask = |token_args: &[&str], variable: &str| {
            let alice = ["--service", &addr, "--caller", "alice"];
            let args = [
                ["--format", "json", "atp"].as_slice(),
                command,
                &alice,
                token_args,
            ];
            run_cli_with_token_variable(&args.concat(), variable)
        };

        let on_the_command_line = ask(&["--auth-token", "SECRET_TOKEN_ALICE_9911"], "");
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

        let from_the_variable = ask(&[], "SECRET_TOKEN_ALICE_9911");
        for known in [
            from_the_variable,
            ask(&["--auth-token-file", &token], "other"),
        ] {
            assert_no_secret_leaked(&known, &secrets);
            // There is no such share to get and no such seed to stop.
            assert!(
                known.status.success()
                    || (command.contains(&"get") || command.contains(&"--stop"))
                        && parse_stderr_json(&known)["type"] == "atp_discovery_not_found",
                "{command:?}: {known:?}"
            );
        }
        for unknown in [ask(&[], ""), ask(&[], "other")] {
            assert!(!unknown.status.success(), "{command:?}: {unknown:?}");
            assert_eq!(
                parse_stderr_json(&unknown)["type"],
                "atp_discovery_unauthenticated",
                "{command:?}"
            );
        }
    }
    svc.shutdown();
}
