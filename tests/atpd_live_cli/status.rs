//! Independent processes exercise authenticated observations and unchanged state.

use super::*;

fn query(fixture: &Fixture, config: Value, nonce: &str) -> (ExitStatus, Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_atp"));
    command
        .args(["live", "status", "--config"])
        .arg(fixture.json_file(config))
        .arg("--stream-nonce")
        .arg(nonce);
    let mut process = fixture.spawn_command(command);
    let result = process.event("status_result");
    assert_eq!(result["profile"], "atp-live-status/1");
    assert_eq!(result["read_only"], true);
    assert_eq!(result["worker_retired"], true);
    assert_eq!(result["runtime_drained"], true);
    assert_eq!(process.event("stopped")["drained"], true);
    (process.exit(), result)
}

fn start(
    fixture: &Fixture,
    mode: &str,
    config: Value,
    enabled: bool,
) -> (Process, SocketAddr, Option<PathBuf>) {
    let mut command = Command::new(BINARY);
    command
        .arg(mode)
        .arg("--config")
        .arg(fixture.json_file(config))
        .args([
            "--max-sessions", "2", "--max-sessions-per-client", "2",
            "--max-session-keys", "2", "--attempts-per-session", "2",
            "--idle-retention-secs", "60", "--proof-recovery-secs", "60",
        ]);
    if enabled {
        command.arg("--allow-status-queries");
    }
    let history = match mode {
        "serve-durable" => {
            let path = fixture.unique("ledger");
            let mut init = Command::new(BINARY);
            init.args(["init-session-ledger", "--path"])
                .arg(&path)
                .args(["--max-keys", "4"]);
            let mut process = fixture.spawn_command(init);
            process.event("session_ledger_initialized");
            assert!(process.exit().success());
            command.arg("--session-ledger").arg(&path);
            Some(path)
        }
        "serve-journaled" => {
            let directory = fixture.unique("catalog-directory");
            std::fs::create_dir(&directory).unwrap();
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
            let path = directory.join("catalog");
            let mut init = Command::new(BINARY);
            init.args(["init-receiver-catalog", "--path"])
                .arg(&path)
                .args(["--max-keys", "4", "--max-total-journal-bytes", "65536"]);
            let mut process = fixture.spawn_command(init);
            process.event("receiver_catalog_initialized");
            assert!(process.exit().success());
            command
                .arg("--catalog")
                .arg(&path)
                .args(["--journal-snapshots", "16", "--journal-bytes", "4096"]);
            Some(path)
        }
        "serve-resumable" => None,
        _ => panic!("unsupported fixture mode"),
    };
    let mut process = fixture.spawn_command(command);
    let ready = process.event("ready");
    assert_eq!(ready["allow_status_queries"], enabled);
    assert_eq!(ready["profile"], "atp-live-resume/1");
    let address = ready["address"].as_str().unwrap().parse().unwrap();
    (process, address, history)
}

fn upload(fixture: &Fixture, config: Value, bytes: &[u8]) -> (ExitStatus, Value) {
    let input = fixture.unique("upload");
    std::fs::write(&input, bytes).unwrap();
    let mut command = Command::new(BINARY);
    command
        .args(["send-resumable", "--config"])
        .arg(fixture.json_file(config))
        .arg("--input")
        .arg(input)
        .args(["--attempts", "1"]);
    let mut process = fixture.spawn_command(command);
    let attempt = process.event("resume_attempt");
    let result = process.event("send_result");
    assert_eq!(attempt["transfer"]["stream_nonce"], result["transfer"]["stream_nonce"]);
    (process.exit(), result)
}

fn query_completion(receiver: &mut Process, client: &Value) {
    let completion = receiver.event("status_query_completion");
    assert_eq!(completion["read_only"], true);
    assert_eq!(completion["status"], client["status"]);
    assert_eq!(completion["observation"], client["observation"]);
}

#[test]
fn unknown_queries_do_not_allocate_sessions_or_change_durable_history() {
    for (mode, workers) in [
        ("serve-resumable", 1),
        ("serve-durable", 2),
        ("serve-journaled", 2),
    ] {
        let fixture = Fixture::new();
        let (mut receiver, address, history) = start(
            &fixture,
            mode,
            fixture.receiver_config(workers, 64, 65536),
            true,
        );
        let entries = fixture.entries();
        let original_history = history.as_ref().map(|path| std::fs::read(path).unwrap());
        // More distinct queries than the two-key registry budget. Queries must
        // not consume keys, sink quota, transfer attempts, or persistent claims.
        for byte in [1u8, 2, 3, 4] {
            let nonce = hex::encode([byte; 32]);
            let (status, result) = query(
                &fixture,
                fixture.sender_config(address, "allowed", workers),
                &nonce,
            );
            assert!(status.success(), "{result}");
            assert_eq!(result["succeeded"], true);
            assert_eq!(result["status"], "complete");
            assert_eq!(result["observation"]["state"], "unknown");
            assert_eq!(result["observation"]["stream_nonce"], nonce);
            assert_eq!(result["observation"]["current_process_only"], true);
            assert_eq!(result["observation"]["sender_receipt_observed"], false);
            assert!(result["observation"]["snapshot"].is_null());
            query_completion(&mut receiver, &result);
            assert_eq!(fixture.entries(), entries);
            assert_eq!(
                history.as_ref().map(|path| std::fs::read(path).unwrap()),
                original_history
            );
        }
        receiver.stop();
    }
}

#[test]
fn completed_status_is_owner_bound_and_queries_preserve_attempts_and_publication() {
    let fixture = Fixture::new();
    let other_inbox = fixture.root.join("other-inbox");
    std::fs::create_dir(&other_inbox).unwrap();
    std::fs::set_permissions(&other_inbox, std::fs::Permissions::from_mode(0o700)).unwrap();
    let pem = std::fs::read(fixture.root.join("unlisted.pem")).unwrap();
    let certificate = CertificateDer::pem_reader_iter(&mut BufReader::new(pem.as_slice()))
        .next().unwrap().unwrap();
    let other_id = hex::encode(Sha256::digest(certificate.as_ref()));
    let mut config = fixture.receiver_config(2, 4096, 65536);
    config["clients"].as_array_mut().unwrap().push(json!({
        "certificate_sha256": other_id, "directory": other_inbox,
        "max_retained_bytes": 65536, "max_retained_entries": 32
    }));
    let (mut receiver, address, _) = start(&fixture, "serve-resumable", config, true);
    let bytes = b"only this authenticated owner's status";
    let (sent_status, sent) = upload(
        &fixture,
        fixture.sender_config(address, "allowed", 1),
        bytes,
    );
    assert!(sent_status.success(), "{sent}");
    let received = receiver.event("resume_completion");
    let nonce = sent["transfer"]["stream_nonce"].as_str().unwrap();
    assert_eq!(nonce, sent["transfer"]["receipt"]["stream_nonce"].as_str().unwrap());
    assert_eq!(received["session"]["stream_nonce"], nonce);
    assert_eq!(received["transfer"]["stream_nonce"], nonce);
    let path = fixture.inbox.join(received["publication"]["filename"].as_str().unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let entries = fixture.entries();

    for _ in 0..3 {
        let (status, result) = query(
            &fixture,
            fixture.sender_config(address, "allowed", 2),
            nonce,
        );
        assert!(status.success(), "{result}");
        assert_eq!(result["observation"]["state"], "idle");
        assert_eq!(result["observation"]["snapshot"]["attempts"], 1);
        assert_eq!(
            result["observation"]["snapshot"]["completed_receipt"],
            sent["transfer"]["receipt"]
        );
        query_completion(&mut receiver, &result);
        assert_eq!(fixture.entries(), entries);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    // This certificate is valid and allowed by the listener, but cannot name
    // the first certificate's session by copying its nonce.
    let (status, foreign) = query(
        &fixture,
        fixture.sender_config(address, "unlisted", 1),
        nonce,
    );
    assert!(status.success(), "{foreign}");
    assert_eq!(foreign["observation"]["state"], "unknown");
    assert!(foreign["observation"]["snapshot"].is_null());
    query_completion(&mut receiver, &foreign);
    assert_eq!(fixture.entries(), entries);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    receiver.stop();
}

#[test]
fn status_is_disabled_without_opt_in_and_refusal_keeps_transfers_usable() {
    let fixture = Fixture::new();
    let (mut receiver, address, _) = start(
        &fixture,
        "serve-resumable",
        fixture.receiver_config(1, 4096, 65536),
        false,
    );
    let entries = fixture.entries();
    let (status, result) = query(
        &fixture,
        fixture.sender_config(address, "allowed", 1),
        &"11".repeat(32),
    );
    assert!(!status.success(), "{result}");
    assert_eq!(result["succeeded"], false);
    assert!(result["observation"].is_null());
    let refused = receiver.events.recv_timeout(WAIT).unwrap().unwrap();
    assert!(matches!(refused["event"].as_str(), Some("resume_completion" | "status_query_completion")));
    assert_ne!(refused["transfer"]["status"], "complete");
    assert!(
        result["status"] == "tls_failed" || refused["transfer"]["status"] == "tls_failed",
        "require actual TLS profile rejection, not a timeout: {result}; {refused}"
    );
    assert!(refused["observation"].is_null());
    assert_eq!(fixture.entries(), entries);
    let (sent_status, sent) = upload(
        &fixture,
        fixture.sender_config(address, "allowed", 1),
        b"still authorized for transfer",
    );
    assert!(sent_status.success(), "{sent}");
    assert_eq!(receiver.event("resume_completion")["transfer"]["status"], "complete");
    receiver.stop();
}

fn accepted_tls(listener: &TcpListener) -> std::net::TcpStream {
    let start = Instant::now();
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(start.elapsed() < WAIT, "client never reached the peer");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept failed: {error}"),
        }
    };
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let mut bytes = [0; 256];
    assert!(stream.read(&mut bytes).unwrap() > 0, "actual TLS output is required");
    stream
}

#[test]
fn cancelled_senders_report_the_chosen_nonce_before_any_acknowledged_prefix() {
    for operation in ["send-resumable", "send-checkpointed", "send-journaled"] {
        let fixture = Fixture::new();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut config = fixture.sender_config(listener.local_addr().unwrap(), "allowed", 2);
        config["operation_timeout_secs"] = json!(30);
        let input = fixture.unique("source");
        std::fs::write(&input, b"still entirely local").unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_atp"));
        command
            .arg("live")
            .arg(operation)
            .arg("--config")
            .arg(fixture.json_file(config))
            .arg("--input")
            .arg(&input)
            .args(["--attempts", "1"]);
        if operation == "send-checkpointed" {
            command.arg("--checkpoint").arg(fixture.unique("intent"));
        }
        if operation == "send-journaled" {
            command
                .arg("--journal")
                .arg(fixture.unique("journal"))
                .args(["--max-snapshots", "16"]);
        }
        let mut sender = fixture.spawn_command(command);
        let _peer = accepted_tls(&listener);
        let started = Instant::now();
        kill(Pid::from_raw(i32::try_from(sender.child.id()).unwrap()), Signal::SIGTERM).unwrap();
        let result = loop {
            let event = sender.events.recv_timeout(WAIT).unwrap().unwrap();
            if event["event"] == "send_result" {
                break event;
            }
            assert!(matches!(
                event["event"].as_str(),
                Some("resume_attempt" | "checkpoint_attempt" | "journal_attempt")
            ));
        };
        let nonce = result["transfer"]["stream_nonce"].as_str().unwrap();
        assert_eq!(hex::decode(nonce).unwrap().len(), 32);
        assert!(result["transfer"]["receipt"].is_null());
        assert!(matches!(
            result["transfer"]["status"].as_str(),
            Some("cancelled" | "join_cancelled")
        ));
        assert_eq!(result["final_proof_direction"], "not_received");
        assert!(!sender.exit().success());
        assert_eq!(std::fs::read(input).unwrap(), b"still entirely local");
        assert!(started.elapsed() < Duration::from_secs(10), "must join cancellation, not a 30s timeout");
    }
}

#[test]
fn status_cancellation_retires_the_actual_tls_query_without_observation() {
    let fixture = Fixture::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut config = fixture.sender_config(listener.local_addr().unwrap(), "allowed", 2);
    config["operation_timeout_secs"] = json!(30);
    let mut command = Command::new(env!("CARGO_BIN_EXE_atp"));
    command
        .args(["live", "status", "--config"])
        .arg(fixture.json_file(config))
        .arg("--stream-nonce")
        .arg("22".repeat(32));
    let mut process = fixture.spawn_command(command);
    let _peer = accepted_tls(&listener);
    let started = Instant::now();
    kill(Pid::from_raw(i32::try_from(process.child.id()).unwrap()), Signal::SIGTERM).unwrap();
    let result = process.event("status_result");
    assert_eq!(result["succeeded"], false);
    assert_eq!(result["status"], "cancelled");
    assert!(result["observation"].is_null());
    assert_eq!(result["worker_retired"], true);
    assert_eq!(result["runtime_drained"], true);
    assert_eq!(process.event("stopped")["drained"], true);
    assert!(!process.exit().success());
    assert!(started.elapsed() < Duration::from_secs(10));
}
