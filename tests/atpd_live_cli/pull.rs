//! Real executable destination-initiated transfers and their failure boundaries.

use super::*;

fn command(shipped_atp: bool, operation: &str) -> Command {
    let mut command = Command::new(if shipped_atp {
        env!("CARGO_BIN_EXE_atp")
    } else {
        BINARY
    });
    if shipped_atp {
        command.arg("live");
    }
    command.arg(operation);
    command
}

fn start_source(
    fixture: &Fixture,
    config: Value,
    bytes: &[u8],
) -> (Process, SocketAddr) {
    let input = fixture.unique("source");
    std::fs::write(&input, bytes).unwrap();
    let mut command = command(false, "serve-source");
    command
        .arg("--config")
        .arg(fixture.json_file(config))
        .arg("--input")
        .arg(input);
    let mut source = fixture.spawn_command(command);
    let ready = source.event("ready");
    assert_eq!(ready["profile"], "atp-live-pull/1");
    assert_eq!(ready["one_attempt"], true);
    assert_eq!(ready["remote_path_selection"], false);
    let address = ready["address"].as_str().unwrap().parse().unwrap();
    (source, address)
}

fn spawn_pull(fixture: &Fixture, config: Value, output: &Path) -> Process {
    // Exercise the executable ATP actually distributes, not only the source-tree
    // atpd-live wrapper. Both commands call the same application implementation.
    let mut command = command(true, "pull");
    command
        .arg("--config")
        .arg(fixture.json_file(config))
        .arg("--output")
        .arg(output);
    fixture.spawn_command(command)
}

fn finish(process: &mut Process, event: &str) -> (ExitStatus, Value) {
    let result = process.event(event);
    assert_eq!(result["runtime_drained"], true);
    assert_eq!(result["worker_retired"], true);
    assert_eq!(process.event("stopped")["drained"], true);
    (process.exit(), result)
}

#[test]
fn shipped_atp_pull_publishes_actual_bytes_and_matching_source_receipts() {
    for workers in [1, 2] {
        for bytes in [b"download initiated by its destination".as_slice(), &[0xa5; 1024], b""] {
            let fixture = Fixture::new();
            let (mut source, address) = start_source(
                &fixture,
                fixture.receiver_config(workers, 4096, 65536),
                bytes,
            );
            let output = fixture.unique("download");
            let mut downloader = spawn_pull(
                &fixture,
                fixture.sender_config(address, "allowed", workers),
                &output,
            );
            let (download_status, downloaded) = finish(&mut downloader, "pull_result");
            let (source_status, sent) = finish(&mut source, "source_result");
            assert!(download_status.success(), "{downloaded}");
            assert!(source_status.success(), "{sent}");
            assert_eq!(downloaded["succeeded"], true);
            assert_eq!(sent["succeeded"], true);
            assert_eq!(downloaded["worker_join_ok"], true);
            assert_eq!(sent["worker_join_ok"], true);
            assert_eq!(downloaded["transfer"]["status"], "complete");
            assert_eq!(sent["transfer"]["status"], "complete");
            assert_eq!(downloaded["transfer"]["receipt"], sent["transfer"]["receipt"]);
            assert_eq!(downloaded["transfer"]["receipt"]["bytes"], bytes.len());
            assert_eq!(
                downloaded["transfer"]["receipt"]["sha256"],
                hex::encode(Sha256::digest(bytes))
            );
            assert_eq!(downloaded["publication"]["state"], "durable");
            assert_eq!(downloaded["publication"]["error"], false);
            assert_eq!(downloaded["publication"]["destination"], json!(output));
            assert_eq!(
                downloaded["final_proof_direction"],
                "written_not_peer_acknowledged"
            );
            assert_eq!(sent["final_proof_direction"], "received");
            assert_eq!(std::fs::read(&output).unwrap(), bytes);
            let metadata = std::fs::metadata(&output).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            let retained = downloaded["publication"]["retained_staging"]
                .as_str()
                .unwrap();
            let staged = std::fs::metadata(retained).unwrap();
            assert_eq!((metadata.dev(), metadata.ino()), (staged.dev(), staged.ino()));
            assert_eq!(std::fs::read(retained).unwrap(), bytes);
            assert!(
                std::net::TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err(),
                "a one-attempt source must release its listener after completion"
            );
            assert!(fixture.entries().is_empty(), "the source must not open a receiver inbox");
        }
    }
}

#[test]
fn pull_rejects_wrong_server_names_and_unauthorized_or_expired_downloaders() {
    for (identity, server_name) in [
        ("unlisted", "localhost"),
        ("expired", "localhost"),
        ("allowed", "wrong.example.test"),
    ] {
        let fixture = Fixture::new();
        let (mut source, address) = start_source(
            &fixture,
            fixture.receiver_config(2, 4096, 65536),
            b"must not be disclosed to this peer",
        );
        let output = fixture.unique("denied");
        let mut config = fixture.sender_config(address, identity, 2);
        config["server_name"] = json!(server_name);
        let mut downloader = spawn_pull(&fixture, config, &output);
        let (download_status, downloaded) = finish(&mut downloader, "pull_result");
        let (source_status, sent) = finish(&mut source, "source_result");
        assert!(!download_status.success(), "{downloaded}");
        assert!(!source_status.success(), "{sent}");
        assert_eq!(downloaded["succeeded"], false);
        assert_eq!(sent["succeeded"], false);
        assert_eq!(downloaded["transfer"]["sink_written_bytes"], 0);
        assert!(sent["transfer"]["flushed_prefix_bytes"].is_null());
        assert!(!output.exists());
        // The operator's explicit output creates a private staging file before
        // networking. Authentication failure retains it, without publication.
        assert_eq!(downloaded["publication"]["state"], "staged");
        let retained = downloaded["publication"]["retained_staging"].as_str().unwrap();
        assert_eq!(std::fs::metadata(retained).unwrap().len(), 0);
        assert!(fixture.entries().is_empty());
    }
}

#[test]
fn pull_refuses_existing_outputs_and_symlinks_before_connecting() {
    let fixture = Fixture::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let output = fixture.unique("original");
    std::fs::write(&output, b"existing publication").unwrap();
    let alias = fixture.unique("alias");
    std::os::unix::fs::symlink(&output, &alias).unwrap();
    for target in [&output, &alias] {
        let mut downloader = spawn_pull(
            &fixture,
            fixture.sender_config(address, "allowed", 1),
            target,
        );
        assert!(!downloader.exit().success());
        assert_eq!(std::fs::read(&output).unwrap(), b"existing publication");
        assert_eq!(listener.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }
    assert!(std::fs::symlink_metadata(alias).unwrap().file_type().is_symlink());
}

#[test]
fn a_narrower_download_limit_never_publishes_an_incomplete_source() {
    let fixture = Fixture::new();
    let (mut source, address) = start_source(
        &fixture,
        fixture.receiver_config(2, 4096, 65536),
        &[0x71; 128],
    );
    let output = fixture.unique("limited");
    let mut config = fixture.sender_config(address, "allowed", 2);
    config["max_transfer_bytes"] = json!(16);
    let mut downloader = spawn_pull(&fixture, config, &output);
    let (download_status, downloaded) = finish(&mut downloader, "pull_result");
    let (source_status, sent) = finish(&mut source, "source_result");
    assert!(!download_status.success(), "{downloaded}");
    assert!(!source_status.success(), "{sent}");
    assert_eq!(downloaded["succeeded"], false);
    assert_ne!(downloaded["transfer"]["status"], "complete");
    assert!(!output.exists());
    assert_eq!(downloaded["publication"]["state"], "staged");
    let retained = downloaded["publication"]["retained_staging"].as_str().unwrap();
    assert!(std::fs::metadata(retained).unwrap().len() <= 16);
}

#[test]
fn pull_never_falls_back_to_the_push_listener() {
    let fixture = Fixture::new();
    let (mut receiver, address) =
        fixture.start_receiver(fixture.receiver_config(1, 4096, 65536));
    let output = fixture.unique("wrong-profile");
    let mut downloader = spawn_pull(
        &fixture,
        fixture.sender_config(address, "allowed", 1),
        &output,
    );
    let (status, result) = finish(&mut downloader, "pull_result");
    assert!(!status.success());
    assert_eq!(result["succeeded"], false);
    assert_eq!(result["transfer"]["sink_written_bytes"], 0);
    assert!(!output.exists());
    let refused = receiver.event("completion");
    assert!(refused["publication"].is_null());
    assert_ne!(refused["transfer"]["status"], "complete");
    receiver.stop();
}

#[test]
fn interrupting_a_waiting_source_retires_its_owned_attempt() {
    let fixture = Fixture::new();
    let mut config = fixture.receiver_config(2, 4096, 65536);
    config["operation_timeout_secs"] = json!(30);
    config["shutdown_grace_secs"] = json!(30);
    let (mut source, _) = start_source(&fixture, config, b"still local");
    let start = Instant::now();
    kill(Pid::from_raw(i32::try_from(source.child.id()).unwrap()), Signal::SIGTERM).unwrap();
    let (status, result) = finish(&mut source, "source_result");
    assert!(!status.success());
    assert_eq!(result["succeeded"], false);
    assert!(result["transfer"]["flushed_prefix_bytes"].is_null());
    assert!(start.elapsed() < Duration::from_secs(10), "must cancel the waiting accept");
}

#[test]
fn interrupting_an_admitted_pull_retains_staging_and_drains_the_worker() {
    let fixture = Fixture::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut config = fixture.sender_config(listener.local_addr().unwrap(), "allowed", 2);
    config["operation_timeout_secs"] = json!(30);
    let output = fixture.unique("interrupted");
    let mut downloader = spawn_pull(&fixture, config, &output);
    let started = Instant::now();
    let (mut parked_peer, _) = loop {
        match listener.accept() {
            Ok(peer) => break peer,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(started.elapsed() < WAIT, "pull never connected");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept: {error}"),
        }
    };
    parked_peer.set_read_timeout(Some(WAIT)).unwrap();
    let mut client_hello = [0u8; 64];
    assert!(parked_peer.read(&mut client_hello).unwrap() > 0);
    // Read actual TLS output from the real worker, then keep the peer open
    // without replying while cancellation of the incomplete handshake is joined.
    let start = Instant::now();
    kill(Pid::from_raw(i32::try_from(downloader.child.id()).unwrap()), Signal::SIGTERM).unwrap();
    let (status, result) = finish(&mut downloader, "pull_result");
    assert!(!status.success());
    assert_eq!(result["succeeded"], false);
    assert_eq!(result["publication"]["state"], "staged");
    assert_eq!(result["transfer"]["sink_written_bytes"], 0);
    assert!(!output.exists());
    let retained = result["publication"]["retained_staging"].as_str().unwrap();
    assert_eq!(std::fs::metadata(retained).unwrap().len(), 0);
    assert!(start.elapsed() < Duration::from_secs(10), "must cancel parked TLS I/O");
}
