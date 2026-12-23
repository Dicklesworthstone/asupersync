//! End-to-end separate-process acceptance suite for GH #106:
//! Live ATP relay, deferred mailbox, and multi-donor swarm transfer paths.
//!
//! Spawns actual separate `asupersync` CLI OS processes for intermediaries,
//! senders, disconnected/reconnected mailbox recipients, adversarial/honest
//! swarm donors, and crash+resume recovery.

#![cfg(all(feature = "cli", not(target_arch = "wasm32")))]
#![forbid(unsafe_code)]

use asupersync::atp::remote_transfer_service::{
    IntermediaryAcceptanceReceipt, IntermediaryQuotaPolicy, IntermediaryStatusSnapshot,
    IntermediaryTransferSummary, LiveRelayMailboxService, LiveSwarmDonorService,
    ModeNegotiationDecision, RemotePeerAccount, RemoteServiceProfile, RemoteTransferError,
    RemoteTransferMode, RemoteTransferReceipt, RemoteTransferStage, SwarmDonorBehavior,
    TransferEvidenceProvenance, build_sealed_swarm_dataset, direct_transfer_receipt,
    load_accounts_file, verify_remote_mode_evidence,
};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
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
    spawn_daemon_with(Command::new(asup_bin()).args(args))
}

fn spawn_daemon_with(command: &mut Command) -> SpawnedDaemon {
    let mut child = command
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

/// Speaks the wire format directly, to send what the shipped client never sends.
struct RawPeer<'a> {
    service: &'a str,
    peer: &'a str,
    token: &'a str,
}

impl RawPeer<'_> {
    /// A signed request as it goes over the wire.
    fn frame(&self, request: &Value) -> Vec<u8> {
        let payload = request.to_string();
        let nonce = "raw-peer";
        let mut mac = Hmac::<Sha256>::new_from_slice(self.token.as_bytes()).unwrap();
        for part in [
            b"asupersync:atp:remote-transfer-auth:v1\0".as_slice(),
            self.peer.as_bytes(),
            b"\0",
            nonce.as_bytes(),
            b"\0",
            payload.as_bytes(),
        ] {
            mac.update(part);
        }
        let envelope = json!({
            "protocol_version": 1,
            "caller_peer": self.peer,
            "nonce": nonce,
            "payload_json": payload,
            "auth_mac_hex": hex::encode(mac.finalize().into_bytes()),
        })
        .to_string();
        let mut frame = u32::try_from(envelope.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        frame.extend_from_slice(envelope.as_bytes());
        frame
    }

    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(self.service).expect("connect to the service");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
    }

    fn call(&self, request: &Value) -> Value {
        let mut stream = self.connect();
        stream.write_all(&self.frame(request)).unwrap();
        read_answer(&mut stream).expect("an answer")
    }

    fn begin(&self, transfer_id: &str, ttl_ms: u64, chunks: &[&[u8]], manifest: &[u8]) -> Value {
        self.call(&begin_request(transfer_id, ttl_ms, chunks, manifest))
    }

    fn put(&self, transfer_id: &str, index: usize, chunk: &[u8]) -> Value {
        self.call(&put_request(transfer_id, index, chunk))
    }

    /// Like [`Self::call`], for a service that may be killed meanwhile.
    fn try_call(&self, request: &Value) -> std::io::Result<Value> {
        let mut stream = TcpStream::connect(self.service)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(&self.frame(request))?;
        read_answer(&mut stream)
    }

    /// Send a request that names nothing but the transfer.
    fn ask(&self, op: &str, transfer_id: &str) -> Value {
        self.call(&json!({ "op": op, "transfer_id": transfer_id }))
    }

    /// Begin a transfer and return its reservation, after which the relay names its directory.
    fn reserve(&self, transfer_id: &str, chunks: &[&[u8]]) -> String {
        let begun = self.begin(transfer_id, 60_000, chunks, b"manifest");
        assert_eq!(begun["status"], "transfer_begun", "{begun}");
        begun["reservation_id"].as_str().unwrap().to_owned()
    }

    /// Store a complete transfer for Bob and return its reservation.
    fn deposit(&self, transfer_id: &str, chunks: &[&[u8]]) -> String {
        let reservation = self.reserve(transfer_id, chunks);
        for (index, chunk) in chunks.iter().enumerate() {
            let stored = self.put(transfer_id, index, chunk);
            assert_eq!(stored["status"], "chunk_stored", "{stored}");
        }
        let accepted = self.ask("finalize_intermediary_acceptance", transfer_id);
        assert_eq!(accepted["status"], "accepted", "{accepted}");
        reservation
    }

    fn fetch(&self, transfer_id: &str, index: usize) -> Value {
        self.call(&json!({
            "op": "fetch_opaque_chunk",
            "transfer_id": transfer_id,
            "chunk_index": index,
        }))
    }

    fn acknowledge(&self, transfer_id: &str) -> Value {
        self.call(&json!({
            "op": "ack_verified_commit",
            "transfer_id": transfer_id,
            "receiver_pid": std::process::id(),
            "committed_at_unix_ms": 1,
        }))
    }

    /// The answer to the status command.
    fn status(&self) -> Value {
        self.call(&json!({ "op": "status" }))["snapshot"].clone()
    }
}

fn alice_at(relay: &SpawnedDaemon) -> RawPeer<'_> {
    RawPeer {
        service: &relay.listen_addr,
        peer: "alice",
        token: ALICE_TOKEN,
    }
}

fn bob_at(relay: &SpawnedDaemon) -> RawPeer<'_> {
    RawPeer {
        service: &relay.listen_addr,
        peer: "bob",
        token: BOB_TOKEN,
    }
}

fn put_request(transfer_id: &str, index: usize, chunk: &[u8]) -> Value {
    json!({
        "op": "put_opaque_chunk",
        "transfer_id": transfer_id,
        "chunk_index": index,
        "sealed_chunk_hex": hex::encode(chunk),
        "proof_tag_hex": sha256_hex(chunk),
    })
}

fn numbered_transfer(number: usize) -> String {
    format!("atp-xfer-{number:032x}")
}

fn read_answer(stream: &mut TcpStream) -> std::io::Result<Value> {
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length)?;
    let mut answer = vec![0_u8; usize::try_from(u32::from_be_bytes(length)).unwrap()];
    stream.read_exact(&mut answer)?;
    Ok(serde_json::from_slice(&answer).expect("a JSON answer"))
}

fn begin_request(transfer_id: &str, ttl_ms: u64, chunks: &[&[u8]], manifest: &[u8]) -> Value {
    json!({
        "op": "begin_intermediary_transfer",
        "transfer_id": transfer_id,
        "mode": "deferred_mailbox",
        "recipient_peer": "bob",
        "negotiated_cipher_suite": "chacha20_poly1305",
        "metadata_visibility": "intermediary_opaque",
        "total_chunks": chunks.len(),
        "declared_ciphertext_bytes": chunks.iter().map(|chunk| chunk.len()).sum::<usize>(),
        "ttl_ms": ttl_ms,
        "sender_pid": std::process::id(),
        "sealed_manifest_hex": hex::encode(manifest),
    })
}

/// Run a command that has to end by itself. After ten seconds it is killed, which leaves it
/// without an exit code.
fn run_cli_to_its_end(args: &[&str]) -> Output {
    let mut child = Command::new(asup_bin())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
        }
        thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

/// The command ended with a user error of type `code` and never reported a listener.
fn assert_not_started(out: &Output, code: &str, case: &str) {
    let said = String::from_utf8_lossy(&out.stderr);
    let shown = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{case}: {shown}{said}");
    assert!(said.contains(code), "{case}: {said}");
    assert!(!shown.contains("listening"), "{case}: {shown}");
}

/// Passes connections on to a service and keeps what they carried, one buffer per direction.
struct RecordingProxy {
    addr: String,
    carried: Arc<Mutex<Vec<Arc<Mutex<Vec<u8>>>>>>,
}

impl RecordingProxy {
    fn start(service: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let carried = Arc::new(Mutex::new(Vec::new()));
        let service = service.to_owned();
        let buffers = Arc::clone(&carried);
        thread::spawn(move || {
            for client in listener.incoming().map_while(Result::ok) {
                let server = TcpStream::connect(&service).expect("proxy reaches the service");
                let up = (client.try_clone().unwrap(), server.try_clone().unwrap());
                for (mut from, mut to) in [up, (server, client)] {
                    let buffer = Arc::new(Mutex::new(Vec::new()));
                    buffers.lock().unwrap().push(Arc::clone(&buffer));
                    thread::spawn(move || {
                        let mut part = [0_u8; 8192];
                        while let Ok(read @ 1..) = from.read(&mut part) {
                            buffer.lock().unwrap().extend_from_slice(&part[..read]);
                            if to.write_all(&part[..read]).is_err() {
                                break;
                            }
                        }
                        let _ = to.shutdown(Shutdown::Write);
                    });
                }
            }
        });
        Self { addr, carried }
    }

    /// Everything carried since the last call.
    fn take(&self) -> Vec<Vec<u8>> {
        let buffers = std::mem::take(&mut *self.carried.lock().unwrap());
        buffers
            .iter()
            .map(|buffer| buffer.lock().unwrap().clone())
            .collect()
    }
}

/// What an intermediary must neither store nor see.
struct Plaintext<'a> {
    content: &'a [u8],
    name: &'a str,
}

impl Plaintext<'_> {
    /// Which parts of the plaintext `bytes` contain. The journal and the wire carry sealed
    /// bytes as hex, so every run of hex digits is also searched in its decoded form.
    fn found_in(&self, bytes: &[u8]) -> BTreeSet<&'static str> {
        const WINDOW: usize = 16;
        fn contains(bytes: &[u8], wanted: &[u8]) -> bool {
            bytes.windows(wanted.len()).any(|window| window == wanted)
        }
        let windows: HashSet<&[u8]> = self.content.windows(WINDOW).collect();
        let digest = Sha256::digest(self.content);
        let decoded = bytes
            .split(|byte| !byte.is_ascii_hexdigit())
            .filter(|run| run.len() >= 2 * WINDOW)
            .map(|run| hex::decode(&run[..run.len() / 2 * 2]).unwrap());
        let mut found = BTreeSet::new();
        for form in std::iter::once(bytes.to_vec()).chain(decoded) {
            if form.windows(WINDOW).any(|window| windows.contains(window)) {
                found.insert("content");
            }
            if contains(&form, self.name.as_bytes()) {
                found.insert("name");
            }
            if contains(&form, &digest) || contains(&form, hex::encode(digest).as_bytes()) {
                found.insert("digest");
            }
        }
        found
    }
}

/// Bytes without any repetition, the same in every run.
fn random_looking_bytes(length: usize) -> Vec<u8> {
    let blocks = (0_u32..).flat_map(|block| Sha256::digest(block.to_be_bytes()).to_vec());
    blocks.take(length).collect()
}

fn files_below(root: &Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    files.push(p);
                }
            }
        }
    }
    files
}

fn collect_all_bytes_in_dir(root: &Path) -> Vec<u8> {
    let files = files_below(root);
    files
        .iter()
        .filter_map(|file| fs::read(file).ok())
        .flatten()
        .collect()
}

/// Size of all files in `dir` and below it.
fn bytes_on_disk(dir: &Path) -> u64 {
    u64::try_from(collect_all_bytes_in_dir(dir).len()).unwrap()
}

/// Number of chunks stored in `dir`, which also holds their log.
fn stored_chunk_files(dir: &Path) -> usize {
    fs::read_dir(dir)
        .unwrap()
        .filter(|entry| {
            let name = entry.as_ref().unwrap().file_name();
            name.to_string_lossy().ends_with(".sealed")
        })
        .count()
}

fn relay_command<'a>(data_dir: &'a Path, accounts: &'a Path) -> [&'a str; 11] {
    [
        "atp",
        "relay",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--profile",
        "relay-mailbox",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--accounts",
        accounts.to_str().unwrap(),
    ]
}

fn start_relay(data_dir: &Path, accounts: &Path) -> SpawnedDaemon {
    spawn_daemon(&relay_command(data_dir, accounts))
}

fn start_limited_relay(data_dir: &Path, accounts: &Path, limits: &[&str]) -> SpawnedDaemon {
    let command = relay_command(data_dir, accounts);
    spawn_daemon(&[command.as_slice(), limits].concat())
}

/// Alice leaves a file for Bob.
fn mailbox_send(service: &str, source: &Path) -> IntermediaryAcceptanceReceipt {
    parse_json_stdout(&run_cli(&[
        "--format",
        "json",
        "atp",
        "mailbox",
        "send",
        "--service",
        service,
        "--peer",
        "alice",
        "--auth-token",
        ALICE_TOKEN,
        "--recipient",
        "bob",
        "--source",
        source.to_str().unwrap(),
        "--secret",
        E2E_SECRET,
        "--chunk-size",
        "4096",
        "--ttl-ms",
        "60000",
    ]))
}

/// Bob fetches a transfer into `dir/dest`. `from` is `["mailbox", "recv", "--service"]` or
/// `["swarm", "get", "--donor"]`.
fn receive(from: [&str; 3], service: &str, transfer_id: &str, dir: &Path) -> Output {
    let [command, action, address] = from;
    run_cli(&[
        "--format",
        "json",
        "atp",
        command,
        action,
        address,
        service,
        "--peer",
        "bob",
        "--auth-token",
        BOB_TOKEN,
        "--transfer-id",
        transfer_id,
        "--dest",
        dir.join("dest").to_str().unwrap(),
        "--state-dir",
        dir.join("state").to_str().unwrap(),
        "--secret",
        E2E_SECRET,
    ])
}

/// A transfer id used to become a directory name. With the id `.`, the expiry of one transfer
/// deleted the stored chunks of all users.
#[test]
fn hostile_transfer_ids_are_refused_and_delete_nothing() {
    let tmp = TempDir::new().unwrap();
    let relay = start_relay(&tmp.path().join("relay"), &write_accounts(tmp.path()));
    let content = random_looking_bytes(10_000);
    let source = tmp.path().join("kept.bin");
    fs::write(&source, &content).unwrap();
    let kept = mailbox_send(&relay.listen_addr, &source);

    let mallory = RawPeer {
        service: &relay.listen_addr,
        peer: "mallory",
        token: MALLORY_TOKEN,
    };
    let begin = |id: &str| mallory.begin(id, 1, &[b"x"], b"manifest");
    let hostile = [
        ".".to_owned(),
        "C:\\x".to_owned(),
        "a\\b".to_owned(),
        "a".repeat(300),
        format!("atp-xfer-{}", "0".repeat(31)),
        format!("atp-xfer-{}", "A".repeat(32)),
    ];
    let answers = hostile.each_ref().map(|id| begin(id));
    // The same request with a well-formed id passes, so the refusals below are about the id.
    let accepted = begin(&format!("atp-xfer-{}", "0".repeat(32)));
    assert_eq!(accepted["status"], "transfer_begun", "{accepted}");

    // All of mallory's transfers expire, and the next request of anybody removes them.
    thread::sleep(Duration::from_millis(20));
    let mailbox = ["mailbox", "recv", "--service"];
    let received = receive(mailbox, &relay.listen_addr, &kept.transfer_id, tmp.path());
    let _: RemoteTransferReceipt = parse_json_stdout(&received);
    assert_eq!(fs::read(tmp.path().join("dest/kept.bin")).unwrap(), content);
    for (id, answer) in hostile.iter().zip(&answers) {
        assert!(
            answer["error"]["InvalidArgument"].is_object(),
            "{id:?} was not refused: {answer}"
        );
    }

    // Receivers name their state directory after the id, so they refuse before they connect.
    let nobody = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    for from in [mailbox, ["swarm", "get", "--donor"]] {
        let refused = receive(from, &nobody.to_string(), "../elsewhere", tmp.path());
        let said = [refused.stdout.as_slice(), refused.stderr.as_slice()].concat();
        let said = String::from_utf8_lossy(&said);
        assert!(!refused.status.success(), "{from:?}: {said}");
        assert!(said.contains("transfer_id must be"), "{from:?}: {said}");
    }
}

/// Requests can be recorded and repeated, so no service may listen where a network reaches it.
#[test]
fn services_refuse_to_listen_outside_loopback() {
    let tmp = TempDir::new().unwrap();
    let accounts = write_accounts(tmp.path());
    let source = tmp.path().join("piece.bin");
    fs::write(&source, b"piece").unwrap();
    let dataset =
        build_sealed_swarm_dataset(&source, "alice", "bob", E2E_SECRET.as_bytes(), 60_000, 4096)
            .unwrap();
    let dataset_file = tmp.path().join("dataset.json");
    fs::write(&dataset_file, serde_json::to_vec(&dataset).unwrap()).unwrap();
    let known = load_accounts_file(&accounts).unwrap();

    // 192.0.2.1 is reserved for documentation: the refusal must come before the bind.
    for exposed in ["0.0.0.0:0", "[::]:0", "192.0.2.1:8472"] {
        let relay = ["--data-dir", tmp.path().to_str().unwrap()];
        let donor = ["--dataset", dataset_file.to_str().unwrap()];
        for (command, own) in [(["relay", "serve"], relay), (["swarm", "donor"], donor)] {
            let mut args = vec!["--format", "json", "atp"];
            args.extend(command);
            args.extend(["--listen", exposed]);
            args.extend(["--accounts", accounts.to_str().unwrap()]);
            args.extend(own);
            let case = format!("{command:?} on {exposed}");
            assert_not_started(&run_cli_to_its_end(&args), "atp_downgrade_denied", &case);
        }

        let address = exposed.parse().unwrap();
        let relay = LiveRelayMailboxService::start(
            address,
            RemoteServiceProfile::RelayAndMailbox,
            tmp.path().join("library"),
            IntermediaryQuotaPolicy::default(),
            known.clone(),
        );
        let donor = LiveSwarmDonorService::start(
            address,
            vec![dataset.clone()],
            known.clone(),
            SwarmDonorBehavior::Honest,
        );
        for refused in [relay.err(), donor.err()] {
            assert!(
                matches!(
                    refused,
                    Some(RemoteTransferError::UnprotectedDowngradeDenied { .. })
                ),
                "library call on {exposed}: {refused:?}"
            );
        }
    }
}

/// Whoever can read or guess a token acts as that peer.
#[test]
fn unsafe_accounts_files_are_refused() {
    let tmp = TempDir::new().unwrap();
    let path = write_accounts(tmp.path());
    let account = |peer: &str, token: &str| json!({ "peer_id": peer, "auth_token": token });
    let refuse = |case: &str| {
        let out = run_cli_to_its_end(&[
            "--format",
            "json",
            "atp",
            "relay",
            "serve",
            "--data-dir",
            tmp.path().join("relay").to_str().unwrap(),
            "--accounts",
            path.to_str().unwrap(),
        ]);
        assert_not_started(&out, "atp_invalid_argument", case);
    };
    // Writing keeps the mode of the file, so only the content is wrong in these two.
    for (case, accounts) in [
        ("empty token", json!([account("alice", "")])),
        (
            "one peer twice",
            json!([account("alice", "first"), account("alice", "second")]),
        ),
    ] {
        fs::write(&path, accounts.to_string()).unwrap();
        refuse(case);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::write(&path, json!([account("alice", "token")]).to_string()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        refuse("readable by every local user");
    }
}

/// A client gets its answer while another connection is silent, sends one byte per second, or
/// keeps asking with a wrong token. The bad one connects first, and the relay accepts in order.
#[test]
fn a_bad_connection_does_not_hold_up_others() {
    let tmp = TempDir::new().unwrap();
    let relay = start_relay(&tmp.path().join("relay"), &write_accounts(tmp.path()));
    let service = relay.listen_addr.as_str();
    let impostor = RawPeer {
        service,
        peer: "mallory",
        token: "wrong",
    };
    for behavior in ["silent", "one byte per second", "wrong token"] {
        let stop = AtomicBool::new(false);
        let (connected, first) = mpsc::channel();
        let out = thread::scope(|scope| {
            scope.spawn(|| {
                let mut stream = impostor.connect();
                if behavior == "one byte per second" {
                    stream.write_all(&1_000_u32.to_be_bytes()).unwrap();
                }
                connected.send(()).unwrap();
                while !stop.load(Ordering::Relaxed) {
                    if behavior == "one byte per second" {
                        let _ = stream.write_all(b"{");
                    } else if behavior == "wrong token" {
                        let asked = stream.write_all(&impostor.frame(&json!({ "op": "status" })));
                        if asked.is_err() || read_answer(&mut stream).is_err() {
                            stream = impostor.connect();
                        }
                    }
                    thread::sleep(Duration::from_millis(500));
                    if behavior == "one byte per second" {
                        thread::sleep(Duration::from_millis(500));
                    }
                }
            });
            first.recv().unwrap();
            let out = run_cli(&[
                "--format",
                "json",
                "atp",
                "mailbox",
                "status",
                "--service",
                service,
                "--peer",
                "bob",
                "--auth-token",
                BOB_TOKEN,
            ]);
            stop.store(true, Ordering::Relaxed);
            out
        });
        assert!(
            out.status.success(),
            "{behavior}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// A large first request that takes two seconds, as through a slow tunnel, is no attack.
#[test]
fn a_slow_but_steady_request_is_answered() {
    let tmp = TempDir::new().unwrap();
    let relay = start_relay(&tmp.path().join("relay"), &write_accounts(tmp.path()));
    let alice = RawPeer {
        service: &relay.listen_addr,
        peer: "alice",
        token: ALICE_TOKEN,
    };
    let id = format!("atp-xfer-{}", "0".repeat(32));
    let manifest = random_looking_bytes(250_000);
    let frame = alice.frame(&begin_request(&id, 60_000, &[b"x"], &manifest));
    assert!(frame.len() > 500_000);
    let mut stream = alice.connect();
    for part in frame.chunks(frame.len().div_ceil(20)) {
        stream.write_all(part).unwrap();
        thread::sleep(Duration::from_millis(100));
    }
    let answer = read_answer(&mut stream).unwrap();
    assert_eq!(answer["status"], "transfer_begun", "{answer}");
}

/// With too few file descriptors `accept` fails. A donor used to give up its listener then and
/// kept running without one.
#[cfg(unix)]
#[test]
fn a_donor_serves_again_after_it_ran_out_of_file_descriptors() {
    let tmp = TempDir::new().unwrap();
    let source = tmp.path().join("piece.bin");
    fs::write(&source, b"piece").unwrap();
    let dataset =
        build_sealed_swarm_dataset(&source, "alice", "bob", E2E_SECRET.as_bytes(), 60_000, 4096)
            .unwrap();
    let dataset_file = tmp.path().join("dataset.json");
    fs::write(&dataset_file, serde_json::to_vec(&dataset).unwrap()).unwrap();
    let donor = spawn_daemon_with(
        Command::new("sh")
            .args(["-c", "ulimit -n 16 && exec \"$0\" \"$@\"", asup_bin()])
            .args(["atp", "swarm", "donor", "--listen", "127.0.0.1:0"])
            .args(["--dataset", dataset_file.to_str().unwrap()])
            .args(["--accounts", write_accounts(tmp.path()).to_str().unwrap()]),
    );
    let bob = RawPeer {
        service: &donor.listen_addr,
        peer: "bob",
        token: BOB_TOKEN,
    };
    let describe = json!({ "op": "swarm_describe", "transfer_id": dataset.transfer_id });
    assert_eq!(bob.call(&describe)["status"], "swarm_described");

    // Fewer than sixteen of these can be open at the donor, so it is out of descriptors.
    let crowd: Vec<TcpStream> = (0..40).map(|_| bob.connect()).collect();
    thread::sleep(Duration::from_millis(500));
    drop(crowd);
    assert_eq!(bob.call(&describe)["status"], "swarm_described");
}

/// The relay's store and the bytes on both sides of it contain no part of the content, not the
/// file name and not the digest. A client that forgets to seal shows that the search finds them.
#[test]
fn intermediary_neither_stores_nor_sees_content_name_or_digest() {
    let tmp = TempDir::new().unwrap();
    let store = tmp.path().join("relay");
    let relay = start_relay(&store, &write_accounts(tmp.path()));
    let proxy = RecordingProxy::start(&relay.listen_addr);
    let content = random_looking_bytes(20_000);
    let plaintext = Plaintext {
        content: &content,
        name: "quarterly-forecast.bin",
    };
    let source = tmp.path().join(plaintext.name);
    fs::write(&source, &content).unwrap();

    let sent = mailbox_send(&proxy.addr, &source);
    let stored = collect_all_bytes_in_dir(&store);
    assert!(
        stored.len() > content.len(),
        "only {} bytes stored",
        stored.len()
    );
    assert_eq!(plaintext.found_in(&stored), BTreeSet::new());

    let mailbox = ["mailbox", "recv", "--service"];
    let received = receive(mailbox, &proxy.addr, &sent.transfer_id, tmp.path());
    let _: RemoteTransferReceipt = parse_json_stdout(&received);
    assert_eq!(
        fs::read(tmp.path().join("dest").join(plaintext.name)).unwrap(),
        content
    );
    let carried = proxy.take();
    let total: usize = carried.iter().map(Vec::len).sum();
    // Once to the relay and once from it, both times as hex.
    assert!(total > 4 * content.len(), "only {total} bytes carried");
    for stream in &carried {
        assert_eq!(plaintext.found_in(stream), BTreeSet::new());
    }

    let careless = RawPeer {
        service: &proxy.addr,
        peer: "alice",
        token: ALICE_TOKEN,
    };
    let id = format!("atp-xfer-{}", "0".repeat(32));
    let chunks: Vec<&[u8]> = content.chunks(4096).collect();
    let manifest = json!({
        "logical_filename": plaintext.name,
        "plaintext_sha256": sha256_hex(&content),
    })
    .to_string();
    let begun = careless.begin(&id, 60_000, &chunks, manifest.as_bytes());
    assert_eq!(begun["status"], "transfer_begun", "{begun}");
    for (index, chunk) in chunks.iter().enumerate() {
        let put = careless.put(&id, index, chunk);
        assert_eq!(put["status"], "chunk_stored", "{put}");
    }
    let everything = BTreeSet::from(["content", "digest", "name"]);
    let stored = collect_all_bytes_in_dir(&store);
    assert_eq!(plaintext.found_in(&stored), everything);
    assert_eq!(plaintext.found_in(&proxy.take().concat()), everything);
}

/// The limit is for the disk. Manifests, larger repetitions of a chunk and chunks sent after the
/// commit used to come on top of it.
#[test]
fn the_byte_limit_holds_for_the_data_directory() {
    const LIMIT: u64 = 1024 * 1024;
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("relay");
    let accounts = write_accounts(tmp.path());
    let relay = start_limited_relay(&data, &accounts, &["--max-total-bytes", "1048576"]);
    let alice = alice_at(&relay);
    let bytes = random_looking_bytes(500_000);
    let begin = |number: usize| {
        let id = numbered_transfer(number);
        alice.begin(&id, 60_000, &[b"x"], &bytes[..200_000])
    };

    // Four times the limit in manifests, one after the other: a cancelled one makes room.
    for number in 0..20 {
        let begun = begin(number);
        assert_eq!(begun["status"], "transfer_begun", "{number}: {begun}");
        let on_disk = bytes_on_disk(&data);
        assert!(on_disk <= LIMIT, "{number}: {on_disk} bytes on disk");
        alice.ask("cancel_transfer", &numbered_transfer(number));
    }
    assert!(bytes_on_disk(&data) < 100_000);

    // Manifests of open transfers use up the limit.
    let open = (20..40).take_while(|number| begin(*number)["status"] == "transfer_begun");
    let open = open.count();
    assert!((1..=5).contains(&open), "{open} open transfers");
    assert!(bytes_on_disk(&data) <= LIMIT);
    for number in 20..20 + open {
        alice.ask("cancel_transfer", &numbered_transfer(number));
    }

    // A chunk cannot grow or change, and none comes after the commit.
    let id = numbered_transfer(40);
    let chunks = [&bytes[..500], &bytes[500..1_000]];
    alice.reserve(&id, &chunks);
    for _ in 0..2 {
        let stored = alice.put(&id, 0, chunks[0]);
        assert_eq!(stored["stored_chunks"], 1, "{stored}");
    }
    for (index, chunk) in [(0, &bytes[..]), (0, chunks[1]), (1, &bytes[..])] {
        let refused = alice.put(&id, index, chunk);
        assert!(refused["error"].is_object(), "{index}: {refused}");
    }
    let incomplete = alice.ask("finalize_intermediary_acceptance", &id);
    assert!(incomplete["error"].is_object(), "{incomplete}");
    let stored = alice.put(&id, 1, chunks[1]);
    assert_eq!(stored["stored_ciphertext_bytes"], 1_000, "{stored}");
    let accepted = alice.ask("finalize_intermediary_acceptance", &id);
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    let fetched = &bob_at(&relay).fetch(&id, 0)["sealed_chunk_hex"];
    assert_eq!(*fetched, hex::encode(chunks[0]));
    let committed = bob_at(&relay).acknowledge(&id);
    assert_eq!(committed["status"], "commit_acknowledged", "{committed}");
    let late = alice.put(&id, 0, chunks[0]);
    assert!(late["error"]["InvalidArgument"].is_object(), "{late}");
    assert!(bytes_on_disk(&data) < 100_000);

    // Each chunk takes a disk block, however small it is. An ordinary large file still fits.
    let roomy = start_relay(&tmp.path().join("roomy"), &accounts);
    let begin_sized = |number: usize, total_chunks: u32, declared_bytes: u32| {
        let mut request = begin_request(&numbered_transfer(number), 60_000, &[], b"manifest");
        request["total_chunks"] = json!(total_chunks);
        request["declared_ciphertext_bytes"] = json!(declared_bytes);
        alice_at(&roomy).call(&request)
    };
    for total_chunks in [100_000, 1_000_000] {
        let refused = begin_sized(0, total_chunks, total_chunks);
        assert!(refused["error"]["QuotaExceeded"].is_object(), "{refused}");
    }
    let begun = begin_sized(1, 31 * 128, 31 * 1024 * 1024);
    assert_eq!(begun["status"], "transfer_begun", "{begun}");
}

#[test]
fn one_sender_cannot_use_up_the_relay() {
    let tmp = TempDir::new().unwrap();
    let relay = start_limited_relay(
        &tmp.path().join("relay"),
        &write_accounts(tmp.path()),
        &["--max-sender-active", "2", "--max-sender-bytes", "40000"],
    );
    let mallory = RawPeer {
        service: &relay.listen_addr,
        peer: "mallory",
        token: MALLORY_TOKEN,
    };
    let refused = |number: usize, chunk: &[u8]| {
        let answer = mallory.begin(&numbered_transfer(number), 60_000, &[chunk], b"manifest");
        assert!(answer["error"]["QuotaExceeded"].is_object(), "{answer}");
    };
    refused(0, &[7; 40_000]);
    mallory.reserve(&numbered_transfer(1), &[b"x"]);
    mallory.reserve(&numbered_transfer(2), &[b"x"]);
    refused(3, b"x");
    alice_at(&relay).deposit(&numbered_transfer(4), &[&[7; 30_000]]);

    mallory.ask("cancel_transfer", &numbered_transfer(1));
    mallory.reserve(&numbered_transfer(5), &[b"x"]);
}

/// What a sender knows when its relay has been killed.
#[derive(Default)]
struct SenderNotes {
    accepted: Vec<String>,
    cancelled: Vec<String>,
    /// Begun, but the acceptance was not answered any more.
    unfinished: Option<String>,
}

/// Store transfers until the relay is gone and count its answers. The first three transfers
/// stay, the others are cancelled.
fn send_until_killed(
    service: &str,
    first: usize,
    chunks: &[&[u8]],
    answers: &AtomicUsize,
) -> SenderNotes {
    let alice = RawPeer {
        service,
        peer: "alice",
        token: ALICE_TOKEN,
    };
    let answered = |request: &Value| {
        alice.try_call(request).is_ok_and(|answer| {
            assert!(answer["error"].is_null(), "{answer}");
            answers.fetch_add(1, Ordering::SeqCst);
            true
        })
    };
    let mut notes = SenderNotes::default();
    for number in first.. {
        let id = numbered_transfer(number);
        if !answered(&begin_request(&id, 600_000, chunks, b"manifest")) {
            break;
        }
        let finalize = json!({ "op": "finalize_intermediary_acceptance", "transfer_id": id });
        let puts = chunks.iter().enumerate();
        let mut steps = puts
            .map(|(index, chunk)| put_request(&id, index, chunk))
            .chain([finalize]);
        if !steps.all(|step| answered(&step)) {
            notes.unfinished = Some(id);
            break;
        }
        if number < first + 3 {
            notes.accepted.push(id);
        } else if answered(&json!({ "op": "cancel_transfer", "transfer_id": id })) {
            notes.cancelled.push(id);
        } else {
            break; // nobody knows whether it was cancelled
        }
    }
    notes
}

/// Kills the relay in the middle of its work, which is no test of a power failure.
#[test]
fn a_killed_relay_keeps_what_it_accepted() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("relay");
    let accounts = write_accounts(tmp.path());
    let content = random_looking_bytes(15_000);
    let chunks: Vec<&[u8]> = content.chunks(5_000).collect();
    let mut accepted = Vec::new();
    let mut cancelled = Vec::new();
    // Fifteen requests store the transfers that stay. After that a transfer takes six: begin,
    // three chunks, the acceptance and the cancellation. Each of them is interrupted twice.
    for round in 0..12_u32 {
        let mut relay = start_relay(&data, &accounts);
        let service = relay.listen_addr.clone();
        let first = usize::try_from(round).unwrap() * 100_000;
        let answers = AtomicUsize::new(0);
        let notes = thread::scope(|scope| {
            let start = Instant::now();
            let sender = scope.spawn(|| send_until_killed(&service, first, &chunks, &answers));
            let answered = 15 + round;
            while answers.load(Ordering::SeqCst) < usize::try_from(answered).unwrap()
                && !sender.is_finished()
            {
                thread::sleep(Duration::from_micros(50));
            }
            let request_time = start.elapsed() / answered;
            let fifths = if round < 6 { 1 } else { 3 };
            thread::sleep(request_time * fifths / 5);
            relay.kill_and_wait();
            sender.join().unwrap()
        });
        accepted.extend(notes.accepted);
        cancelled.extend(notes.cancelled);

        let relay = start_relay(&data, &accounts);
        let (alice, bob) = (alice_at(&relay), bob_at(&relay));
        if let Some(id) = notes.unfinished {
            for (index, chunk) in chunks.iter().enumerate() {
                alice.put(&id, index, chunk); // refused if the relay had accepted the transfer
            }
            let answer = alice.ask("finalize_intermediary_acceptance", &id);
            assert_eq!(answer["status"], "accepted", "round {round}: {answer}");
            accepted.push(id);
        }
        for id in &accepted {
            for (index, chunk) in chunks.iter().enumerate() {
                let answer = bob.fetch(id, index);
                let stored = &answer["sealed_chunk_hex"];
                assert_eq!(*stored, hex::encode(chunk), "round {round}, {id}: {answer}");
            }
        }
        for id in &cancelled {
            let answer = alice.ask("get_transfer_metadata", id);
            let error = &answer["error"]["TransferCancelled"];
            assert!(error.is_object(), "round {round}, {id}: {answer}");
        }
        // Every chunk on disk belongs to a transfer that the relay lists.
        let list = bob.call(&json!({ "op": "list_recipient_transfers", "mode": null }));
        let listed = list["transfers"].as_array().unwrap().iter();
        let listed: u64 = listed.map(|t| t["stored_chunks"].as_u64().unwrap()).sum();
        let mut stored = files_below(&data);
        stored.retain(|file| {
            let name = file.file_name().unwrap().to_string_lossy();
            name.starts_with("chunk_")
        });
        let stored = u64::try_from(stored.len()).unwrap();
        assert_eq!(stored, listed, "round {round}: {list}");
        let used = alice.status()["used_bytes"].as_u64().unwrap();
        let on_disk = bytes_on_disk(&data);
        assert!(used >= on_disk, "round {round}: {used} < {on_disk}");
    }
    assert!(accepted.len() >= 36, "{}", accepted.len());
}

/// First the record, then the deletion: otherwise a kill in between leaves an accepted transfer
/// without its content.
#[test]
fn content_stays_until_the_end_of_its_transfer_is_recorded() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("relay");
    let relay = start_relay(&data, &write_accounts(tmp.path()));
    let (alice, bob) = (alice_at(&relay), bob_at(&relay));
    let id = numbered_transfer(1);
    let dir = data.join("transfers").join(alice.deposit(&id, &[b"x"]));

    // A directory with the name of the record keeps the relay from writing a new one.
    let record = dir.join("record.json");
    fs::rename(&record, dir.join("aside")).unwrap();
    fs::create_dir(&record).unwrap();
    let cancel = || alice.ask("cancel_transfer", &id);
    let commit = || bob.acknowledge(&id);
    for refused in [cancel(), commit()] {
        assert!(refused["error"]["Io"].is_object(), "{refused}");
        let fetched = &bob.fetch(&id, 0)["sealed_chunk_hex"];
        assert_eq!(*fetched, hex::encode("x"));
    }
    fs::remove_dir(&record).unwrap();
    let committed = commit();
    assert_eq!(committed["status"], "commit_acknowledged", "{committed}");
    assert!(!dir.join("chunks").exists());
}

/// The states that a kill between two writes leaves behind.
#[test]
fn a_start_finishes_what_a_kill_interrupted() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("relay");
    let accounts = write_accounts(tmp.path());
    let transfers = data.join("transfers");
    let chunks = [b"first".as_slice(), b"second"];
    let (uploading, cancelled) = (numbered_transfer(1), numbered_transfer(2));

    let mut relay = start_relay(&data, &accounts);
    let alice = alice_at(&relay);
    let uploading_dir = transfers.join(alice.reserve(&uploading, &chunks));
    alice.put(&uploading, 0, chunks[0]);
    let cancelled_dir = transfers.join(alice.deposit(&cancelled, &chunks));
    alice.ask("cancel_transfer", &cancelled);
    relay.kill_and_wait();

    // The second chunk is half written, another line of the log too, and so is a new record.
    fs::write(uploading_dir.join("chunks/chunk_00000001.sealed"), b"sec").unwrap();
    let log = uploading_dir.join("chunks/stored.log");
    let mut torn = fs::OpenOptions::new().append(true).open(&log).unwrap();
    torn.write_all(b"1 6 4a").unwrap();
    let new_record = uploading_dir.join(".record.json.0123456789abcdef.tmp");
    fs::write(&new_record, b"{").unwrap();
    // The record says cancelled, but the content is still there.
    fs::create_dir(cancelled_dir.join("chunks")).unwrap();
    fs::write(cancelled_dir.join("chunks/chunk_00000000.sealed"), b"first").unwrap();
    fs::write(cancelled_dir.join("manifest.sealed"), b"manifest").unwrap();
    // A transfer without a record: its `Begin` was never answered.
    let unborn_dir = transfers.join("0123456789abcdef".repeat(2));
    fs::create_dir_all(unborn_dir.join("chunks")).unwrap();
    fs::write(unborn_dir.join("manifest.sealed"), b"manifest").unwrap();
    // This did not come from a relay.
    let photo = transfers.join("holiday/photo.jpg");
    fs::create_dir(photo.parent().unwrap()).unwrap();
    fs::write(&photo, b"beach").unwrap();

    let mut relay = start_relay(&data, &accounts);
    assert!(!new_record.exists());
    assert!(!cancelled_dir.join("chunks").exists());
    assert!(!cancelled_dir.join("manifest.sealed").exists());
    assert!(!unborn_dir.exists());
    assert_eq!(fs::read(&photo).unwrap(), b"beach");
    assert_eq!(stored_chunk_files(&uploading_dir.join("chunks")), 1);
    let alice = alice_at(&relay);
    let stored = alice.put(&uploading, 1, chunks[1]);
    assert_eq!(stored["stored_chunks"], 2, "{stored}");
    let accepted = alice.ask("finalize_intermediary_acceptance", &uploading);
    assert_eq!(accepted["status"], "accepted", "{accepted}");

    // The new line of the log took the place of the torn one.
    relay.kill_and_wait();
    let relay = start_relay(&data, &accounts);
    for (index, chunk) in chunks.iter().enumerate() {
        let answer = bob_at(&relay).fetch(&uploading, index);
        assert_eq!(answer["sealed_chunk_hex"], hex::encode(chunk), "{answer}");
    }
}

#[test]
fn damaged_transfers_are_named_and_kept_while_others_are_served() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("relay");
    let accounts = write_accounts(tmp.path());
    let mut relay = start_relay(&data, &accounts);
    let deposit = |number: usize| {
        let chunks = [b"first".as_slice(), b"second"];
        alice_at(&relay).deposit(&numbered_transfer(number), &chunks)
    };
    let [cut, garbled, incomplete, healthy] = [1, 2, 3, 4].map(deposit);
    relay.kill_and_wait();

    let dir_of = |reservation: &String| data.join("transfers").join(reservation);
    let record = dir_of(&cut).join("record.json");
    let content = fs::read(&record).unwrap();
    fs::write(&record, &content[..content.len() / 2]).unwrap();
    let log = dir_of(&garbled).join("chunks/stored.log");
    let content = fs::read(&log).unwrap();
    let content = [b"not a line of the log\n", content.as_slice()].concat();
    fs::write(&log, content).unwrap();
    let chunk = dir_of(&incomplete).join("chunks/chunk_00000001.sealed");
    fs::write(&chunk, b"sec").unwrap();
    let mut damaged = vec![cut, garbled, incomplete];
    damaged.sort();
    let keep = || {
        let dirs = damaged.iter().map(dir_of);
        dirs.map(|dir| collect_all_bytes_in_dir(&dir))
            .collect::<Vec<_>>()
    };
    let before = keep();

    let relay = start_relay(&data, &accounts);
    let bob = bob_at(&relay);
    for number in 1..=3 {
        let answer = bob.fetch(&numbered_transfer(number), 0);
        assert!(answer["error"]["NotFound"].is_object(), "{answer}");
    }
    let answer = &bob.fetch(&numbered_transfer(4), 1)["sealed_chunk_hex"];
    assert_eq!(*answer, hex::encode("second"), "{healthy}");
    let status = bob.status();
    assert_eq!(status["damaged_transfers"], json!(damaged), "{status}");
    let used = status["used_bytes"].as_u64().unwrap();
    assert!(used >= bytes_on_disk(&data), "{status}");
    assert_eq!(keep(), before);
}

#[test]
fn a_data_directory_belongs_to_one_relay_at_a_time() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("relay");
    let accounts = write_accounts(tmp.path());
    let id = numbered_transfer(1);
    let mut first = start_relay(&data, &accounts);
    let mut command = vec!["--format", "json"];
    command.extend(relay_command(&data, &accounts));
    let second = run_cli_to_its_end(&command);
    assert_not_started(&second, "atp_data_dir_in_use", "second relay");
    alice_at(&first).deposit(&id, &[b"x"]);

    // The lock ends with the process, even if that was killed.
    first.kill_and_wait();
    let next = start_relay(&data, &accounts);
    let answer = bob_at(&next).fetch(&id, 0);
    assert_eq!(answer["sealed_chunk_hex"], hex::encode("x"), "{answer}");
}

/// Who sends to whom is not for other users of the machine.
#[cfg(unix)]
#[test]
fn stored_files_are_private() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("relay");
    let relay = start_relay(&data, &write_accounts(tmp.path()));
    alice_at(&relay).deposit(&numbered_transfer(1), &[b"x"]);

    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let files = files_below(&data);
    assert!(files.len() > 1, "{files:?}");
    for file in &files {
        assert_eq!(mode(file), 0o600, "{}", file.display());
        for dir in file.ancestors().skip(1) {
            if dir.starts_with(&data) {
                assert_eq!(mode(dir), 0o700, "{}", dir.display());
            }
        }
    }
}

#[test]
fn records_of_ended_transfers_are_removed_after_a_day() {
    const DAY_MS: u64 = 24 * 60 * 60 * 1000;
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("relay");
    let accounts = write_accounts(tmp.path());
    let mut relay = start_relay(&data, &accounts);
    let alice = alice_at(&relay);
    let dirs = [1, 2, 3].map(|number| {
        let reservation = alice.deposit(&numbered_transfer(number), &[b"x"]);
        data.join("transfers").join(reservation)
    });
    alice.ask("cancel_transfer", &numbered_transfer(1));
    bob_at(&relay).acknowledge(&numbered_transfer(2));
    alice.ask("cancel_transfer", &numbered_transfer(3));
    let status = alice.status();
    assert_eq!(status["ended_transfers"], 3, "{status}");
    assert_eq!(status["ended_record_lifetime_ms"], DAY_MS, "{status}");
    relay.kill_and_wait();

    // Two of them ended a day ago.
    let records = [0, 1].map(|index: usize| {
        let path = dirs[index].join("record.json");
        let mut record: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let ended_at = record["ended_at_unix_ms"].as_u64().unwrap();
        record["ended_at_unix_ms"] = json!(ended_at - DAY_MS);
        fs::write(&path, record.to_string()).unwrap();
        record.to_string()
    });
    let counts = |status: &Value| {
        let count = |name: &str| status[name].as_u64().unwrap();
        let cancelled = count("cancelled_cleaned_count");
        let committed = count("committed_count");
        [count("ended_transfers"), cancelled, committed]
    };
    let mut relay = start_relay(&data, &accounts);
    assert_eq!(counts(&alice_at(&relay).status()), [1, 2, 1]);
    let exist = dirs.each_ref().map(|dir| dir.exists());
    assert_eq!(exist, [false, false, true]);

    // A kill came between the count and the deletion: the record is not counted twice.
    relay.kill_and_wait();
    fs::create_dir(&dirs[0]).unwrap();
    fs::write(dirs[0].join("record.json"), &records[0]).unwrap();
    let relay = start_relay(&data, &accounts);
    assert_eq!(counts(&alice_at(&relay).status()), [1, 2, 1]);
    assert!(!dirs[0].exists());
}

/// The relay used to rewrite the records of all transfers for each chunk.
#[cfg(target_os = "linux")]
#[test]
fn the_relay_writes_little_more_than_the_content() {
    let tmp = TempDir::new().unwrap();
    let relay = start_relay(&tmp.path().join("relay"), &write_accounts(tmp.path()));
    let alice = alice_at(&relay);
    let written = || {
        let io = fs::read_to_string(format!("/proc/{}/io", relay.pid)).unwrap();
        let bytes = io.lines().find_map(|line| line.strip_prefix("wchar: "));
        bytes.unwrap().parse::<usize>().unwrap()
    };

    let content = random_looking_bytes(4 * 1024 * 1024);
    let chunks: Vec<&[u8]> = content.chunks(8 * 1024).collect();
    let large = numbered_transfer(0);
    // A manifest names each chunk with its digest, in hexadecimal.
    let begun = alice.begin(&large, 60_000, &chunks, &content[..chunks.len() * 134]);
    assert_eq!(begun["status"], "transfer_begun", "{begun}");
    for (index, chunk) in chunks.iter().enumerate() {
        let stored = alice.put(&large, index, chunk);
        assert_eq!(stored["status"], "chunk_stored", "{stored}");
    }
    let accepted = alice.ask("finalize_intermediary_acceptance", &large);
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    let for_large = written();
    assert!(for_large >= content.len(), "{for_large}");
    assert!(for_large < 2 * content.len(), "{for_large}");

    for number in 1..=200 {
        alice.reserve(&numbered_transfer(number), &[b"x"]);
        alice.ask("cancel_transfer", &numbered_transfer(number));
    }
    let before = written();
    alice.deposit(&numbered_transfer(201), &[b"x"]);
    let for_small = written() - before;
    assert!(for_small < 64 * 1024, "{for_small}");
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
        "50000",
        "--max-recipient-bytes",
        "50000",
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

    // The intermediary must store neither the plaintext nor its name nor its digest.
    let plaintext = Plaintext {
        content: &sentinel_plaintext,
        name: "secret_design_doc.txt",
    };
    assert_eq!(
        plaintext.found_in(&collect_all_bytes_in_dir(&relay_data)),
        BTreeSet::new()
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

    // Quota check: with its manifest, its record and whole disk blocks for its chunks, a second
    // ~22 KB file exceeds max-total-bytes=50000 and must be refused.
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
        "2000",
    ]));

    // The relay names the directory of a transfer after its own reservation.
    let expiring_chunks = interm_data
        .join("transfers")
        .join(&expire_accept.reservation_id)
        .join("chunks");
    assert_eq!(
        stored_chunk_files(&expiring_chunks),
        usize::try_from(expire_accept.total_chunks).unwrap()
    );

    // Hard-kill (SIGKILL) intermediary process #1!
    interm1.kill_and_wait();

    // Wait past short-TTL transfer expiry before restarting intermediary #2.
    thread::sleep(Duration::from_millis(2_050));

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
    let on_disk = bytes_on_disk(&interm_data);
    assert!(on_disk >= keep_accept.accepted_ciphertext_bytes);
    let used = status_after.used_bytes;
    assert!(used >= on_disk, "{used} < {on_disk}");

    // Expired transfer must be refused and its chunk directory removed.
    assert!(!expiring_chunks.exists());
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
    // What stays until the records are removed is far less than the content was.
    let on_disk = bytes_on_disk(&interm_data);
    let content = keep_accept.accepted_ciphertext_bytes;
    assert!(on_disk < content / 2, "{on_disk} of {content}");
    assert!(final_status.used_bytes >= on_disk);
    let kept_dir = interm_data
        .join("transfers")
        .join(&keep_accept.reservation_id);
    assert!(!kept_dir.join("chunks").exists());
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
