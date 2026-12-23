//! End-to-end separate-process acceptance suite for GH #106:
//! Live ATP relay, deferred mailbox, and multi-donor swarm transfer paths.
//!
//! Spawns actual separate `asupersync` CLI OS processes for intermediaries,
//! senders, disconnected/reconnected mailbox recipients, adversarial/honest
//! swarm donors, and crash+resume recovery.

#![cfg(all(feature = "cli", not(target_arch = "wasm32")))]
#![forbid(unsafe_code)]

use asupersync::atp::remote_transfer_service::{
    IntermediaryAcceptanceReceipt, IntermediaryQuotaPolicy, IntermediarySendReport,
    IntermediaryStatusSnapshot, IntermediaryTransferSummary, LiveRelayMailboxService,
    LiveSwarmDonorService, ModeNegotiationDecision, RemotePeerAccount, RemoteServiceProfile,
    RemoteTransferError, RemoteTransferMode, RemoteTransferReceipt, RemoteTransferStage,
    SealedSwarmDataset, SwarmDataset, SwarmDonorReport, TransferEvidenceProvenance,
    load_accounts_file, verify_remote_mode_evidence,
};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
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

/// Write the accounts of all peers, and beside them the files with secrets that their commands
/// read.
fn write_accounts(dir: &Path) -> PathBuf {
    let peers = [
        ("alice", ALICE_TOKEN),
        ("bob", BOB_TOKEN),
        ("mallory", MALLORY_TOKEN),
    ];
    let accounts = peers.map(|(peer, token)| {
        write_private(Path::new(&token_file(dir, peer)), token);
        RemotePeerAccount {
            peer_id: peer.to_owned(),
            auth_token: token.to_owned(),
        }
    });
    write_private(Path::new(&secret_file(dir)), E2E_SECRET);
    let path = dir.join("accounts.json");
    write_private(&path, &serde_json::to_string_pretty(&accounts).unwrap());
    path
}

fn write_private(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// The file with the token of `peer` that [`write_accounts`] left in `dir`.
fn token_file(dir: &Path, peer: &str) -> String {
    format!("{}/{peer}.token", dir.display())
}

/// The file with the secret of Alice and Bob that [`write_accounts`] left in `dir`.
fn secret_file(dir: &Path) -> String {
    format!("{}/e2e.secret", dir.display())
}

struct SpawnedDaemon {
    child: Child,
    listen_addr: String,
    pid: u32,
    /// The line with which it reported that it listens.
    ready: Value,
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
        ready: val,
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

    fn begin(&self, transfer_id: &str, chunks: &[&[u8]], manifest: &[u8]) -> Value {
        self.call(&begin_request(transfer_id, chunks, manifest))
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
        let begun = self.begin(transfer_id, chunks, b"manifest");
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
    Ok(serde_json::from_slice(&read_frame(stream)?).expect("a JSON answer"))
}

fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length)?;
    let mut content = vec![0_u8; usize::try_from(u32::from_be_bytes(length)).unwrap()];
    stream.read_exact(&mut content)?;
    Ok(content)
}

fn write_frame(stream: &mut TcpStream, content: &[u8]) -> std::io::Result<()> {
    stream.write_all(&u32::try_from(content.len()).unwrap().to_be_bytes())?;
    stream.write_all(content)
}

fn begin_request(transfer_id: &str, chunks: &[&[u8]], manifest: &[u8]) -> Value {
    json!({
        "op": "begin_intermediary_transfer",
        "transfer_id": transfer_id,
        "mode": "deferred_mailbox",
        "recipient_peer": "bob",
        "negotiated_cipher_suite": "chacha20_poly1305",
        "metadata_visibility": "intermediary_opaque",
        "total_chunks": chunks.len(),
        "declared_ciphertext_bytes": chunks.iter().map(|chunk| chunk.len()).sum::<usize>(),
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

/// Passes requests on to a service and notes them. It can hold one back, which gives the moment
/// for a SIGKILL without a switch in the shipped program.
struct Gate {
    addr: String,
    shared: Arc<GateState>,
    held: mpsc::Receiver<mpsc::Sender<()>>,
}

#[derive(Default)]
struct GateState {
    service: Mutex<String>,
    passed: Mutex<Vec<Value>>,
    hold: Mutex<Option<Hold>>,
    rewrite: Option<fn(&str) -> String>,
}

/// What to hold back: the request of type `op` that comes after `skip` others, or its answer.
struct Hold {
    op: &'static str,
    skip: usize,
    what: Held,
}

#[derive(Clone, Copy, PartialEq)]
enum Held {
    Request,
    Answer,
}

impl Gate {
    /// `rewrite` changes the answers, for a service that lies.
    fn start(service: &str, rewrite: Option<fn(&str) -> String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let shared = Arc::new(GateState {
            service: Mutex::new(service.to_owned()),
            rewrite,
            ..GateState::default()
        });
        let (tell, held) = mpsc::channel();
        let state = Arc::clone(&shared);
        thread::spawn(move || {
            // Clients open a connection for each request.
            for client in listener.incoming().map_while(Result::ok) {
                let (state, tell) = (Arc::clone(&state), tell.clone());
                thread::spawn(move || state.pass_on(client, &tell));
            }
        });
        Self { addr, shared, held }
    }

    /// Start `command` and wait until it has come to `hold`. A message to the returned channel
    /// lets the request or answer pass; without one it is lost.
    fn run_to(&self, hold: Hold, command: &mut Command) -> (Child, mpsc::Sender<()>) {
        *self.shared.hold.lock().unwrap() = Some(hold);
        let output = command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = output.spawn().unwrap();
        let held = self.held.recv_timeout(Duration::from_secs(30));
        (child, held.expect("the request to hold back"))
    }

    /// Run `command` and kill it when it has come to this point.
    fn kill_at(&self, op: &'static str, skip: usize, what: Held, command: &mut Command) {
        let (mut child, _held) = self.run_to(Hold { op, skip, what }, command);
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// The requests of type `op` that the service got since the last call for this type.
    fn take(&self, op: &str) -> Vec<Value> {
        let mut passed = self.shared.passed.lock().unwrap();
        let (taken, rest) = passed.drain(..).partition(|request| request["op"] == op);
        *passed = rest;
        taken
    }
}

impl GateState {
    fn pass_on(
        &self,
        mut client: TcpStream,
        tell: &mpsc::Sender<mpsc::Sender<()>>,
    ) -> std::io::Result<()> {
        let frame = read_frame(&mut client)?;
        let envelope: Value = serde_json::from_slice(&frame).unwrap();
        let request = envelope["payload_json"].as_str().unwrap();
        let request: Value = serde_json::from_str(request).unwrap();
        let mut hold = self.hold.lock().unwrap();
        let what = match hold.as_mut() {
            Some(hold) if request["op"] == hold.op && hold.skip > 0 => {
                hold.skip -= 1;
                None
            }
            Some(due) if request["op"] == due.op => hold.take().map(|hold| hold.what),
            _ => None,
        };
        drop(hold);
        let may_pass = |now: Held| {
            what != Some(now) || {
                let (release, released) = mpsc::channel();
                tell.send(release).unwrap();
                released.recv().is_ok()
            }
        };
        if !may_pass(Held::Request) {
            return Ok(());
        }
        let mut service = TcpStream::connect(&*self.service.lock().unwrap())?;
        write_frame(&mut service, &frame)?;
        let answer = read_frame(&mut service)?;
        self.passed.lock().unwrap().push(request);
        if !may_pass(Held::Answer) {
            return Ok(());
        }
        let answer = String::from_utf8(answer).unwrap();
        let answer = self.rewrite.map_or(answer.clone(), |lie| lie(&answer));
        write_frame(&mut client, answer.as_bytes())
    }
}

/// Alice, Bob and a relay, with all files in one directory. The commands reach the relay through
/// a gate, so that its address stays the same when it starts again.
struct Post {
    gate: Gate,
    relay: SpawnedDaemon,
    tmp: TempDir,
}

impl Post {
    fn open(limits: &[&str]) -> Self {
        let tmp = TempDir::new().unwrap();
        let accounts = write_accounts(tmp.path());
        let relay = start_limited_relay(&tmp.path().join("relay"), &accounts, limits);
        let gate = Gate::start(&relay.listen_addr, None);
        Self { gate, relay, tmp }
    }

    /// Stop the relay, let `time` pass for everything it stores, and start it again.
    fn restart_after(&mut self, time: Duration) {
        fn shift(value: &mut Value, by_ms: u64) {
            match value {
                Value::Object(fields) => {
                    for (name, value) in fields {
                        match value.as_u64() {
                            Some(at) if name.ends_with("_at_unix_ms") => *value = json!(at - by_ms),
                            _ => shift(value, by_ms),
                        }
                    }
                }
                Value::Array(items) => items.iter_mut().for_each(|item| shift(item, by_ms)),
                _ => {}
            }
        }
        self.relay.kill_and_wait();
        let data = self.path("relay");
        for file in files_below(&data) {
            if file
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                let mut stored = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
                shift(&mut stored, u64::try_from(time.as_millis()).unwrap());
                fs::write(&file, stored.to_string()).unwrap();
            }
        }
        self.relay = start_relay(&data, &self.path("accounts.json"));
        self.gate
            .shared
            .service
            .lock()
            .unwrap()
            .clone_from(&self.relay.listen_addr);
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    /// Write a file to send. `name` may have a directory.
    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    fn send(&self, source: &Path) -> Command {
        send_command(&self.gate.addr, source, self.tmp.path())
    }

    fn sent(&self, source: &Path) -> IntermediarySendReport {
        parse_json_stdout(&self.send(source).output().unwrap())
    }

    /// Bob's command to fetch a transfer into the directory `dest`.
    fn recv(&self, transfer_id: &str, dest: &str) -> Command {
        recv_command(
            &self.gate.addr,
            transfer_id,
            &self.path(dest),
            self.tmp.path(),
        )
    }

    fn received(&self, transfer_id: &str, dest: &str) -> RemoteTransferReceipt {
        parse_json_stdout(&self.recv(transfer_id, dest).output().unwrap())
    }

    /// The transfers that `atp MODE list` shows to `peer`.
    fn list(&self, mode: &str, peer: &str, more: &[&str]) -> Vec<IntermediaryTransferSummary> {
        let mut command = Command::new(asup_bin());
        command
            .args(["--format", "json", "atp", mode, "list"])
            .args(["--service", &self.gate.addr, "--peer", peer])
            .args(["--auth-token-file", &token_file(self.tmp.path(), peer)])
            .args(more);
        parse_json_stdout(&command.output().unwrap())
    }

    /// The transfers from Alice, as the relay's stage of each.
    fn stages(&self) -> BTreeMap<String, RemoteTransferStage> {
        let sent = self.list("mailbox", "alice", &["--sent"]);
        sent.into_iter().map(|t| (t.transfer_id, t.stage)).collect()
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

fn now_ms() -> u64 {
    let since_1970 = std::time::UNIX_EPOCH.elapsed().unwrap();
    u64::try_from(since_1970.as_millis()).unwrap()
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

/// Alice's command to leave a file for Bob. What [`write_accounts`] wrote is in `dir`, and
/// Alice's state goes there, too.
fn send_command(service: &str, source: &Path, dir: &Path) -> Command {
    let mut command = Command::new(asup_bin());
    command
        .args(["--format", "json", "atp", "mailbox", "send"])
        .args(["--service", service, "--peer", "alice"])
        .args(["--auth-token-file", &token_file(dir, "alice")])
        .args(["--secret-file", &secret_file(dir)])
        .args(["--timeout-ms", "20000", "--recipient", "bob", "--source"])
        .arg(source)
        .arg("--state-dir")
        .arg(dir.join("alice-state"));
    command
}

/// Alice leaves a file for Bob.
fn mailbox_send(service: &str, source: &Path, dir: &Path) -> IntermediarySendReport {
    parse_json_stdout(&send_command(service, source, dir).output().unwrap())
}

/// Bob's command to fetch a file into `dest`, with his state in `dir`.
fn recv_command(service: &str, transfer_id: &str, dest: &Path, dir: &Path) -> Command {
    let mut command = Command::new(asup_bin());
    command
        .args(["--format", "json", "atp", "mailbox", "recv"])
        .args(["--service", service, "--peer", "bob"])
        .args(["--auth-token-file", &token_file(dir, "bob")])
        .args(["--secret-file", &secret_file(dir)])
        .args([
            "--timeout-ms",
            "20000",
            "--transfer-id",
            transfer_id,
            "--dest",
        ])
        .arg(dest)
        .arg("--state-dir")
        .arg(dir.join("bob-state"));
    command
}

/// Alice's command to seal a file for Bob into the new data set `out`.
fn seal_command(dir: &Path, source: &Path, out: &Path) -> Command {
    let mut command = Command::new(asup_bin());
    command
        .args(["--format", "json", "atp", "swarm", "seal"])
        .args(["--sender", "alice", "--recipient", "bob"])
        .args(["--secret-file", &secret_file(dir), "--source"])
        .arg(source)
        .arg("--out")
        .arg(out);
    command
}

/// Seal `content` for Bob into the file `dir/NAME.dataset`.
fn sealed(dir: &Path, name: &str, content: &[u8], more: &[&str]) -> SealedSwarmDataset {
    let source = dir.join(name);
    fs::write(&source, content).unwrap();
    let mut command = seal_command(dir, &source, &dir.join(format!("{name}.dataset")));
    parse_json_stdout(&command.args(more).output().unwrap())
}

/// The arguments of a donor that knows the accounts in `dir`.
fn donor_command(dir: &Path, dataset: &Path) -> Vec<String> {
    let accounts = dir.join("accounts.json").display().to_string();
    let dataset = dataset.display().to_string();
    let command = ["atp", "swarm", "donor", "--listen", "127.0.0.1:0"];
    let files = ["--dataset", &dataset, "--accounts", &accounts];
    command
        .iter()
        .chain(&files)
        .map(ToString::to_string)
        .collect()
}

fn spawn_donor(dir: &Path, dataset: &Path) -> SpawnedDaemon {
    spawn_daemon_with(Command::new(asup_bin()).args(donor_command(dir, dataset)))
}

/// Bob's command to fetch a transfer from these donors into `dir/dest`.
fn swarm_get(dir: &Path, donors: &[&str], transfer_id: &str) -> Command {
    swarm_get_as("bob", dir, donors, transfer_id)
}

fn swarm_get_as(peer: &str, dir: &Path, donors: &[&str], transfer_id: &str) -> Command {
    let mut command = Command::new(asup_bin());
    command
        .args(["--format", "json", "atp", "swarm", "get", "--peer", peer])
        .args(["--auth-token-file", &token_file(dir, peer)])
        .args(["--secret-file", &secret_file(dir)])
        .args(["--transfer-id", transfer_id, "--dest"])
        .arg(dir.join("dest"))
        .arg("--state-dir")
        .arg(dir.join("swarm-state"));
    for donor in donors {
        command.args(["--donor", donor]);
    }
    command
}

/// What each donor did, as the receipt tells it.
fn donor_reports(receipt: &RemoteTransferReceipt) -> &[SwarmDonorReport] {
    match &receipt.evidence_provenance {
        TransferEvidenceProvenance::LiveMultiDonorSwarm { donors, .. } => donors,
        other => panic!("not from a swarm: {other:?}"),
    }
}

/// A copy of a data set with another first line.
fn with_header(dataset: &Path, copy: &str, change: impl FnOnce(&mut Value)) -> PathBuf {
    let bytes = fs::read(dataset).unwrap();
    let end = bytes.iter().position(|byte| *byte == b'\n').unwrap();
    let mut header: Value = serde_json::from_slice(&bytes[..end]).unwrap();
    change(&mut header);
    let copy = dataset.with_file_name(copy);
    fs::write(
        &copy,
        [header.to_string().as_bytes(), &bytes[end..]].concat(),
    )
    .unwrap();
    copy
}

/// A copy of a data set in which every chunk is damaged.
fn with_damaged_chunks(dataset: &Path, copy: &str) -> PathBuf {
    let mut bytes = fs::read(dataset).unwrap();
    let mut at = bytes.iter().position(|byte| *byte == b'\n').unwrap() + 1;
    while at < bytes.len() {
        let length = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
        at += 4 + usize::try_from(length).unwrap();
        bytes[at - 1] ^= 1;
    }
    let copy = dataset.with_file_name(copy);
    fs::write(&copy, bytes).unwrap();
    copy
}

/// What a hostile donor sends.
enum Reply {
    Now(Value),
    After(Duration, Value),
    OneBytePerSecond(Value),
    Never,
    /// It closes the connection.
    Nothing,
}

/// A donor that asks an honest one, and then sends what `behave` makes of the request and the
/// honest answer. Returns its address.
fn hostile_donor<B>(honest: &str, behave: B) -> String
where
    B: Fn(&Value, Value) -> Reply + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let honest = honest.to_owned();
    let behave = Arc::new(behave);
    thread::spawn(move || {
        for mut client in listener.incoming().map_while(Result::ok) {
            let (honest, behave) = (honest.clone(), Arc::clone(&behave));
            thread::spawn(move || -> std::io::Result<()> {
                let frame = read_frame(&mut client)?;
                let envelope: Value = serde_json::from_slice(&frame).unwrap();
                let request = envelope["payload_json"].as_str().unwrap();
                let request: Value = serde_json::from_str(request).unwrap();
                let mut service = TcpStream::connect(honest)?;
                write_frame(&mut service, &frame)?;
                let answer = read_answer(&mut service)?;
                match behave(&request, answer) {
                    Reply::Now(answer) => write_frame(&mut client, answer.to_string().as_bytes()),
                    Reply::After(delay, answer) => {
                        thread::sleep(delay);
                        write_frame(&mut client, answer.to_string().as_bytes())
                    }
                    Reply::OneBytePerSecond(answer) => {
                        let mut frame = Vec::new();
                        let answer = answer.to_string();
                        frame.extend(u32::try_from(answer.len()).unwrap().to_be_bytes());
                        frame.extend(answer.as_bytes());
                        for byte in frame {
                            client.write_all(&[byte])?;
                            thread::sleep(Duration::from_secs(1));
                        }
                        Ok(())
                    }
                    // Until the client gives up.
                    Reply::Never => client.read(&mut [0]).map(drop),
                    Reply::Nothing => Ok(()),
                }
            });
        }
    });
    addr
}

/// The error with which the command ended. Its type has to be `code`.
fn assert_error(out: &Output, code: &str) -> Value {
    let said = String::from_utf8_lossy(&out.stderr);
    let error = said.lines().last().unwrap_or_default();
    let error: Value = serde_json::from_str(error).unwrap_or_default();
    assert!(!out.status.success(), "{code}: {said}");
    assert_eq!(error["type"], code, "{said}");
    error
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
        "--auth-token-file",
        &token_file(dir, "bob"),
        "--transfer-id",
        transfer_id,
        "--dest",
        dir.join("dest").to_str().unwrap(),
        "--state-dir",
        dir.join("state").to_str().unwrap(),
        "--secret-file",
        &secret_file(dir),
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
    let kept = mailbox_send(&relay.listen_addr, &source, tmp.path()).receipt;

    let mallory = RawPeer {
        service: &relay.listen_addr,
        peer: "mallory",
        token: MALLORY_TOKEN,
    };
    let begin = |id: &str| {
        let begun = mallory.begin(id, &[b"x"], b"manifest");
        mallory.put(id, 0, b"x");
        mallory.call(&json!({
            "op": "finalize_intermediary_acceptance",
            "transfer_id": id,
            "ttl_ms": 1,
        }));
        begun
    };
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
    let dataset = sealed(tmp.path(), "piece.bin", b"piece", &[]).dataset;
    let known = load_accounts_file(&accounts).unwrap();

    // 192.0.2.1 is reserved for documentation: the refusal must come before the bind.
    for exposed in ["0.0.0.0:0", "[::]:0", "192.0.2.1:8472"] {
        let relay = ["--data-dir", tmp.path().to_str().unwrap()];
        let donor = ["--dataset", dataset.to_str().unwrap()];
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
        let served = vec![SwarmDataset::open(&dataset).unwrap()];
        let donor = LiveSwarmDonorService::start(address, served, known.clone());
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
                "--auth-token-file",
                &token_file(tmp.path(), "bob"),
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
    let frame = alice.frame(&begin_request(&id, &[b"x"], &manifest));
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
    write_accounts(tmp.path());
    let dataset = sealed(tmp.path(), "piece.bin", b"piece", &[]);
    let donor = spawn_daemon_with(
        Command::new("sh")
            .args(["-c", "ulimit -n 16 && exec \"$0\" \"$@\"", asup_bin()])
            .args(donor_command(tmp.path(), &dataset.dataset)),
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

    let sent = mailbox_send(&proxy.addr, &source, tmp.path()).receipt;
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
    let begun = careless.begin(&id, &chunks, manifest.as_bytes());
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
        alice.begin(&id, &[b"x"], &bytes[..200_000])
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
    let stage = &late["error"]["WrongStage"]["stage"];
    assert_eq!(stage, "recipient_verified_commit", "{late}");
    assert!(bytes_on_disk(&data) < 100_000);

    // Each chunk takes a disk block, however small it is. An ordinary large file still fits.
    let roomy = start_relay(&tmp.path().join("roomy"), &accounts);
    let begin_sized = |number: usize, total_chunks: u32, declared_bytes: u32| {
        let mut request = begin_request(&numbered_transfer(number), &[], b"manifest");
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
        let answer = mallory.begin(&numbered_transfer(number), &[chunk], b"manifest");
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
        if !answered(&begin_request(&id, chunks, b"manifest")) {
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
            let answer = bob.ask("get_transfer_metadata", id);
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

/// `recv` used to rename its file over whatever had the name that the sender had chosen.
#[test]
fn a_received_file_replaces_no_other() {
    let post = Post::open(&[]);
    let sent = |name: &str| {
        post.sent(&post.file(name, name.as_bytes()))
            .receipt
            .transfer_id
    };
    let (first, second) = (sent("a/report.pdf"), sent("b/report.pdf"));
    post.received(&first, "dest");
    let refused = post.recv(&second, "dest").output().unwrap();
    assert_error(&refused, "atp_destination_exists");
    let report = post.path("dest/report.pdf");
    assert_eq!(fs::read(&report).unwrap(), b"a/report.pdf");
    // A link that leads nowhere is not free for use, either.
    #[cfg(unix)]
    {
        let link = post.path("links/report.pdf");
        fs::create_dir(post.path("links")).unwrap();
        std::os::unix::fs::symlink("nowhere", &link).unwrap();
        let refused = post.recv(&second, "links").output().unwrap();
        assert_error(&refused, "atp_destination_exists");
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("nowhere"));
    }
    // The refused mail is still there.
    let mut overwrite = post.recv(&second, "dest");
    let _: RemoteTransferReceipt =
        parse_json_stdout(&overwrite.arg("--overwrite").output().unwrap());
    assert_eq!(fs::read(&report).unwrap(), b"b/report.pdf");

    // Both have all they need when they go on at the same moment.
    let ids = ["c/notes.txt", "d/notes.txt"].map(sent);
    let commands = ids.each_ref().map(|id| {
        let last_chunk = Hold {
            op: "fetch_opaque_chunk",
            skip: 0,
            what: Held::Answer,
        };
        post.gate.run_to(last_chunk, &mut post.recv(id, "shared"))
    });
    for (_, release) in &commands {
        release.send(()).unwrap();
    }
    let outputs = commands.map(|(child, _)| child.wait_with_output().unwrap());
    let kept = fs::read(post.path("shared/notes.txt")).unwrap();
    let (winner, loser) = if outputs[0].status.success() {
        (0, 1)
    } else {
        (1, 0)
    };
    let _: RemoteTransferReceipt = parse_json_stdout(&outputs[winner]);
    assert_error(&outputs[loser], "atp_destination_exists");
    assert_eq!(kept, ["c/notes.txt", "d/notes.txt"][winner].as_bytes());
    post.received(&ids[loser], "elsewhere");
    let published = |dest: &str| files_below(&post.path(dest)).len();
    assert_eq!(["dest", "shared", "elsewhere"].map(published), [1, 1, 1]);
}

/// With `--dest ~` a sender could replace the settings of the recipient's shell.
#[test]
fn names_that_could_do_harm_are_refused() {
    let post = Post::open(&[]);
    let sent = post.sent(&post.file(".zshrc", b"alias ls=rm"));
    let id = sent.receipt.transfer_id;
    let refused = post.recv(&id, "home").output().unwrap();
    assert_error(&refused, "atp_unsafe_filename");
    assert!(!post.path("home/.zshrc").exists());
    let mut wanted = post.recv(&id, "home");
    let _: RemoteTransferReceipt =
        parse_json_stdout(&wanted.arg("--allow-hidden").output().unwrap());
    assert_eq!(files_below(&post.path("home")), [post.path("home/.zshrc")]);

    let source = post.file("plain.txt", b"text");
    for name in ["", "..", "a/b", "a\\b", "a\nb", "\u{1b}[2J"] {
        let refused = post.send(&source).args(["--name", name]).output().unwrap();
        assert_error(&refused, "atp_unsafe_filename");
    }
    let mut renamed = post.send(&source);
    renamed.args(["--name", "better.txt"]);
    let sent: IntermediarySendReport = parse_json_stdout(&renamed.output().unwrap());
    let receipt = post.received(&sent.receipt.transfer_id, "home");
    assert_eq!(receipt.logical_filename, "better.txt");
    assert_eq!(fs::read(post.path("home/better.txt")).unwrap(), b"text");

    // macOS has no such names. They all used to arrive as `payload.bin`.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let name = std::ffi::OsStr::from_bytes(b"caf\xe9.txt");
        let source = post.tmp.path().join(name);
        fs::write(&source, b"text").unwrap();
        let refused = post.send(&source).output().unwrap();
        let error = assert_error(&refused, "atp_unsafe_filename");
        assert!(error.to_string().contains("--name"), "{error}");
        let named = post.send(&source).args(["--name", "café.txt"]).output();
        let _: IntermediarySendReport = parse_json_stdout(&named.unwrap());
    }
}

/// Without `--ttl-ms`, mail used to be deleted a minute after the start of its upload.
#[test]
fn mail_sent_in_the_evening_is_there_in_the_morning() {
    const DAY_MS: u64 = 24 * 60 * 60 * 1000;
    let mut post = Post::open(&[]);
    let source = post.file("letter.txt", b"good morning");
    let out = post.send(&source).output().unwrap();
    let sent: IntermediarySendReport = parse_json_stdout(&out);
    let sent = sent.receipt;
    let expires_at = sent.expires_at_unix_ms;
    assert_eq!(expires_at - sent.accepted_at_unix_ms, 14 * DAY_MS);
    let date = asupersync::time::utc::format_unix_nanos_rfc3339(expires_at * 1_000_000);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains(&date), "{date}: {said}");
    // The connection has no encryption of its own.
    assert_eq!(sent.relay_transport_code, "atp_relay_tcp_plain");

    post.restart_after(Duration::from_secs(12 * 60 * 60));
    post.received(&sent.transfer_id, "dest");
    let letter = post.path("dest/letter.txt");
    assert_eq!(fs::read(letter).unwrap(), b"good morning");
}

/// Everybody on the machine can read the arguments of a process.
#[test]
fn no_secret_is_on_a_command_line() {
    let post = Post::open(&[]);
    let dataset = sealed(post.tmp.path(), "plan.txt", b"plan", &[]);
    let source = post.path("plan.txt");
    let donor = spawn_donor(post.tmp.path(), &dataset.dataset);
    let donor_gate = Gate::start(&donor.listen_addr, None);
    let mut get = swarm_get(post.tmp.path(), &[&donor_gate.addr], &dataset.transfer_id);
    get.args(["--timeout-ms", "20000"]);

    let running = [
        (&post.gate, "put_opaque_chunk", post.send(&source)),
        (&donor_gate, "swarm_fetch_chunk", get),
    ];
    for (gate, op, mut command) in running {
        let hold = Hold {
            op,
            skip: 0,
            what: Held::Request,
        };
        let (child, release) = gate.run_to(hold, &mut command);
        let pid = child.id().to_string();
        let ps = Command::new("ps")
            .args(["-ww", "-o", "args=", "-p", &pid])
            .output()
            .unwrap();
        let line = String::from_utf8_lossy(&ps.stdout);
        assert!(line.contains("--auth-token-file"), "{op}: {line}");
        for secret in [ALICE_TOKEN, BOB_TOKEN, E2E_SECRET] {
            assert!(!line.contains(secret), "{op}: {line}");
        }
        release.send(()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{op}: {out:?}");
    }

    for option in ["--auth-token", "--secret"] {
        let commands = [
            "relay send",
            "relay recv",
            "mailbox send",
            "mailbox recv",
            "swarm seal",
            "swarm get",
        ];
        for command in commands {
            let words: Vec<&str> = command.split(' ').collect();
            let out = run_cli(&[&["atp"], &*words, &[option, "x"]].concat());
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{command} {option}");
            let expected = format!("unexpected argument '{option}'");
            assert!(said.contains(&expected), "{command} {option}: {said}");
        }
    }
}

/// Without more options the token comes from the environment and the state goes to `~/.atp`.
#[test]
fn the_environment_names_the_token_and_the_home_directory() {
    let post = Post::open(&[]);
    let home = post.path("home");
    let secret = secret_file(post.tmp.path());
    let mailbox = |args: &[&str], token: &str| {
        let mut command = Command::new(asup_bin());
        command
            .args(["--format", "json", "atp", "mailbox"])
            .args(args)
            .args(["--service", &post.gate.addr, "--secret-file", &secret])
            .env("ASUPERSYNC_ATP_AUTH_TOKEN", token)
            .env("HOME", &home)
            .current_dir(post.tmp.path());
        command
    };
    post.file("plan.txt", b"plan");
    let send = |token: &str| {
        let args = ["send", "--peer", "alice", "--recipient", "bob"];
        let mut command = mailbox(&args, token);
        command.args(["--source", "plan.txt"]);
        command
    };
    assert_error(&send("").output().unwrap(), "atp_unauthenticated");
    assert_error(&send(BOB_TOKEN).output().unwrap(), "atp_unauthorized");
    // The file goes first.
    let mut first_run = send(BOB_TOKEN);
    first_run.args(["--auth-token-file", &token_file(post.tmp.path(), "alice")]);
    post.gate
        .kill_at("put_opaque_chunk", 0, Held::Answer, &mut first_run);
    assert!(!files_below(&home.join(".atp/outgoing")).is_empty());
    let sent: IntermediarySendReport = parse_json_stdout(&send(ALICE_TOKEN).output().unwrap());
    assert_eq!([sent.chunks_already_stored, sent.chunks_sent], [1, 0]);

    let id = sent.receipt.transfer_id;
    let args = [
        "recv",
        "--peer",
        "bob",
        "--transfer-id",
        &id,
        "--dest",
        "dest",
    ];
    let received = mailbox(&args, BOB_TOKEN).output().unwrap();
    let _: RemoteTransferReceipt = parse_json_stdout(&received);
    assert_eq!(fs::read(post.path("dest/plan.txt")).unwrap(), b"plan");
    let incoming = home.join(".atp/incoming");
    let from_mail = files_below(&incoming).len();
    assert!(from_mail > 0);

    let dataset = sealed(post.tmp.path(), "film.mkv", b"film", &[]);
    let donor = spawn_donor(post.tmp.path(), &dataset.dataset);
    let mut get = Command::new(asup_bin());
    get.args(["--format", "json", "atp", "swarm", "get", "--peer", "bob"])
        .args(["--secret-file", &secret, "--dest", "dest"])
        .args(["--transfer-id", &dataset.transfer_id])
        .args(["--donor", &donor.listen_addr])
        .env("ASUPERSYNC_ATP_AUTH_TOKEN", BOB_TOKEN)
        .env("HOME", &home)
        .current_dir(post.tmp.path());
    let _: RemoteTransferReceipt = parse_json_stdout(&get.output().unwrap());
    assert_eq!(fs::read(post.path("dest/film.mkv")).unwrap(), b"film");
    assert!(files_below(&incoming).len() > from_mail);
    assert!(!post.path("~").exists());
}

/// The key is one fast hash of the secret, and the operator of the relay has the sealed manifest
/// to try guesses on.
#[test]
fn weak_or_public_secrets_are_refused() {
    let post = Post::open(&[]);
    let source = post.file("plan.txt", b"plan");
    let id = post.sent(&source).receipt.transfer_id;
    let secret = post.path("e2e.secret");
    for weak in ["", "\n", "summer2026", &"x".repeat(31)] {
        write_private(&secret, weak);
        let dataset = post.path("plan.dataset");
        let seal = seal_command(post.tmp.path(), &source, &dataset);
        for mut command in [post.send(&source), post.recv(&id, "dest"), seal] {
            assert_error(&command.output().unwrap(), "atp_weak_secret");
        }
        assert!(!dataset.exists());
    }
    write_private(&secret, E2E_SECRET);
    write_private(&post.path("alice.token"), "\n");
    let refused = post.send(&source).output().unwrap();
    assert_error(&refused, "atp_invalid_argument");
    write_private(&post.path("alice.token"), ALICE_TOKEN);
    #[cfg(unix)]
    for file in ["e2e.secret", "alice.token"] {
        use std::os::unix::fs::PermissionsExt as _;
        let set_mode = |mode: u32| {
            fs::set_permissions(post.path(file), fs::Permissions::from_mode(mode)).unwrap();
        };
        set_mode(0o644);
        let refused = post.send(&source).output().unwrap();
        let error = assert_error(&refused, "atp_invalid_argument");
        assert!(error.to_string().contains("chmod 600"), "{error}");
        set_mode(0o600);
    }
    post.received(&id, "dest");
}

/// One command makes everything that the other commands and the services ask for.
#[test]
fn keygen_creates_what_the_commands_accept() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let accounts = dir.join("accounts.json");
    let accounts_arg = accounts.to_str().unwrap();
    let keygen = |args: &[&str]| run_cli(&[&["--format", "json", "atp", "keygen"], args].concat());
    let secret = secret_file(dir);
    let account = |peer: &str, file: &str| {
        let args = ["--peer", peer, "--accounts", accounts_arg];
        keygen(&[&args, ["--auth-token-file", file].as_slice()].concat())
    };
    for created in [
        keygen(&["--secret-file", &secret]),
        account("alice", &token_file(dir, "alice")),
        account("bob", &token_file(dir, "bob")),
    ] {
        assert!(created.status.success(), "{created:?}");
    }
    let mut created = files_below(dir);
    created.sort();
    let expected = ["accounts.json", "alice.token", "bob.token", "e2e.secret"];
    assert_eq!(created, expected.map(|name| dir.join(name)));
    let keys: BTreeSet<Vec<u8>> = expected[1..]
        .iter()
        .map(|name| hex::decode(fs::read_to_string(dir.join(name)).unwrap().trim()).unwrap())
        .collect();
    assert_eq!(keys.len(), 3);
    assert!(keys.iter().all(|key| key.len() == 32));
    #[cfg(unix)]
    for file in &created {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{}", file.display());
    }

    // Neither a key nor an account is replaced.
    let before = collect_all_bytes_in_dir(dir);
    let other = token_file(dir, "other");
    assert_error(
        &keygen(&["--secret-file", &secret]),
        "atp_destination_exists",
    );
    let refused = account("carol", &token_file(dir, "bob"));
    assert_error(&refused, "atp_destination_exists");
    assert_error(&account("bob", &other), "atp_invalid_argument");
    assert_eq!(collect_all_bytes_in_dir(dir), before);

    let relay = start_relay(&dir.join("relay"), &accounts);
    let source = dir.join("plan.txt");
    fs::write(&source, b"plan").unwrap();
    let sent = mailbox_send(&relay.listen_addr, &source, dir).receipt;
    let dest = dir.join("dest");
    let received = recv_command(&relay.listen_addr, &sent.transfer_id, &dest, dir).output();
    let _: RemoteTransferReceipt = parse_json_stdout(&received.unwrap());
    assert_eq!(fs::read(dest.join("plan.txt")).unwrap(), b"plan");
}

/// The relay got each chunk once, and each with random bytes of its own: the key and the nonce of
/// a chunk come from them.
fn assert_no_nonce_was_used_twice(requests: &[Value]) {
    let mut sealed = BTreeMap::new();
    let mut random = BTreeSet::new();
    for request in requests {
        let id = request["transfer_id"].as_str().unwrap();
        let index = request["chunk_index"].as_u64().unwrap();
        let first = sealed.insert((id, index), &request["sealed_chunk_hex"]);
        assert_eq!(first, None, "chunk {index} of {id} was sent twice");
        let packet = hex::decode(request["sealed_chunk_hex"].as_str().unwrap()).unwrap();
        assert_eq!(packet[..4], *b"AT1S", "chunk {index} of {id}");
        assert!(
            random.insert(packet[6..38].to_vec()),
            "chunk {index} of {id}"
        );
    }
}

/// An interrupted send used to be lost, together with the ID that could have cancelled it.
#[test]
fn a_killed_send_continues() {
    let post = Post::open(&[]);
    let content = random_looking_bytes(40_000); // five chunks
    let source = post.file("film.mkv", &content);
    // The relay never heard of the first try. It knows the second, but the sender does not know
    // that; the same goes for the second chunk of the third.
    let begin = "begin_intermediary_transfer";
    for (op, skip, what) in [
        (begin, 0, Held::Request),
        (begin, 0, Held::Answer),
        ("put_opaque_chunk", 1, Held::Answer),
    ] {
        post.gate.kill_at(op, skip, what, &mut post.send(&source));
    }
    let begun = post.gate.take(begin);
    assert_eq!(begun.len(), 1);
    #[cfg(unix)]
    for file in files_below(&post.path("alice-state")) {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600, "{}", file.display());
        assert_eq!(mode(file.parent().unwrap()), 0o700);
    }

    let mut last_run = post.send(&source);
    last_run.args(["--chunk-size", "1000"]); // too late to change it
    let sent: IntermediarySendReport = parse_json_stdout(&last_run.output().unwrap());
    let id = sent.receipt.transfer_id;
    assert_eq!(id, begun[0]["transfer_id"].as_str().unwrap());
    assert_eq!([sent.chunks_already_stored, sent.chunks_sent], [2, 3]);
    assert_eq!(sent.earlier_transfer, None);
    assert_no_nonce_was_used_twice(&post.gate.take("put_opaque_chunk"));
    post.received(&id, "dest");
    assert_eq!(fs::read(post.path("dest/film.mkv")).unwrap(), content);

    // After a printed receipt the same command sends a new mail.
    let again = post.sent(&source);
    assert_ne!(again.receipt.transfer_id, id);
    assert_eq!(again.earlier_transfer, None);
    assert_eq!(files_below(&post.path("alice-state")), [] as [PathBuf; 0]);
}

/// A chunk of the killed run is still on its way when the next run sends the same one, sealed anew.
/// The relay refuses the second one, as a stored chunk never changes, and the sender goes on.
#[test]
fn a_late_chunk_of_a_killed_send_does_not_stop_the_next_one() {
    let post = Post::open(&[]);
    let content = random_looking_bytes(40_000); // five chunks
    let source = post.file("film.mkv", &content);
    let put = "put_opaque_chunk";
    let second_chunk = |skip| Hold {
        op: put,
        skip,
        what: Held::Request,
    };
    let (mut first, late) = post.gate.run_to(second_chunk(1), &mut post.send(&source));
    first.kill().unwrap();
    first.wait().unwrap();
    // The next run asks what the relay has, which is the first chunk, and begins with the second.
    let (second, go_on) = post.gate.run_to(second_chunk(0), &mut post.send(&source));
    late.send(()).unwrap();
    let stored = || post.list("mailbox", "alice", &["--sent"])[0].stored_chunks;
    let deadline = Instant::now() + Duration::from_secs(20);
    while stored() < 2 {
        assert!(Instant::now() < deadline, "the late chunk was not stored");
        thread::sleep(Duration::from_millis(20));
    }
    go_on.send(()).unwrap();
    let sent: IntermediarySendReport = parse_json_stdout(&second.wait_with_output().unwrap());
    assert_eq!([sent.chunks_already_stored, sent.chunks_sent], [1, 4]);

    let seconds: BTreeSet<_> = post
        .gate
        .take(put)
        .iter()
        .filter(|request| request["chunk_index"] == 1)
        .map(|request| request["sealed_chunk_hex"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(seconds.len(), 2, "both runs sealed the same packet");
    post.received(&sent.receipt.transfer_id, "dest");
    assert_eq!(fs::read(post.path("dest/film.mkv")).unwrap(), content);
}

#[test]
fn an_unfinished_send_of_something_else_is_cancelled_and_not_continued() {
    for change in ["content", "secret"] {
        let post = Post::open(&[]);
        let mut content = random_looking_bytes(40_000);
        let source = post.file("film.mkv", &content);
        let mut first_run = post.send(&source);
        post.gate
            .kill_at("put_opaque_chunk", 1, Held::Answer, &mut first_run);
        if change == "content" {
            content[0] ^= 1; // in a chunk that the relay has
            fs::write(&source, &content).unwrap();
        } else {
            write_private(&post.path("e2e.secret"), &E2E_SECRET.to_uppercase());
        }
        let out = post.send(&source).output().unwrap();
        let sent: IntermediarySendReport = parse_json_stdout(&out);
        let id = sent.receipt.transfer_id;
        let old = sent.earlier_transfer.expect("the first run");
        assert_eq!(old.stage, Some(RemoteTransferStage::Cancelled), "{change}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains(&old.transfer_id), "{change}: {said}");
        assert_eq!(sent.chunks_sent, 5, "{change}");
        assert_no_nonce_was_used_twice(&post.gate.take("put_opaque_chunk"));
        let expected = BTreeMap::from([
            (old.transfer_id, RemoteTransferStage::Cancelled),
            (id.clone(), RemoteTransferStage::IntermediaryAccepted),
        ]);
        assert_eq!(post.stages(), expected, "{change}");
        post.received(&id, "dest");
        let received = fs::read(post.path("dest/film.mkv")).unwrap();
        assert!(received == content, "{change}");
    }
}

/// The sender dies after the relay has accepted the mail and before the receipt is printed.
#[test]
fn an_accepted_mail_is_neither_sent_twice_nor_lost() {
    let mut post = Post::open(&[]);
    let kill_after_acceptance = |post: &Post, source: &Path| -> String {
        let finalize = "finalize_intermediary_acceptance";
        post.gate
            .kill_at(finalize, 0, Held::Answer, &mut post.send(source));
        let begun = post.gate.take("begin_intermediary_transfer");
        let last = begun.last().unwrap();
        last["transfer_id"].as_str().unwrap().to_owned()
    };

    // Unchanged and waiting: the same receipt.
    let source = post.file("one/letter.txt", b"one");
    let id = kill_after_acceptance(&post, &source);
    let waiting = post.list("mailbox", "bob", &[]);
    let sent = post.sent(&source);
    assert_eq!(sent.receipt.transfer_id, id);
    assert_eq!(sent.chunks_sent, 0);
    assert_eq!(waiting[0].acceptance_id, Some(sent.receipt.acceptance_id));
    assert_eq!(post.list("mailbox", "bob", &[]), waiting);

    // Unchanged and fetched: nothing to send, and the receipt says so.
    let source = post.file("two/letter.txt", b"two");
    let id = kill_after_acceptance(&post, &source);
    post.received(&id, "two/dest");
    let sent = post.sent(&source).receipt;
    assert_eq!(sent.transfer_id, id);
    assert_eq!(sent.stage, RemoteTransferStage::RecipientVerifiedCommit);
    assert!(sent.delivered_to_recipient && sent.verified_commit);
    assert_eq!(post.stages().len(), 2);

    // Accepted, but nobody reads the output with the receipt.
    let source = post.file("deaf/letter.txt", b"deaf");
    let mut unheard = post.send(&source);
    unheard.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = unheard.spawn().unwrap();
    drop(child.stdout.take());
    assert_error(&child.wait_with_output().unwrap(), "output_error");
    assert_eq!(post.sent(&source).chunks_sent, 0);
    assert_eq!(post.stages().len(), 3);

    // Changed: the old mail is Bob's, whether he has fetched it or not.
    for (dir, stage) in [
        ("three", RemoteTransferStage::IntermediaryAccepted),
        ("four", RemoteTransferStage::RecipientVerifiedCommit),
    ] {
        let source = post.file(&format!("{dir}/letter.txt"), b"old");
        let old = kill_after_acceptance(&post, &source);
        let dest = |name: &str| format!("{dir}/{name}");
        if stage == RemoteTransferStage::RecipientVerifiedCommit {
            post.received(&old, &dest("old"));
        }
        fs::write(&source, b"new").unwrap();
        let sent = post.sent(&source);
        let earlier = sent.earlier_transfer.expect(dir);
        assert_eq!(
            (earlier.transfer_id, earlier.stage),
            (old.clone(), Some(stage))
        );
        post.received(&old, &dest("old"));
        post.received(&sent.receipt.transfer_id, &dest("new"));
        for content in ["old", "new"] {
            let letter = post.path(&format!("{dir}/{content}/letter.txt"));
            assert_eq!(fs::read(letter).unwrap(), content.as_bytes(), "{dir}");
        }
    }

    // Unchanged and fetched, but the relay has forgotten it, and Bob has moved his file away.
    let source = post.file("five/letter.txt", b"five");
    let old = kill_after_acceptance(&post, &source);
    post.received(&old, "five/dest");
    fs::rename(post.path("five/dest"), post.path("five/moved")).unwrap();
    post.restart_after(Duration::from_secs(25 * 60 * 60));
    let out = post.send(&source).output().unwrap();
    let sent: IntermediarySendReport = parse_json_stdout(&out);
    let id = sent.receipt.transfer_id;
    assert_ne!(id, old);
    let earlier = sent.earlier_transfer.unwrap();
    assert_eq!((earlier.stage, earlier.possibly_delivered), (None, true));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("may have been delivered"), "{said}");
    post.received(&id, "five/dest");
    assert_eq!(
        fs::read(post.path("five/dest/letter.txt")).unwrap(),
        b"five"
    );
}

/// The killed run's request to accept the mail is still on its way when the next run cancels.
#[test]
fn a_late_acceptance_beats_the_cancellation_of_the_upload() {
    let post = Post::open(&[]);
    let source = post.file("letter.txt", b"old");
    let hold = |op: &'static str| Hold {
        op,
        skip: 0,
        what: Held::Request,
    };
    let finalize = hold("finalize_intermediary_acceptance");
    let (mut first, accept) = post.gate.run_to(finalize, &mut post.send(&source));
    first.kill().unwrap();
    first.wait().unwrap();
    fs::write(&source, b"new").unwrap();
    let cancel = hold("cancel_transfer");
    let (second, go_on) = post.gate.run_to(cancel, &mut post.send(&source));
    accept.send(()).unwrap();
    let accepted = || post.list("mailbox", "bob", &[]).len() == 1;
    let deadline = Instant::now() + Duration::from_secs(20);
    while !accepted() {
        assert!(Instant::now() < deadline, "the old mail was not accepted");
        thread::sleep(Duration::from_millis(20));
    }
    go_on.send(()).unwrap();
    let sent: IntermediarySendReport = parse_json_stdout(&second.wait_with_output().unwrap());
    let old = sent.earlier_transfer.unwrap();
    assert_eq!(old.stage, Some(RemoteTransferStage::IntermediaryAccepted));
    post.received(&old.transfer_id, "old");
    post.received(&sent.receipt.transfer_id, "new");
    for content in ["old", "new"] {
        let letter = post.path(content).join("letter.txt");
        assert_eq!(fs::read(letter).unwrap(), content.as_bytes());
    }
}

#[test]
fn only_one_send_of_a_file_runs_at_a_time() {
    let post = Post::open(&[]);
    let source = post.file("letter.txt", b"first");
    let hold = Hold {
        op: "put_opaque_chunk",
        skip: 0,
        what: Held::Request,
    };
    let (first, release) = post.gate.run_to(hold, &mut post.send(&source));
    fs::write(&source, b"second").unwrap();
    let second = post.send(&source).output().unwrap();
    assert_error(&second, "atp_transfer_in_progress");
    post.sent(&post.file("elsewhere/letter.txt", b"another file"));
    release.send(()).unwrap();
    let first: IntermediarySendReport = parse_json_stdout(&first.wait_with_output().unwrap());
    post.received(&first.receipt.transfer_id, "dest");
    assert_eq!(fs::read(post.path("dest/letter.txt")).unwrap(), b"first");
}

/// What stopped the first run is over: no room, a day without a second run, another mode.
#[test]
fn a_failed_send_is_no_obstacle_later() {
    let post = Post::open(&["--max-sender-active", "1"]);
    let taken = post
        .sent(&post.file("other.txt", b"other"))
        .receipt
        .transfer_id;
    let source = post.file("letter.txt", b"first");
    let refused = post.send(&source).output().unwrap();
    let error = assert_error(&refused, "atp_quota_exceeded");
    let id = error["context"]["transfer_id"].as_str().unwrap();
    assert!(id.starts_with("atp-xfer-"), "{error}");
    alice_at(&post.relay).ask("cancel_transfer", &taken);
    fs::write(&source, b"second").unwrap();
    let sent = post.sent(&source).receipt.transfer_id;
    post.received(&sent, "dest");
    assert_eq!(fs::read(post.path("dest/letter.txt")).unwrap(), b"second");

    // A relay that does not answer. The error used to be "Resource temporarily unavailable".
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = silent.local_addr().unwrap().to_string();
    let mut status = Command::new(asup_bin());
    status
        .args(["--format", "json", "atp", "mailbox", "status"])
        .args(["--service", &address, "--peer", "alice"])
        .args(["--auth-token-file", &token_file(post.tmp.path(), "alice")])
        .args(["--timeout-ms", "100"]);
    let error = assert_error(&status.output().unwrap(), "atp_remote_io_error");
    assert!(error["title"].as_str().unwrap().contains("timed out"));

    let mut post = Post::open(&[]);
    let source = post.file("film.mkv", &random_looking_bytes(40_000));
    let mut first_run = post.send(&source);
    post.gate
        .kill_at("put_opaque_chunk", 1, Held::Answer, &mut first_run);
    post.restart_after(Duration::from_secs(25 * 60 * 60));
    let sent = post.sent(&source);
    let old = sent.earlier_transfer.unwrap();
    assert_eq!(old.stage, Some(RemoteTransferStage::Expired));
    assert_ne!(old.transfer_id, sent.receipt.transfer_id);
    post.received(&sent.receipt.transfer_id, "dest");

    let mut relayed = Command::new(asup_bin());
    let as_mail = post.send(&source);
    relayed.args(as_mail.get_args().map(|arg| {
        if arg == "mailbox" {
            "relay".as_ref()
        } else {
            arg
        }
    }));
    post.gate
        .kill_at("put_opaque_chunk", 1, Held::Answer, &mut relayed);
    let mailed = post.sent(&source);
    assert_eq!(mailed.earlier_transfer, None);
    let listed = post.list("mailbox", "bob", &[]);
    let id = mailed.receipt.transfer_id;
    assert!(listed.iter().any(|transfer| transfer.transfer_id == id));
    let relayed: IntermediarySendReport = parse_json_stdout(&relayed.output().unwrap());
    let listed = post.list("relay", "bob", &[]);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].transfer_id, relayed.receipt.transfer_id);
}

/// A sender that cancels an unfinished upload must not cancel mail.
#[test]
fn an_upload_is_cancelled_only_while_it_is_one() {
    let post = Post::open(&[]);
    let (alice, bob) = (alice_at(&post.relay), bob_at(&post.relay));
    let cancel_upload = |id: &str| {
        alice.call(&json!({
            "op": "cancel_transfer",
            "transfer_id": id,
            "only_while_uploading": true,
        }))
    };
    let id = numbered_transfer(1);
    alice.deposit(&id, &[b"x"]);
    let refused = cancel_upload(&id);
    let stage = &refused["error"]["WrongStage"]["stage"];
    assert_eq!(stage, "intermediary_accepted", "{refused}");
    assert_eq!(bob.fetch(&id, 0)["sealed_chunk_hex"], hex::encode("x"));
    let id = numbered_transfer(2);
    alice.reserve(&id, &[b"x"]);
    let cancelled = cancel_upload(&id);
    assert_eq!(cancelled["status"], "cancelled", "{cancelled}");
}

/// A second `recv` used to report success for another directory and write nothing there.
#[test]
fn a_repeated_recv_makes_sure_of_the_file() {
    let mut post = Post::open(&[]);
    let id = post
        .sent(&post.file("letter.txt", b"text"))
        .receipt
        .transfer_id;
    let first = post.received(&id, "one");
    // The relay is not needed any more.
    post.relay.kill_and_wait();
    assert_eq!(post.received(&id, "one"), first);
    let copy = post.received(&id, "two");
    let [one, two] = ["one", "two"].map(|dest| post.path(dest).join("letter.txt"));
    assert_eq!(Path::new(&copy.destination_path), two);
    assert_eq!(fs::read(&two).unwrap(), b"text");

    // The first file is the only one that Bob's state names.
    fs::rename(&one, post.path("moved.txt")).unwrap();
    for dest in ["one", "three"] {
        let refused = post.recv(&id, dest).output().unwrap();
        let error = assert_error(&refused, "atp_delivered_file_missing").to_string();
        assert!(error.contains(one.to_str().unwrap()), "{error}");
    }
}

/// `recv` dies around its acknowledgement. The same command always ends with the file.
#[test]
fn a_recv_killed_at_the_acknowledgement_ends_well() {
    let post = Post::open(&[]);
    for (what, then) in [
        (Held::Answer, "nothing"),
        (Held::Request, "nothing"),
        (Held::Request, "the file is deleted"),
        (Held::Request, "the sender cancels"),
    ] {
        let id = post
            .sent(&post.file("letter.txt", b"text"))
            .receipt
            .transfer_id;
        let mut recv = post.recv(&id, "dest");
        post.gate.kill_at("ack_verified_commit", 0, what, &mut recv);
        let letter = post.path("dest/letter.txt");
        assert_eq!(fs::read(&letter).unwrap(), b"text", "{then}");
        if then == "the file is deleted" {
            fs::remove_file(&letter).unwrap();
        } else if then == "the sender cancels" {
            let cancelled = alice_at(&post.relay).ask("cancel_transfer", &id);
            assert_eq!(cancelled["status"], "cancelled", "{cancelled}");
        }
        post.received(&id, "dest");
        assert_eq!(files_below(&post.path("dest")), [letter.clone()], "{then}");
        assert_eq!(fs::read(&letter).unwrap(), b"text", "{then}");
        let staged = post.path("bob-state").join(&id).join("chunks");
        assert!(!staged.exists(), "{then}");
        fs::remove_file(&letter).unwrap();
    }
}

/// The relay says who sent a transfer, but only the sender could seal it.
#[test]
fn a_relay_cannot_lie_about_the_sender() {
    let post = Post::open(&[]);
    let id = post
        .sent(&post.file("letter.txt", b"text"))
        .receipt
        .transfer_id;
    let liar = Gate::start(
        &post.relay.listen_addr,
        Some(|answer| answer.replace(r#""sender_peer":"alice""#, r#""sender_peer":"carol""#)),
    );
    let mut recv = recv_command(&liar.addr, &id, &post.path("dest"), post.tmp.path());
    let error = assert_error(&recv.output().unwrap(), "atp_integrity_failed").to_string();
    assert!(
        error.contains("alice") && error.contains("carol"),
        "{error}"
    );
    assert!(!post.path("dest").exists());
    assert_eq!(post.received(&id, "dest").sender_peer, "alice");
}

#[test]
fn staged_chunks_are_private_checked_again_and_not_left_behind() {
    let post = Post::open(&[]);
    let content = random_looking_bytes(40_000); // five chunks
    let stop_after_three = |id: &str| {
        let mut recv = post.recv(id, "dest");
        post.gate
            .kill_at("fetch_opaque_chunk", 3, Held::Request, &mut recv);
        let mut staged = files_below(&post.path("bob-state").join(id).join("chunks"));
        staged.sort();
        assert_eq!(staged.len(), 3);
        staged
    };
    let id = post
        .sent(&post.file("film.mkv", &content))
        .receipt
        .transfer_id;
    let staged = stop_after_three(&id);
    #[cfg(unix)]
    for file in files_below(&post.path("bob-state")) {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600, "{}", file.display());
        for dir in file.ancestors().skip(1) {
            if dir.starts_with(post.path("bob-state")) {
                assert_eq!(mode(dir), 0o700, "{}", dir.display());
            }
        }
    }
    let mut damaged = fs::read(&staged[1]).unwrap();
    damaged[0] ^= 1;
    fs::write(&staged[1], damaged).unwrap();
    assert_eq!(post.received(&id, "dest").resumed_chunks, 2);
    assert!(fs::read(post.path("dest/film.mkv")).unwrap() == content);

    let id = post
        .sent(&post.file("other.mkv", &content))
        .receipt
        .transfer_id;
    let staged = stop_after_three(&id);
    alice_at(&post.relay).ask("cancel_transfer", &id);
    let refused = post.recv(&id, "dest").output().unwrap();
    assert_error(&refused, "atp_transfer_cancelled");
    assert!(staged.iter().all(|file| !file.exists()));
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
    let begun = alice.begin(&large, &chunks, &content[..chunks.len() * 134]);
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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
        "--mode",
        "mailbox",
    ]);
    assert_error(&neg_unsupported, "atp_unsupported_combination");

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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
        "--mode",
        "relay",
        "--allow-plaintext",
    ]);
    assert_error(&neg_plaintext, "atp_downgrade_denied");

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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
        "--recipient",
        "bob",
        "--state-dir",
        tmp.path().join("alice_state").to_str().unwrap(),
        "--source",
        source_file.to_str().unwrap(),
        "--secret-file",
        &secret_file(tmp.path()),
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
        "--auth-token-file",
        &token_file(tmp.path(), "mallory"),
        "--transfer-id",
        &relay_accept.transfer_id,
        "--dest",
        mallory_dest.to_str().unwrap(),
        "--state-dir",
        mallory_state.to_str().unwrap(),
        "--secret-file",
        &secret_file(tmp.path()),
    ]);
    assert_error(&mallory_attempt, "atp_unauthorized");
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
        "--auth-token-file",
        &token_file(tmp.path(), "bob"),
        "--transfer-id",
        &relay_accept.transfer_id,
        "--dest",
        bob_relay_dest.to_str().unwrap(),
        "--state-dir",
        bob_relay_state.to_str().unwrap(),
        "--secret-file",
        &secret_file(tmp.path()),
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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
        "--recipient",
        "bob",
        "--state-dir",
        tmp.path().join("alice_state").to_str().unwrap(),
        "--source",
        mbx_src.to_str().unwrap(),
        "--secret-file",
        &secret_file(tmp.path()),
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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
        "--recipient",
        "bob",
        "--state-dir",
        tmp.path().join("alice_state").to_str().unwrap(),
        "--source",
        mbx_src.to_str().unwrap(),
        "--secret-file",
        &secret_file(tmp.path()),
        "--chunk-size",
        "4096",
        "--ttl-ms",
        "60000",
    ]);
    assert_error(&quota_fail, "atp_quota_exceeded");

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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
        "--recipient",
        "bob",
        "--state-dir",
        tmp.path().join("alice_state").to_str().unwrap(),
        "--source",
        small_src.to_str().unwrap(),
        "--secret-file",
        &secret_file(tmp.path()),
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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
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
        "--auth-token-file",
        &token_file(tmp.path(), "bob"),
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
        "--auth-token-file",
        &token_file(tmp.path(), "bob"),
        "--transfer-id",
        &mbx_accept.transfer_id,
        "--dest",
        bob_mbx_dest.to_str().unwrap(),
        "--state-dir",
        bob_mbx_state.to_str().unwrap(),
        "--secret-file",
        &secret_file(tmp.path()),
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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
        "--transfer-id",
        &mbx_accept.transfer_id,
    ]);
    assert_error(&post_commit_cancel, "atp_wrong_stage");
}

/// Nobody could make the file that a donor needs, and a transfer ended after 128 requests, which
/// is 1 MiB.
#[test]
fn a_large_file_comes_from_three_donors_by_commands_alone() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write_accounts(dir);
    let content = random_looking_bytes(5 * 1024 * 1024);
    let dataset = sealed(dir, "film.mkv", &content, &[]);
    assert_eq!(dataset.total_chunks, 640);
    assert_eq!(dataset.recipient_peer, "bob");
    let days = (dataset.expires_at_unix_ms - now_ms()) / (60 * 60 * 1000);
    assert!((14 * 24 - 1..14 * 24).contains(&days), "{days} hours");
    let donors: Vec<_> = (0..3).map(|_| spawn_donor(dir, &dataset.dataset)).collect();
    let served = json!({
        "transfer_id": dataset.transfer_id,
        "recipient_peer": "bob",
        "expires_at": dataset.expires_at,
    });
    assert_eq!(donors[0].ready["transfers"], json!([served]));

    let addrs: Vec<_> = donors.iter().map(|d| d.listen_addr.as_str()).collect();
    let mut get = swarm_get(dir, &addrs, &dataset.transfer_id);
    get.args(["--timeout-ms", "20000"]);
    let receipt: RemoteTransferReceipt = parse_json_stdout(&get.output().unwrap());
    assert!(fs::read(dir.join("dest/film.mkv")).unwrap() == content);
    assert_eq!(receipt.total_chunk_attempts, 640);
    let reports = donor_reports(&receipt);
    assert_eq!(reports.iter().map(|d| d.chunks).sum::<u32>(), 640);
    assert_eq!(
        reports.iter().map(|d| d.bytes).sum::<u64>(),
        receipt.verified_bytes
    );
    for (report, addr) in reports.iter().zip(&addrs) {
        assert_eq!(report.addr, *addr);
        assert!(report.chunks > 0 && report.failures == 0, "{report:?}");
    }
}

/// The first donor used to decide about the manifest and the number of chunks, and the time limit
/// was for each read. One bad donor was enough to stop or delay a transfer.
#[test]
fn bad_donors_do_not_stop_a_transfer_and_are_named() {
    fn with_count(answer: &Value, count: u64) -> Reply {
        let mut answer = answer.clone();
        if answer["status"] == "swarm_described" {
            answer["total_chunks"] = json!(count);
        }
        Reply::Now(answer)
    }
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write_accounts(dir);
    let content = random_looking_bytes(5 * 1024 * 1024);
    let dataset = sealed(dir, "film.mkv", &content, &["--chunk-size", "65536"]);
    assert_eq!(dataset.total_chunks, 80);
    let forged = with_header(&dataset.dataset, "forged", |header| {
        let manifest = header["sealed_manifest_hex"].as_str().unwrap();
        let mut manifest = hex::decode(manifest).unwrap();
        *manifest.last_mut().unwrap() ^= 1;
        header["sealed_manifest_hex"] = json!(hex::encode(manifest));
    });
    let expired = with_header(&dataset.dataset, "expired", |header| {
        header["expires_at_unix_ms"] = json!(1);
    });
    let forged = spawn_donor(dir, &forged);
    let expired = spawn_donor(dir, &expired);
    let honest = spawn_donor(dir, &dataset.dataset);
    let honest = honest.listen_addr.as_str();
    // The right one takes its time, so that the dripping one is asked for a chunk before it.
    let steady = hostile_donor(honest, |_, answer| {
        Reply::After(Duration::from_millis(50), answer)
    });
    let dripping = hostile_donor(honest, |_, answer| {
        if answer["status"] == "swarm_chunk" {
            Reply::OneBytePerSecond(answer)
        } else {
            Reply::Now(answer)
        }
    });
    let donors = [
        (&forged.listen_addr, "integrity verification failed", true),
        (&expired.listen_addr, "expired", true),
        (
            &hostile_donor(honest, |_, answer| with_count(&answer, 0)),
            "chunks, not 0",
            true,
        ),
        (
            &hostile_donor(honest, |_, answer| with_count(&answer, 1)),
            "chunks, not 1",
            true,
        ),
        (
            &hostile_donor(honest, |_, answer| with_count(&answer, 81)),
            "chunks, not 81",
            true,
        ),
        (&dripping, "timed out", false),
        (
            &hostile_donor(honest, |_, _| Reply::Never),
            "timed out",
            false,
        ),
    ];
    let mut addrs: Vec<&str> = donors.iter().map(|(addr, ..)| addr.as_str()).collect();
    addrs.push(&steady);

    let began = Instant::now();
    let get = swarm_get(dir, &addrs, &dataset.transfer_id).output();
    let took = began.elapsed();
    let receipt: RemoteTransferReceipt = parse_json_stdout(&get.unwrap());
    assert!(fs::read(dir.join("dest/film.mkv")).unwrap() == content);
    let reports = donor_reports(&receipt);
    for ((addr, reason, excluded), report) in donors.iter().zip(reports) {
        assert_eq!(report.addr, **addr);
        let failure = report.last_failure.as_deref().unwrap_or_default();
        assert!(failure.contains(reason), "{reason}: {report:?}");
        let expected = (0, 1, *excluded);
        assert_eq!(
            (report.chunks, report.failures, report.excluded),
            expected,
            "{reason}"
        );
    }
    assert_eq!((reports[7].chunks, reports[7].failures), (80, 0));
    assert!(took < Duration::from_secs(30), "{took:?}");
}

#[test]
fn a_donor_killed_in_the_middle_does_not_stop_a_transfer() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write_accounts(dir);
    let content = random_looking_bytes(160 * 8192);
    let dataset = sealed(dir, "film.mkv", &content, &[]);
    let mut dying = spawn_donor(dir, &dataset.dataset);
    let other = spawn_donor(dir, &dataset.dataset);
    let gate = Gate::start(&dying.listen_addr, None);
    let hold = Hold {
        op: "swarm_fetch_chunk",
        skip: 20,
        what: Held::Request,
    };
    let donors = [&*gate.addr, &other.listen_addr];
    let mut get = swarm_get(dir, &donors, &dataset.transfer_id);
    let (get, held) = gate.run_to(hold, get.args(["--timeout-ms", "20000"]));
    dying.kill_and_wait();
    held.send(()).unwrap();
    let receipt: RemoteTransferReceipt = parse_json_stdout(&get.wait_with_output().unwrap());
    assert!(fs::read(dir.join("dest/film.mkv")).unwrap() == content);
    let [killed, other] = donor_reports(&receipt) else {
        panic!("{receipt:?}");
    };
    assert_eq!(
        (killed.chunks, killed.failures, killed.excluded),
        (20, 1, false)
    );
    assert_eq!((other.chunks, other.failures), (140, 0));
}

/// No donor needs to have everything, and one that was away at the start is asked when the others
/// have no more to give.
#[test]
fn donors_with_a_part_each_are_enough() {
    fn with_chunks(request: &Value, mut answer: Value, has: fn(u64) -> bool) -> Reply {
        if let Some(chunks) = answer["available_chunks"].as_array_mut() {
            chunks.retain(|chunk| has(chunk.as_u64().unwrap()));
        } else if request["chunk_index"]
            .as_u64()
            .is_some_and(|chunk| !has(chunk))
        {
            answer = json!({
                "status": "error",
                "error": { "NotFound": { "transfer_id": request["transfer_id"] } },
            });
        }
        Reply::Now(answer)
    }
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write_accounts(dir);
    let content = random_looking_bytes(1000);
    let dataset = sealed(dir, "film.mkv", &content, &["--chunk-size", "100"]);
    let honest = spawn_donor(dir, &dataset.dataset);
    let honest = honest.listen_addr.as_str();
    let first_half = hostile_donor(honest, |request, answer| {
        with_chunks(request, answer, |chunk| chunk < 5)
    });
    let even = hostile_donor(honest, |request, answer| {
        with_chunks(request, answer, |chunk| chunk % 2 == 0)
    });
    let away = AtomicBool::new(true);
    let late = hostile_donor(honest, move |request, answer| {
        if away.swap(false, Ordering::Relaxed) {
            Reply::After(Duration::from_secs(4), answer)
        } else {
            with_chunks(request, answer, |chunk| chunk > 4)
        }
    });
    let mut get = swarm_get(dir, &[&first_half, &even, &late], &dataset.transfer_id);
    get.args(["--timeout-ms", "2000"]);
    let receipt: RemoteTransferReceipt = parse_json_stdout(&get.output().unwrap());
    assert!(fs::read(dir.join("dest/film.mkv")).unwrap() == content);
    let [first_half, even, late] = donor_reports(&receipt) else {
        panic!("{receipt:?}");
    };
    // 1 and 3 are only in the first half, 6 and 8 come from the donor without a failure.
    assert!(first_half.chunks >= 2 && even.chunks >= 2, "{receipt:?}");
    assert_eq!(first_half.chunks + even.chunks, 7);
    assert_eq!((first_half.failures, even.failures), (0, 0));
    assert_eq!((late.chunks, late.failures, late.excluded), (3, 1, false));
}

/// The limit on requests was for the whole transfer and part of what a run leaves behind, so a
/// second run could fail before its first request.
#[test]
fn a_second_run_fetches_only_what_is_missing() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write_accounts(dir);
    let content = random_looking_bytes(200 * 100);
    let dataset = sealed(dir, "film.mkv", &content, &["--chunk-size", "100"]);
    let donor = spawn_donor(dir, &dataset.dataset);
    let gate = Gate::start(&donor.listen_addr, None);
    let mut get = swarm_get(dir, &[&gate.addr], &dataset.transfer_id);
    get.args(["--timeout-ms", "20000"]);
    gate.kill_at("swarm_fetch_chunk", 130, Held::Request, &mut get);
    assert_eq!(gate.take("swarm_fetch_chunk").len(), 130);
    assert!(files_below(&dir.join("dest")).is_empty());

    let receipt: RemoteTransferReceipt = parse_json_stdout(&get.output().unwrap());
    assert!(fs::read(dir.join("dest/film.mkv")).unwrap() == content);
    assert_eq!(receipt.resumed_chunks, 130);
    assert_eq!(donor_reports(&receipt)[0].chunks, 70);
    let asked: Vec<_> = gate
        .take("swarm_fetch_chunk")
        .iter()
        .map(|request| request["chunk_index"].as_u64().unwrap())
        .collect();
    assert_eq!(asked, (130..200).collect::<Vec<_>>());

    // The file is there, so nobody has to be asked.
    let again: RemoteTransferReceipt = parse_json_stdout(&get.output().unwrap());
    assert_eq!(again, receipt);
    assert!(gate.take("swarm_describe").len() == 2);
}

/// If all donors fail, the command says why, and what each one did.
#[test]
fn a_transfer_without_a_good_donor_says_why() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write_accounts(dir);
    let dataset = sealed(dir, "plan.txt", b"plan", &[]);
    let id = dataset.transfer_id.as_str();
    let honest = spawn_donor(dir, &dataset.dataset);
    let expired = with_header(&dataset.dataset, "expired", |header| {
        header["expires_at_unix_ms"] = json!(1);
    });
    let expired = spawn_donor(dir, &expired);
    let damaged = with_damaged_chunks(&dataset.dataset, "damaged");
    let damaged = spawn_donor(dir, &damaged);
    let elsewhere = with_header(&dataset.dataset, "elsewhere", |header| {
        header["recipient_peer"] = json!("mallory");
    });
    let elsewhere = spawn_donor(dir, &elsewhere);
    let nobody = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().to_string()
    };
    let unknown = numbered_transfer(7);
    let [honest, expired] = [&*honest.listen_addr, &expired.listen_addr];
    let [damaged, elsewhere] = [&*damaged.listen_addr, &elsewhere.listen_addr];
    let cases = [
        (vec![expired], id, "atp_transfer_expired"),
        (vec![elsewhere], id, "atp_unauthorized"),
        (vec![damaged], id, "atp_integrity_failed"),
        (vec![honest], &*unknown, "atp_not_found"),
        (vec![&*nobody], id, "atp_remote_io_error"),
        (vec![expired, elsewhere], id, "atp_no_donor_left"),
        (vec![damaged, expired], id, "atp_no_donor_left"),
    ];
    for (donors, id, code) in cases {
        let mut get = swarm_get(dir, &donors, id);
        let error = assert_error(&get.output().unwrap(), code);
        let reports: Vec<SwarmDonorReport> =
            serde_json::from_value(error["context"]["donors"].clone()).unwrap();
        let named: Vec<_> = reports.iter().map(|report| &*report.addr).collect();
        assert_eq!(named, donors, "{error}");
        assert!(reports.iter().all(|d| d.last_failure.is_some()), "{error}");
        assert!(files_below(&dir.join("dest")).is_empty(), "{code}");
    }

    // The same donor twice is one donor, and what went wrong before does not count. The only donor
    // may fail once, and it may be slow if the user gives it time.
    let failed = AtomicBool::new(false);
    let slow = hostile_donor(honest, move |_, answer| {
        if !failed.swap(true, Ordering::Relaxed) {
            Reply::Nothing
        } else if answer["status"] == "swarm_chunk" {
            Reply::After(Duration::from_secs(5), answer)
        } else {
            Reply::Now(answer)
        }
    });
    let mut get = swarm_get(dir, &[&slow, &slow], id);
    get.args(["--timeout-ms", "20000"]);
    let receipt: RemoteTransferReceipt = parse_json_stdout(&get.output().unwrap());
    assert_eq!(donor_reports(&receipt).len(), 1);
    assert_eq!(fs::read(dir.join("dest/plan.txt")).unwrap(), b"plan");
}

/// The data set is made once, by one command, and copied by hand.
#[test]
fn a_data_set_is_private_complete_and_never_overwritten() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write_accounts(dir);
    // Empty, less than a chunk, exactly two chunks, and one byte more.
    for (length, chunks) in [(0, 1), (1, 1), (200, 2), (201, 3)] {
        let content = random_looking_bytes(length);
        let name = format!(".{length}.bin");
        let more = [
            "--chunk-size",
            "100",
            "--ttl-ms",
            "3600000",
            "--name",
            &name,
        ];
        let dataset = sealed(dir, &format!("source-{length}"), &content, &more);
        assert_eq!(dataset.total_chunks, chunks, "{length}");
        assert_eq!(dataset.plaintext_bytes, u64::try_from(length).unwrap());
        let minutes = (dataset.expires_at_unix_ms - now_ms()) / (60 * 1000);
        assert!((50..60).contains(&minutes), "{minutes}");
        let donor = spawn_donor(dir, &dataset.dataset);
        // `localhost` can have a second address, on which nobody listens.
        let port = donor.listen_addr.rsplit(':').next().unwrap();
        let donors = [&*format!("localhost:{port}")];
        let mut get = swarm_get(dir, &donors, &dataset.transfer_id);
        assert_error(&get.output().unwrap(), "atp_unsafe_filename");
        get.arg("--allow-hidden");
        if length > 0 {
            let mut small = swarm_get(dir, &donors, &dataset.transfer_id);
            small.args(["--max-bytes", &(length - 1).to_string()]);
            assert_error(&small.output().unwrap(), "atp_budget_exhausted");
        }
        let _: RemoteTransferReceipt = parse_json_stdout(&get.output().unwrap());
        assert!(fs::read(dir.join("dest").join(&name)).unwrap() == content);
    }

    let content = random_looking_bytes(40_000);
    let dataset = sealed(dir, "film.mkv", &content, &["--name", "holiday.mkv"]).dataset;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&dataset).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let bytes = fs::read(&dataset).unwrap();
    let plaintext = Plaintext {
        content: &content,
        name: "holiday.mkv",
    };
    assert_eq!(plaintext.found_in(&bytes), BTreeSet::new());

    let source = dir.join("film.mkv");
    let long = dir.join("long");
    fs::write(&long, vec![0; 131_072 * 64]).unwrap();
    let refused = [
        (&source, &dataset, vec![], "atp_destination_exists"),
        (
            &source,
            &dir.join("new"),
            vec!["--ttl-ms", "0"],
            "atp_invalid_argument",
        ),
        (
            &source,
            &dir.join("new"),
            vec!["--chunk-size", "4194305"],
            "atp_invalid_argument",
        ),
        (
            &source,
            &dir.join("new"),
            vec!["--name", "../film"],
            "atp_unsafe_filename",
        ),
        // The digests of 131072 chunks do not fit into one answer of a donor.
        (
            &long,
            &dir.join("new"),
            vec!["--chunk-size", "64"],
            "atp_budget_exhausted",
        ),
        (&source, &dir.join("no/new"), vec![], "atp_remote_io_error"),
        (
            &dir.join("nothing"),
            &dir.join("new"),
            vec![],
            "atp_remote_io_error",
        ),
    ];
    for (source, out, more, code) in refused {
        let mut seal = seal_command(dir, source, out);
        assert_error(&seal.args(more).output().unwrap(), code);
        assert!(!dir.join("new").exists(), "{code}");
    }
    assert!(fs::read(&dataset).unwrap() == bytes);
    // A pipe cannot be read twice, which shows only when the new file is there already.
    #[cfg(unix)]
    {
        let mut seal = seal_command(dir, Path::new("/dev/stdin"), &dir.join("new"));
        let output = seal.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut seal = output.stdin(Stdio::piped()).spawn().unwrap();
        seal.stdin.take().unwrap().write_all(b"piped").unwrap();
        let error = assert_error(&seal.wait_with_output().unwrap(), "atp_remote_io_error");
        assert!(error.to_string().contains("a second time"), "{error}");
        assert!(!dir.join("new").exists());
    }

    // What a copy that broke off, went wrong or is something else looks like.
    let first_line = bytes.iter().position(|byte| *byte == b'\n').unwrap() + 1;
    let newer = with_header(&dataset, "newer", |header| {
        header["schema_version"] = json!("atp-swarm-dataset-v2");
    });
    let newer = fs::read(newer).unwrap();
    let broken = [
        (&newer[..], "atp-swarm-dataset-v2"),
        (&bytes[..bytes.len() - 1], "copy it again"),
        (&bytes[..first_line + 2], "copy it again"),
        (&bytes[..first_line - 1], "copy it again"),
        (&bytes[..first_line / 2], ""),
        (&[&*bytes, b"more"].concat(), "something follows"),
        (&content, ""),
        (b"", ""),
    ];
    let copy = dir.join("copy");
    for (bytes, reason) in broken {
        fs::write(&copy, bytes).unwrap();
        let mut command = donor_command(dir, &copy);
        command.splice(0..0, ["--format".to_owned(), "json".to_owned()]);
        let command: Vec<&str> = command.iter().map(String::as_str).collect();
        let out = run_cli_to_its_end(&command);
        assert_not_started(&out, "atp_invalid_argument", reason);
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "{out:?}"
        );
    }
}

/// Until a request is complete, the donor does not know who sends it.
#[test]
fn a_donor_accepts_only_short_requests() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write_accounts(dir);
    let dataset = sealed(dir, "plan.txt", b"plan", &[]);
    let donor = spawn_donor(dir, &dataset.dataset);
    let bob = bob_at(&donor);
    let mut stranger = bob.connect();
    stranger.write_all(&65_537_u32.to_be_bytes()).unwrap();
    let ended = stranger.read(&mut [0]);
    assert!(matches!(ended, Ok(0)), "{ended:?}");
    let described = bob.ask("swarm_describe", &dataset.transfer_id);
    assert_eq!(described["status"], "swarm_described");
}

/// Acceptance 2:
/// Multiple live swarm donor processes with duplicate, late, and inconsistent
/// content. Verify exactly one verified result, bounded retry exhaustion on
/// all-bad donors, and rejection of unauthorized or expired transfers.
#[test]
fn acceptance_2_multi_donor_swarm_duplicate_late_inconsistent_auth_and_expiry() {
    fn is_chunk(answer: &Value) -> bool {
        answer["status"] == "swarm_chunk"
    }
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write_accounts(dir);
    let payload = b"MULTI_DONOR_SWARM_VERIFIED_CONTENT_BLOCK_".repeat(600);
    let expected_sha = sha256_hex(&payload);
    let dataset = sealed(
        dir,
        "swarm_artifact.dat",
        &payload,
        &["--chunk-size", "4096"],
    );
    assert!(dataset.total_chunks >= 6);
    let id = dataset.transfer_id.as_str();

    // Four live donors: corrupt, duplicate, late, honest. The honest one takes its time, too, so
    // that the others are asked first.
    let donor_corrupt = spawn_donor(dir, &with_damaged_chunks(&dataset.dataset, "damaged"));
    let donor_honest = spawn_donor(dir, &dataset.dataset);
    let steady = hostile_donor(&donor_honest.listen_addr, |_, answer| {
        Reply::After(Duration::from_millis(300), answer)
    });
    let duplicate = hostile_donor(&donor_honest.listen_addr, |_, mut answer| {
        if is_chunk(&answer) {
            let index = answer["returned_chunk_index"].as_u64().unwrap();
            answer["returned_chunk_index"] = json!(index ^ 1);
        }
        Reply::Now(answer)
    });
    let late = hostile_donor(&donor_honest.listen_addr, |_, answer| {
        if is_chunk(&answer) {
            Reply::After(Duration::from_secs(4), answer)
        } else {
            Reply::Now(answer)
        }
    });

    // 2a. Multi-donor pull succeeds with ONE verified result despite corrupt, duplicate & late donors.
    let donors = [&*donor_corrupt.listen_addr, &duplicate, &late, &steady];
    let mut get = swarm_get(dir, &donors, id);
    get.args(["--timeout-ms", "2000", "--max-retries-per-chunk", "5"]);
    let receipt: RemoteTransferReceipt = parse_json_stdout(&get.output().unwrap());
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
    let dest = dir.join("dest");
    assert_eq!(fs::read(dest.join("swarm_artifact.dat")).unwrap(), payload);

    // Confirm exactly one verified file published in dest directory.
    let published_files: Vec<_> = fs::read_dir(&dest)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(published_files, vec!["swarm_artifact.dat".to_owned()]);

    // 2b. Bounded retry policy refuses to hang or publish when only corrupt/late donors exist.
    let bad_dir = TempDir::new().unwrap();
    write_accounts(bad_dir.path());
    let mut bad = swarm_get(bad_dir.path(), &[&donor_corrupt.listen_addr, &late], id);
    bad.args(["--timeout-ms", "500", "--max-retries-per-chunk", "2"]);
    let error = assert_error(&bad.output().unwrap(), "atp_budget_exhausted");
    let donors: Vec<SwarmDonorReport> =
        serde_json::from_value(error["context"]["donors"].clone()).unwrap();
    let failures: Vec<_> = donors.iter().map(|d| (d.failures, d.excluded)).collect();
    assert_eq!(failures, [(1, true), (3, false)], "{error}");
    assert!(files_below(&bad_dir.path().join("dest")).is_empty());

    // 2c. Unauthorized peer (mallory) rejected by honest swarm donor.
    let mut mallory = swarm_get_as("mallory", bad_dir.path(), &[&donor_honest.listen_addr], id);
    assert_error(&mallory.output().unwrap(), "atp_unauthorized");

    // 2d. Expired transfer rejected by honest swarm donor.
    let expired = with_header(&dataset.dataset, "expired", |header| {
        header["expires_at_unix_ms"] = json!(1);
    });
    let donor_expired = spawn_donor(dir, &expired);
    let mut get = swarm_get(bad_dir.path(), &[&donor_expired.listen_addr], id);
    assert_error(&get.output().unwrap(), "atp_transfer_expired");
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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
        "--recipient",
        "bob",
        "--state-dir",
        tmp.path().join("alice_state").to_str().unwrap(),
        "--source",
        src.to_str().unwrap(),
        "--secret-file",
        &secret_file(tmp.path()),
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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
        "--recipient",
        "bob",
        "--state-dir",
        tmp.path().join("alice_state").to_str().unwrap(),
        "--source",
        short_src.to_str().unwrap(),
        "--secret-file",
        &secret_file(tmp.path()),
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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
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
        "--auth-token-file",
        &token_file(tmp.path(), "bob"),
        "--transfer-id",
        &expire_accept.transfer_id,
        "--dest",
        tmp.path().join("exp_dest").to_str().unwrap(),
        "--state-dir",
        tmp.path().join("exp_state").to_str().unwrap(),
        "--secret-file",
        &secret_file(tmp.path()),
    ]);
    assert_error(&expired_recv, "atp_transfer_expired");

    // 3b. Crash receiver mid-transfer after staging 3 verified chunks, then resume.
    let recv_dest = tmp.path().join("resume_dest");
    let recv_state = tmp.path().join("resume_state");
    let gate = Gate::start(&interm2.listen_addr, None);
    let mut partial_crash = Command::new(asup_bin());
    partial_crash.args([
        "--format",
        "json",
        "atp",
        "mailbox",
        "recv",
        "--service",
        &gate.addr,
        "--peer",
        "bob",
        "--auth-token-file",
        &token_file(tmp.path(), "bob"),
        "--transfer-id",
        &keep_accept.transfer_id,
        "--dest",
        recv_dest.to_str().unwrap(),
        "--state-dir",
        recv_state.to_str().unwrap(),
        "--secret-file",
        &secret_file(tmp.path()),
    ]);
    gate.kill_at("fetch_opaque_chunk", 3, Held::Request, &mut partial_crash);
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
        "--auth-token-file",
        &token_file(tmp.path(), "bob"),
        "--transfer-id",
        &keep_accept.transfer_id,
        "--dest",
        recv_dest.to_str().unwrap(),
        "--state-dir",
        recv_state.to_str().unwrap(),
        "--secret-file",
        &secret_file(tmp.path()),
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
        "--auth-token-file",
        &token_file(tmp.path(), "alice"),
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
    // Everything else is as in the real receipt, also when it claims to be of the remote mode.
    let mut direct_receipt = resumed_receipt.clone();
    direct_receipt.evidence_provenance = TransferEvidenceProvenance::LocalDirectLoopback {
        target_addr: "127.0.0.1:8080".to_owned(),
    };
    for remote_mode in [
        RemoteTransferMode::Relay,
        RemoteTransferMode::DeferredMailbox,
        RemoteTransferMode::Swarm,
    ] {
        for claimed_mode in [RemoteTransferMode::Direct, remote_mode] {
            direct_receipt.mode = claimed_mode;
            let err = verify_remote_mode_evidence(remote_mode, &direct_receipt)
                .expect_err("local direct transfer must NEVER count as remote-mode evidence");
            assert!(
                matches!(err, RemoteTransferError::InvalidModeEvidence { .. }),
                "expected InvalidModeEvidence for {remote_mode:?}, got {err:?}"
            );
        }
    }
    // Also verify cross-mode misattribution is rejected (e.g. mailbox receipt claimed as relay).
    let cross_err = verify_remote_mode_evidence(RemoteTransferMode::Relay, &resumed_receipt)
        .expect_err("mailbox receipt must not pass as relay evidence");
    assert!(matches!(
        cross_err,
        RemoteTransferError::InvalidModeEvidence { .. }
    ));
}
