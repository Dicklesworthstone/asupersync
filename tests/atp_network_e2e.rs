//! The ATP services between processes: two machines that follow the page about them, somebody who
//! sees and changes every byte, callers who want more than they may have, connections that only
//! take up room, and services that are stopped in the middle of their work.
//!
//! Every service and every client here is a command of `asupersync`, with one exception: rows 03 to
//! 05 need callers with directories of their own, which `atp serve` gives to nobody, so there this
//! program starts itself again as the host of the discovery and the transfer service. Each step
//! prints a row behind `E2E_ROW `, one JSON object. Suite: asupersync-bi2462.294.10; its other
//! scenarios join this file together with the repairs that they prove.

#![cfg(all(feature = "cli", unix))]

use asupersync::atp::discovery_service::{
    AtpDiscoveryService, DiscoveryPeerAccount, DiscoveryServiceConfig,
};
use asupersync::atp::transfer_service::{
    AtpTransferClient, AtpTransferService, CallerCredential, ControlRequest, ControlResponse,
    StageInboxEntryRequest, StartTransferRequest, TransferOperationResponse, TransferServiceConfig,
    TransferServiceError,
};
use nix::sys::signal::Signal;
use nix::unistd::Pid;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};
use tempfile::TempDir;

#[path = "support/atp_service_wire.rs"]
mod atp_service_wire;
use atp_service_wire::{DATA, Frame, Passage, REFUSED, STILL_AT_IT, read_greeting};

/// Alice owns the discovery service and sends, Bob receives.
const PEERS: [(&str, &str); 2] = [
    ("alice", "tok-alice-atpnet-4f1c9a7e52d8"),
    ("bob", "tok-bob-atpnet-93b60d2ec714"),
];
const END_TO_END: &str = "between-alice-and-bob-atpnet-5c2e81";
/// Names the directory of a scenario to the host of its services.
const HOST: &str = "ASUP_ATPNET_HOST";
const CHUNK: usize = 16 * 1024;
/// Where Linux keeps files in memory.
const MEMORY: &str = "/dev/shm";
/// For a process that should have ended long ago.
const PATIENT: Duration = Duration::from_secs(300);

/// The scenarios start processes and hold time limits, so they do not run beside each other.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// The host of services whose callers have directories of their own
// ---------------------------------------------------------------------------

fn accounts() -> [DiscoveryPeerAccount; 2] {
    PEERS.map(|(peer, token)| {
        let public = format!("{peer}-public-identity-key-material-atpnet");
        DiscoveryPeerAccount::from_public_material(peer, public.as_bytes(), token, peer == "alice")
            .expect("an account")
    })
}

// This entry is ignored on purpose: the scenarios below start it as a process of its own.
#[test]
#[ignore = "started by the scenarios as a process of its own"]
fn other_process() {
    let dir = PathBuf::from(std::env::var(HOST).expect(HOST));
    let [alice, bob] = accounts();
    let mut config = DiscoveryServiceConfig::loopback_with_owner(dir.join("discovery"), alice);
    config.add_account(bob);
    let discovery = AtpDiscoveryService::start(config).expect("the discovery service");
    let [sending, receiving] = ["sending", "receiving"].map(|name| {
        let [alice, bob] = PEERS.map(|(peer, token)| {
            CallerCredential::standard(peer, token)
                .with_source_root(dir.join("files"))
                .with_destination_root(dir.join("accepted"))
        });
        let mut config = TransferServiceConfig::loopback_with_caller(dir.join(name), alice);
        config.add_caller(bob);
        config.chunk_size = CHUNK;
        AtpTransferService::start(config).expect("a transfer service")
    });
    let ready = json!({
        "status": "listening",
        "discovery": discovery.addr().to_string(),
        "sending": sending.control_addr().to_string(),
        "receiving": receiving.control_addr().to_string(),
        "data": receiving.data_addr().to_string(),
        "unused": sending.data_addr().to_string(),
    });
    println!("{ready}");
    io::stdout().flush().unwrap();
    // Until the test closes it, or has ended itself.
    let _ = io::stdin().read_to_end(&mut Vec::new());
    assert_eq!(discovery.in_flight_transfer_count(), 0);
    discovery.shutdown();
    sending.shutdown();
    receiving.shutdown();
}

/// A service in a process of its own.
struct Process {
    child: Child,
    input: Option<ChildStdin>,
    /// The line with which it reported that it listens.
    ready: Value,
    /// Its lines after that one.
    said: mpsc::Receiver<Value>,
}

impl Process {
    fn start(command: &mut Command) -> Self {
        let command = command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.spawn().expect("start a service");
        let output = BufReader::new(child.stdout.take().unwrap());
        let (tell, said) = mpsc::channel();
        thread::spawn(move || {
            for line in output.lines().map_while(Result::ok) {
                let said = line.find('{').map(|at| serde_json::from_str(&line[at..]));
                if let Some(Ok(said @ Value::Object(_))) = said {
                    let _ = tell.send(said);
                }
            }
        });
        let mut process = Self {
            input: child.stdin.take(),
            child,
            ready: Value::Null,
            said,
        };
        while process.ready["status"] != "listening" && process.ready["message"] != "listening" {
            let said = process.said.recv_timeout(Duration::from_secs(90));
            process.ready = said.expect("the service listens");
        }
        process
    }

    fn address(&self, field: &str) -> &str {
        self.ready[field].as_str().expect("an address")
    }

    /// The addresses in a line of a service.
    fn addresses(line: &Value) -> Vec<String> {
        let fields = line.as_object().unwrap().iter();
        let addresses = fields.filter(|(field, _)| field.contains("addr"));
        addresses
            .map(|(_, address)| address.as_str().unwrap().to_owned())
            .collect()
    }

    /// Asks it to stop, as the system and Ctrl-C do.
    fn ask_to_stop(&self) {
        let process = Pid::from_raw(self.child.id().try_into().unwrap());
        nix::sys::signal::kill(process, Signal::SIGTERM).unwrap();
    }

    fn end(&mut self) -> ExitStatus {
        let asked = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(asked.elapsed() < Duration::from_secs(60), "it stays");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Waits for the end that it was asked for: with exit code 0, a last line that says so, and
    /// nobody at its addresses.
    fn has_stopped(&mut self) {
        let status = self.end();
        assert_eq!(status.code(), Some(0), "{status}");
        let last = self.said.iter().last().expect("a last line");
        assert!(
            last["status"] == "stopped" || last["message"] == "stopped",
            "{last}"
        );
        let addresses = Self::addresses(&self.ready);
        assert_eq!(Self::addresses(&last), addresses);
        for address in &addresses {
            nobody_at(address);
        }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.kill();
    }
}

fn nobody_at(address: &str) {
    let answer = TcpStream::connect(address);
    assert!(answer.is_err(), "{address} still listens");
}

/// What every user of the computer can read about a process: its command line. Empty if it has
/// ended.
fn command_line(process: u32) -> String {
    if cfg!(target_os = "linux") {
        let line = fs::read(format!("/proc/{process}/cmdline")).unwrap_or_default();
        return String::from_utf8_lossy(&line).replace('\0', " ");
    }
    let process = process.to_string();
    let mut ps = Command::new("ps");
    let ps = ps.args(["-ww", "-o", "command=", "-p", &process]).output();
    String::from_utf8_lossy(&ps.expect("run ps").stdout).into_owned()
}

// ---------------------------------------------------------------------------
// The commands
// ---------------------------------------------------------------------------

/// How a command ended.
struct Ran {
    code: Option<i32>,
    said: Value,
    /// The type of its error.
    error: String,
    /// The transfer that its error names.
    transfer: String,
    /// What it wrote to stderr.
    detail: String,
    took: Duration,
}

impl Ran {
    /// What a command said that had to succeed.
    fn done(self) -> Value {
        assert_eq!(self.code, Some(0), "{}", self.detail);
        self.said
    }
}

/// A command that is running.
struct Started {
    child: Child,
    began: Instant,
    /// Its [`command_line`].
    line: String,
}

impl Started {
    fn new(command: Command) -> Self {
        Self::typing(command, "")
    }

    /// `typed` is what somebody types into it.
    fn typing(mut command: Command, typed: &str) -> Self {
        let command = command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let child = command.stderr(Stdio::piped()).spawn();
        let mut child = child.expect("start asupersync");
        let began = Instant::now();
        let mut line = command_line(child.id());
        // Right after its start a process may have none yet.
        while line.is_empty() && child.try_wait().unwrap().is_none() {
            line = command_line(child.id());
        }
        // One that reads nothing may have ended.
        let _ = child.stdin.take().unwrap().write_all(typed.as_bytes());
        Self { child, began, line }
    }

    /// Ends it by force.
    fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    /// Its output fits into a pipe, so nobody has to read it before the end.
    fn end(mut self) -> Ran {
        while self.child.try_wait().expect("wait for it").is_none() {
            if self.began.elapsed() > PATIENT {
                self.kill();
                panic!("a command had not ended after {PATIENT:?}");
            }
            thread::sleep(Duration::from_millis(5));
        }
        let took = self.began.elapsed();
        let output = self.child.wait_with_output();
        let output = output.expect("the output of asupersync");
        let detail = String::from_utf8_lossy(&output.stderr).into_owned();
        let last = detail.trim().lines().last().unwrap_or_default();
        let error: Value = serde_json::from_str(detail.trim())
            .or_else(|_| serde_json::from_str(last))
            .unwrap_or_default();
        let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
        Ran {
            code: output.status.code(),
            said: serde_json::from_slice(&output.stdout).unwrap_or_default(),
            error: text(&error["type"]),
            transfer: text(&error["context"]["transfer_id"]),
            detail,
            took,
        }
    }
}

fn run(command: Command) -> Ran {
    Started::new(command).end()
}

/// What only its owner may read.
fn write_private(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// The same bytes for the same seed, and nothing in them repeats.
fn content(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let words = std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.to_le_bytes()
    });
    words.flatten().take(length).collect()
}

/// The files in `dir` and below it, with their digests.
fn state_of(dir: &Path) -> BTreeMap<PathBuf, String> {
    let mut files = BTreeMap::new();
    let mut directories = vec![dir.to_owned()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => directories.push(path),
                Ok(kind) if kind.is_file() => {
                    // A file that has gone meanwhile makes two states differ, as it should.
                    let digest = fs::read(&path).map(|bytes| hex::encode(Sha256::digest(bytes)));
                    files.insert(path, digest.unwrap_or_default());
                }
                _ => {}
            }
        }
    }
    files
}

/// [`state_of`], as soon as it stays the same: what a session had to write may come after it.
fn settled(dir: &Path) -> BTreeMap<PathBuf, String> {
    let began = Instant::now();
    let mut before = state_of(dir);
    loop {
        thread::sleep(Duration::from_millis(300));
        let now = state_of(dir);
        if now == before {
            return now;
        }
        assert!(began.elapsed() < Duration::from_secs(20), "it never rests");
        before = now;
    }
}

/// The one file below `dir` whose path contains `part`.
fn only_file(dir: &Path, part: &str) -> PathBuf {
    let files = settled(dir).into_keys();
    let mut files = files.filter(|path| path.to_string_lossy().contains(part));
    let file = files.next().expect("a file of this name");
    assert_eq!(files.next(), None, "one file of this name");
    file
}

/// The services of one scenario, and the files of its callers.
struct Scene {
    host: Process,
    relay: Process,
    donor: Process,
    /// The transfer that the donor has.
    sealed: String,
    root: PathBuf,
    _dir: TempDir,
}

impl Scene {
    /// `letter` is what the donor has.
    fn start(letter: &[u8]) -> Self {
        Self::start_in(TempDir::new().unwrap(), letter)
    }

    /// With every file in memory, where the system has a place for that. A time limit then holds
    /// for the services, and not for the disk of this computer.
    fn start_in_memory(letter: &[u8]) -> Self {
        let dir = TempDir::new_in(MEMORY).or_else(|_| TempDir::new());
        Self::start_in(dir.unwrap(), letter)
    }

    fn start_in(dir: TempDir, letter: &[u8]) -> Self {
        let root = dir.path().canonicalize().unwrap();
        for name in ["home", "keys", "files", "accepted", "relay"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        let peers = PEERS.map(|(peer, token)| {
            write_private(&root.join(format!("keys/{peer}.token")), token);
            json!({ "peer_id": peer, "auth_token": token })
        });
        let accounts = root.join("keys/accounts.json");
        write_private(&accounts, &json!(peers).to_string());
        write_private(&root.join("keys/end-to-end.secret"), END_TO_END);

        let mut host = Command::new(std::env::current_exe().unwrap());
        host.args(["--exact", "other_process", "--ignored", "--nocapture"])
            .env(HOST, &root);
        let host = Process::start(&mut host);
        let relay = Self::serve_relay(&root, "127.0.0.1:0");

        let source = root.join("sealed.bin");
        fs::write(&source, letter).unwrap();
        let mut seal = command(&root, &["--format", "json", "swarm", "seal"]);
        seal.args(["--sender", "alice", "--recipient", "bob", "--secret-file"])
            .arg(root.join("keys/end-to-end.secret"))
            .arg("--source")
            .arg(&source)
            .arg("--out")
            .arg(root.join("sealed.dataset"));
        let sealed = run(seal).done();
        Self {
            host,
            relay,
            donor: Self::serve_donor(&root, "127.0.0.1:0"),
            sealed: sealed["transfer_id"].as_str().unwrap().to_owned(),
            root,
            _dir: dir,
        }
    }

    fn serve_relay(root: &Path, listen: &str) -> Process {
        let mut relay = command(root, &["relay", "serve", "--listen", listen]);
        relay
            .args(["--profile", "relay-mailbox", "--data-dir"])
            .arg(root.join("relay"))
            .arg("--accounts")
            .arg(root.join("keys/accounts.json"));
        Process::start(&mut relay)
    }

    fn serve_donor(root: &Path, listen: &str) -> Process {
        let mut donor = command(root, &["swarm", "donor", "--listen", listen]);
        donor
            .arg("--dataset")
            .arg(root.join("sealed.dataset"))
            .arg("--accounts")
            .arg(root.join("keys/accounts.json"));
        Process::start(&mut donor)
    }

    fn discovery(&self) -> &str {
        self.host.address("discovery")
    }
    /// Where the service takes requests that sends.
    fn sending(&self) -> &str {
        self.host.address("sending")
    }
    /// Where the service takes requests that receives.
    fn receiving(&self) -> &str {
        self.host.address("receiving")
    }
    /// Where the service takes files that receives.
    fn data(&self) -> &str {
        self.host.address("data")
    }

    /// Leaves a file where Alice may send it from.
    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.root.join("files").join(name);
        fs::write(&path, content).unwrap();
        path
    }

    /// A command of PEER to the discovery or a transfer service.
    fn ask(&self, service: &str, peer: &str, words: &[&str]) -> Command {
        let mut command = command(&self.root, &["--format", "json"]);
        command
            .args(words)
            .args(["--service", service, "--caller", peer, "--auth-token-file"])
            .arg(self.root.join(format!("keys/{peer}.token")));
        command
    }

    /// Bob fetches what Alice shares as `code`, into the directory `to`.
    fn get(&self, service: &str, code: &str, to: &str) -> Command {
        let to = self.root.join(to);
        let mut command = self.ask(service, "bob", &["get", code, to.to_str().unwrap()]);
        command.args(["--policy", "allow-listed", "--accept"]);
        command
    }

    /// What both ends of the relay and the donor need: a peer, its token, the common secret and a
    /// directory for the state.
    fn with_keys(&self, mut command: Command, peer: &str, state: &str) -> Command {
        command
            .args(["--peer", peer, "--auth-token-file"])
            .arg(self.root.join(format!("keys/{peer}.token")))
            .arg("--secret-file")
            .arg(self.root.join("keys/end-to-end.secret"))
            .arg("--state-dir")
            .arg(self.root.join(state));
        command
    }

    /// Alice leaves a file for Bob at the relay.
    fn send(&self, service: &str, source: &Path) -> Command {
        let mut command = command(&self.root, &["--format", "json", "mailbox", "send"]);
        command
            .args(["--service", service, "--timeout-ms", "20000"])
            .args(["--recipient", "bob", "--source"])
            .arg(source);
        self.with_keys(command, "alice", "alice-state")
    }

    /// Bob fetches a file from the relay into the directory `to`.
    fn receive(&self, service: &str, transfer_id: &str, to: &str) -> Command {
        let mut command = command(&self.root, &["--format", "json", "mailbox", "recv"]);
        command
            .args(["--service", service, "--timeout-ms", "20000"])
            .args(["--transfer-id", transfer_id, "--dest"])
            .arg(self.root.join(to));
        self.with_keys(command, "bob", "bob-state")
    }

    /// Bob fetches the donor's file into the directory `to`. Each directory has its own state:
    /// with the state of a finished transfer he would copy that file and ask nobody.
    fn collect(&self, donor: &str, to: &str) -> Command {
        let mut command = command(&self.root, &["--format", "json", "swarm", "get"]);
        command
            .args(["--donor", donor, "--transfer-id", &self.sealed, "--dest"])
            .arg(self.root.join(to));
        self.with_keys(command, "bob", &format!("{to}-state"))
    }

    /// Ends everything, and looks for what must not be left.
    fn close(mut self) {
        drop(self.host.input.take());
        let status = self.host.end();
        assert!(status.success(), "the host of the services: {status}");
        for address in [
            self.sending(),
            self.receiving(),
            self.data(),
            self.discovery(),
        ] {
            nobody_at(address);
        }
        for service in [&mut self.relay, &mut self.donor] {
            service.ask_to_stop();
            service.has_stopped();
        }
        nothing_half_written(&self.root);
    }
}

/// Looks for files that nobody will finish any more.
fn nothing_half_written(dir: &Path) {
    for path in state_of(dir).keys() {
        let name = path.file_name().unwrap().to_string_lossy();
        assert!(!name.starts_with(".atp-staged."), "{name} is left");
    }
}

/// A command of the shipped program, which sees nothing of the user of this machine.
fn command(root: &Path, words: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_asupersync"));
    command.env_clear().env("HOME", root.join("home"));
    // Options of the program itself come before the name of its command.
    let own = if words.starts_with(&["--format"]) {
        2
    } else {
        0
    };
    command.args(&words[..own]).arg("atp").args(&words[own..]);
    command
}

/// Asks the service that sends to send a file of Alice to `to`.
fn start_transfer(
    service: &str,
    transfer_id: &str,
    source: &Path,
    to: &str,
) -> Result<TransferOperationResponse, TransferServiceError> {
    let (peer, token) = PEERS[0];
    let request = ControlRequest::StartTransfer(StartTransferRequest {
        transfer_id: transfer_id.to_owned(),
        recipient: "bob".to_owned(),
        source_path: source.to_owned(),
        remote_data_addr: to.to_owned(),
        chunk_size: Some(CHUNK),
        expires_at_epoch_secs: None,
        stop_after_chunks: None,
    });
    let client = AtpTransferClient::new(service, peer, token).with_timeout(Duration::from_secs(60));
    match client.call(&format!("start-{transfer_id}"), &request)? {
        ControlResponse::TransferOperation(done) => Ok(done),
        other => panic!("not the answer to a start: {other:?}"),
    }
}

/// Reads what the receiver published.
fn published(done: &TransferOperationResponse) -> Vec<u8> {
    assert_eq!((&*done.status, done.publication_count), ("completed", 1));
    fs::read(done.published_path.as_ref().unwrap()).unwrap()
}

// ---------------------------------------------------------------------------
// The one in the middle
// ---------------------------------------------------------------------------

/// What somebody does who stands between the callers and a service. Answers count from 0.
#[derive(Debug, Clone, Default)]
enum Act {
    #[default]
    PassOn,
    /// Sends the first request of a session a second time, and lets the caller hear nothing.
    Repeat,
    /// Changes one bit of this answer.
    Alter(usize),
    /// Gives these answers, and does not tell the service of the requests.
    AnswerWith(Vec<Frame>),
    /// Sends the first piece of a file a second time.
    AddPiece,
    /// Breaks the connection instead of passing this answer on.
    BreakAt(usize),
}

/// What a session carried.
#[derive(Debug, Clone, Default)]
struct Carried {
    hello: Vec<u8>,
    requests: Vec<Frame>,
    answers: Vec<Frame>,
    /// What came of the repeated request: an answer, or how the connection ended.
    to_repeated: Option<Result<(), ErrorKind>>,
}

impl Carried {
    fn bytes(&self) -> usize {
        let frames = self.requests.iter().chain(&self.answers);
        self.hello.len() + frames.map(|frame| frame.bytes().len()).sum::<usize>()
    }
}

/// Everything that callers and a service say to each other goes through here. It has no token.
struct Middle {
    address: String,
    state: Arc<MiddleState>,
}

struct MiddleState {
    service: String,
    act: Mutex<Act>,
    sessions: Mutex<Vec<Arc<Mutex<Carried>>>>,
}

impl Middle {
    fn before(service: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let state = Arc::new(MiddleState {
            service: service.to_owned(),
            act: Mutex::default(),
            sessions: Mutex::default(),
        });
        let shared = Arc::clone(&state);
        thread::spawn(move || {
            for caller in listener.incoming().map_while(Result::ok) {
                let shared = Arc::clone(&shared);
                thread::spawn(move || shared.pass_on(caller));
            }
        });
        Self { address, state }
    }

    /// Does this while `work` runs. With what the sessions carried that began meanwhile.
    fn during<T>(&self, act: Act, work: impl FnOnce() -> T) -> (T, Vec<Carried>) {
        *lock(&self.state.act) = act;
        lock(&self.state.sessions).clear();
        let done = work();
        *lock(&self.state.act) = Act::PassOn;
        let sessions = std::mem::take(&mut *lock(&self.state.sessions));
        let carried = sessions.iter().map(|session| lock(session).clone());
        (done, carried.collect())
    }

    /// Lets a command go through whose first request arrives twice.
    fn repeat<T>(&self, work: impl FnOnce() -> T) -> T {
        let (done, sessions) = self.during(Act::Repeat, work);
        let ends: Vec<_> = sessions.iter().filter_map(|one| one.to_repeated).collect();
        assert!(!ends.is_empty(), "no request came to be repeated");
        for end in ends {
            // The service closes the connection, and that is all.
            assert!(
                matches!(
                    end,
                    Err(ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset)
                ),
                "the repeated request: {end:?}"
            );
        }
        done
    }

    /// Says everything again that callers said in these sessions. The service must refuse it, and
    /// nothing below `state` may change.
    fn say_again(&self, sessions: &[Carried], state: &Path) {
        assert!(!sessions.is_empty(), "there is nothing to repeat");
        let before = settled(state);
        for session in sessions {
            assert!(!session.requests.is_empty(), "a session without a request");
            let mut stream = connect(&self.state.service);
            read_greeting(&mut stream).unwrap();
            stream.write_all(&session.hello).unwrap();
            let mut heard = vec![0];
            stream.read_exact(&mut heard).unwrap();
            for request in &session.requests {
                if request.write(&mut stream).is_err() {
                    break;
                }
            }
            let _ = stream.read_to_end(&mut heard);
            assert_eq!(heard, [REFUSED], "what the service says to an old session");
        }
        assert!(settled(state) == before, "an old session changed something");
    }
}

impl MiddleState {
    fn pass_on(&self, caller: TcpStream) -> io::Result<()> {
        let act = lock(&self.act).clone();
        let carried = Arc::new(Mutex::new(Carried::default()));
        lock(&self.sessions).push(Arc::clone(&carried));
        let service = connect(&self.service);
        caller.set_read_timeout(Some(PATIENT))?;
        let Some(mut session) = Passage::open(caller, service)? else {
            return Ok(());
        };
        lock(&carried).hello.clone_from(&session.hello);

        match &act {
            Act::Repeat => {
                let asked = session.request()?;
                asked.write(&mut session.service)?;
                session.answer()?;
                asked.write(&mut session.service)?;
                let end = session.answer().map(drop).map_err(|error| error.kind());
                lock(&carried).to_repeated = Some(end);
                return Ok(());
            }
            Act::AnswerWith(old) => {
                for answer in old {
                    let asked = session.request()?;
                    lock(&carried).requests.push(asked);
                    answer.write(&mut session.caller)?;
                }
                return Ok(());
            }
            _ => {}
        }

        let Passage {
            caller, service, ..
        } = &session;
        let hang_up = || {
            let _ = caller.shutdown(Shutdown::Both);
            let _ = service.shutdown(Shutdown::Both);
        };
        thread::scope(|scope| {
            scope.spawn(|| {
                let _ = pass_requests(caller, service, &act, &carried);
                hang_up();
            });
            let _ = pass_answers(service, caller, &act, &carried);
            hang_up();
        });
        Ok(())
    }
}

fn pass_requests(
    mut from: &TcpStream,
    mut to: &TcpStream,
    act: &Act,
    carried: &Mutex<Carried>,
) -> io::Result<()> {
    let mut added = !matches!(act, Act::AddPiece);
    loop {
        let request = Frame::read(&mut from)?;
        lock(carried).requests.push(request.clone());
        request.write(&mut to)?;
        if request.kind == DATA && !added {
            added = true;
            request.write(&mut to)?;
        }
    }
}

fn pass_answers(
    mut from: &TcpStream,
    mut to: &TcpStream,
    act: &Act,
    carried: &Mutex<Carried>,
) -> io::Result<()> {
    loop {
        let mut answer = Frame::read(&mut from)?;
        if answer.kind != STILL_AT_IT {
            let number = {
                let answers = &mut lock(carried).answers;
                answers.push(answer.clone());
                answers.len() - 1
            };
            match act {
                Act::Alter(which) if *which == number => {
                    let middle = answer.body.len() / 2;
                    answer.body[middle] ^= 1;
                }
                Act::BreakAt(which) if *which == number => return Ok(()),
                _ => {}
            }
        }
        answer.write(&mut to)?;
    }
}

fn connect(service: &str) -> TcpStream {
    let stream = TcpStream::connect(service).expect("reach the service");
    stream.set_read_timeout(Some(PATIENT)).unwrap();
    stream
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

/// A scenario, and which of its steps failed so far.
struct Run {
    /// What the steps prove.
    bead: &'static str,
    scenario: &'static str,
    test: &'static str,
    /// What no row may show.
    secrets: BTreeSet<String>,
    failed: Vec<String>,
}

impl Run {
    fn new(scenario: &'static str, test: &'static str) -> Self {
        let tokens = PEERS.map(|(_, token)| token).into_iter();
        Self {
            bead: "asupersync-bi2462.231",
            scenario,
            test,
            secrets: tokens.chain([END_TO_END]).map(str::to_owned).collect(),
            failed: Vec::new(),
        }
    }

    /// Prints the row of a step. `work` gives what else belongs into it. A step that fails does
    /// not keep the others from being tried.
    fn step(&mut self, service: &str, step: &str, work: impl FnOnce() -> Value) {
        let began = Instant::now();
        let done = catch_unwind(AssertUnwindSafe(work));
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        let mut row = json!({
            "schema_version": 1,
            "bead_id": self.bead,
            "scenario_id": self.scenario,
            "test": self.test,
            "service": service,
            "step": step,
            "expected_outcome": "passed",
            "observed_outcome": if done.is_ok() { "passed" } else { "failed" },
            "duration_ms": u64::try_from(began.elapsed().as_millis()).unwrap(),
            "replay_pointer":
                format!("E2E_BASE={commit} scripts/test_atp_network_e2e.sh {}", self.test),
            "commit": commit,
        });
        match done {
            Ok(Value::Object(facts)) => row.as_object_mut().unwrap().extend(facts),
            Ok(_) => {}
            Err(panic) => {
                let text = panic.downcast_ref::<String>().cloned();
                let text = text.or_else(|| panic.downcast_ref::<&str>().map(|&text| text.into()));
                let text = text.unwrap_or_else(|| "a panic without a text".to_owned());
                self.failed.push(format!("{service}, {step}: {text}"));
                row["error"] = text.into();
            }
        }
        let row = row.to_string();
        for secret in &self.secrets {
            assert!(!row.contains(secret), "a row must not hold a secret");
        }
        println!("E2E_ROW {row}");
    }

    fn end(self) {
        assert!(self.failed.is_empty(), "{}", self.failed.join("\n"));
    }
}

/// The type of the error of a transfer that must not work.
fn refusal(outcome: Result<TransferOperationResponse, TransferServiceError>) -> &'static str {
    match outcome {
        Ok(done) => panic!("the transfer is {}", done.status),
        Err(error) => error.cli_error_type(),
    }
}

// ---------------------------------------------------------------------------
// Two machines
// ---------------------------------------------------------------------------

/// How two machines are set up and used. The scenarios below run the commands of this page.
const PAGE: &str = include_str!("../docs/atp_two_machines.md");
/// What the services of one scenario prove that has them from `atp serve`.
const HOSTED: &str = "asupersync-bi2462.231.1.1";
/// Where Alice's machine sends files for Bob, on the page.
const TO_BOB: &str = "127.0.0.1:7313";
/// Where Bob's machine reaches Alice's discovery service, on the page.
const TO_ALICE: &str = "127.0.0.1:7311";

/// The machines of Alice and Bob: for each one a home directory and `atp serve`.
struct Machines {
    /// The commands of the page that nobody has run yet: on whose machine, and the words.
    page: VecDeque<(&'static str, Vec<String>)>,
    /// What stands here for an address or an ID in the commands for a machine.
    real: BTreeMap<(&'static str, String), String>,
    serving: BTreeMap<&'static str, Process>,
    /// What only Alice and Bob may know.
    secrets: BTreeSet<String>,
    /// The command line of every process so far.
    lines: Vec<String>,
    root: PathBuf,
    _dir: TempDir,
}

impl Machines {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for who in ["alice", "bob"] {
            fs::create_dir(root.join(who)).unwrap();
        }
        let mut page = VecDeque::new();
        for block in PAGE.split("```sh\n").skip(1) {
            let block = block.split("```").next().unwrap().replace("\\\n", " ");
            let mut lines = block.lines();
            let who = match lines.next() {
                Some("# On Alice's machine") => "alice",
                Some("# On Bob's machine") => "bob",
                other => panic!("a block of the page names no machine: {other:?}"),
            };
            let words = |line: &str| line.split_whitespace().map(str::to_owned).collect();
            page.extend(lines.map(|line| (who, words(line))));
        }
        Self {
            page,
            real: BTreeMap::new(),
            serving: BTreeMap::new(),
            secrets: BTreeSet::new(),
            lines: Vec::new(),
            root,
            _dir: dir,
        }
    }

    fn home(&self, who: &str) -> PathBuf {
        self.root.join(who)
    }

    /// Leaves a file in the home directory of `who`.
    fn file(&self, who: &str, name: &str, content: &[u8]) {
        fs::write(self.home(who).join(name), content).unwrap();
    }

    fn real(&self, who: &'static str, on_page: &str) -> &str {
        &self.real[&(who, on_page.to_owned())]
    }

    fn stands_for(&mut self, who: &'static str, on_page: &str, real: &str) {
        self.real.insert((who, on_page.to_owned()), real.to_owned());
    }

    /// The next command of the page, which has to be this one.
    fn next(&mut self, who: &str, beginning: &str) -> Vec<String> {
        let next = self.page.pop_front();
        let (machine, words) = next.expect("another command on the page");
        let line = words.join(" ");
        assert!(
            machine == who && line.starts_with(beginning),
            "the page goes on with '{line}' for {machine}"
        );
        words
    }

    /// `words` as the user of a machine would run them.
    fn command(&self, who: &'static str, words: &[String]) -> Command {
        assert_eq!(words[0], "asupersync");
        let home = self.home(who);
        let mut command = Command::new(env!("CARGO_BIN_EXE_asupersync"));
        command.env_clear().env("HOME", &home).current_dir(&home);
        for word in &words[1..] {
            // A shell would do this.
            let word = word.strip_prefix("~/").map_or_else(
                || word.clone(),
                |rest| home.join(rest).to_str().unwrap().to_owned(),
            );
            let real = self.real.iter().filter(|((machine, _), _)| *machine == who);
            command.arg(real.fold(word, |word, ((_, on_page), real)| {
                word.replace(on_page, real)
            }));
        }
        command
    }

    /// `typed` is what the user types into the command.
    fn started(&mut self, who: &'static str, words: &[String], typed: &str) -> Started {
        let started = Started::typing(self.command(who, words), typed);
        self.lines.push(started.line.clone());
        started
    }

    /// Runs the next command of the page, which has to be this one.
    fn run(&mut self, who: &'static str, beginning: &str, typed: &str) -> Ran {
        let words = self.next(who, &format!("asupersync atp {beginning}"));
        self.started(who, &words, typed).end()
    }

    /// Runs `atp serve`, and notes its addresses.
    fn serve(&mut self, who: &'static str, words: &[String]) {
        let listens = [
            ("--discovery-listen", "discovery_address"),
            ("--control-listen", "control_address"),
            ("--transfer-listen", "transfer_address"),
        ]
        .map(|(option, field)| {
            let option = words.iter().position(|word| word == option).unwrap();
            ((who, words[option + 1].clone()), field)
        });
        for (listen, _) in &listens {
            // Only the first time. After that it gets the same port again, as on the page.
            let any = || "127.0.0.1:0".to_owned();
            self.real.entry(listen.clone()).or_insert_with(any);
        }
        let service = Process::start(&mut self.command(who, words));
        self.lines.push(command_line(service.child.id()));
        for (listen, field) in listens {
            let address = service.address(field).to_owned();
            self.real.insert(listen, address);
        }
        self.serving.insert(who, service);
    }

    /// Creates the tokens, as the page says.
    fn exchange_tokens(&mut self) {
        self.run("alice", "keygen --peer alice", "").done();
        self.run("alice", "keygen --peer bob", "").done();
        let copy = self.next("bob", "scp alice-host:");
        let from = copy[1].strip_prefix("alice-host:").unwrap();
        fs::copy(
            self.home("alice").join(from),
            self.home("bob").join(&copy[2]),
        )
        .unwrap();
        self.run("bob", "keygen --peer bob", "").done();
        self.run("bob", "keygen --peer alice", "").done();
        for token in [
            "alice/alice.token",
            "alice/between.token",
            "bob/bob.token",
            "bob/between.token",
        ] {
            let token = fs::read_to_string(self.root.join(token)).unwrap();
            self.secrets.insert(token.trim().to_owned());
        }
        assert_eq!(self.secrets.len(), 3, "each one of its own, and one common");
    }

    /// Starts both services on both machines, as the page says. Gives the two commands.
    fn start_services(&mut self) -> [Vec<String>; 2] {
        let words = ["alice", "bob"].map(|who| {
            let words = self.next(who, "asupersync atp serve");
            self.serve(who, &words);
            words
        });
        // What the tunnel does: an address here is one there.
        let tunnel = self.next("bob", "ssh -N -L");
        let ends = |way: &str| {
            let (near, far) = way.split_once(":127.").expect("two addresses");
            (near.to_owned(), format!("127.{far}"))
        };
        let (near, far) = ends(&tunnel[3]);
        assert_eq!((&*near, &*tunnel[4]), (TO_ALICE, "-R"));
        let discovery = self.real("alice", &far).to_owned();
        self.stands_for("bob", &near, &discovery);
        let (near, far) = ends(&tunnel[5]);
        assert_eq!(near, TO_BOB);
        let files = self.real("bob", &far).to_owned();
        self.stands_for("alice", &near, &files);
        words
    }

    fn pair(&mut self) {
        let begun = self.run("alice", "pair initiate", "").done();
        let [token, phrase] = ["pairing_token", "confirmation_phrase"]
            .map(|name| begun[name].as_str().unwrap().to_owned());
        let typed = format!("{token}\n{phrase}\n");
        self.secrets.extend([token, phrase]);
        let confirmed = self.run("bob", "pair confirm - -", &typed).done();
        assert_eq!(confirmed["status"], "confirmed");
    }

    /// Alice shares `notes.txt`. Gives the code and the command with which Bob fetches it.
    fn share(&mut self) -> (String, Vec<String>) {
        let shared = self.run("alice", "share notes.txt", "").done();
        let code = shared["share_code"].as_str().unwrap().to_owned();
        self.secrets.insert(code.clone());
        (code, self.next("bob", "asupersync atp get - ."))
    }

    /// The transfer of the file `name`, as Alice's `atp transfer-status` shows it.
    fn status(&mut self, words: &[String], name: &str) -> Option<Value> {
        // Without an ID it shows all.
        let words = words.iter().filter(|word| *word != "TRANSFER_ID");
        let words: Vec<String> = words.cloned().collect();
        let status = self.started("alice", &words, "").end().done();
        let mut transfers = status["transfers"].as_array().unwrap().iter();
        transfers
            .find(|transfer| transfer["object_name"] == name)
            .cloned()
    }

    /// Alice begins to send the file `name` to `address`. Returns when a part of it has arrived,
    /// and gives the ID of the transfer.
    fn is_sending(
        &mut self,
        send: &[String],
        status: &[String],
        name: &str,
        address: &str,
    ) -> (Started, String) {
        let send: Vec<String> = send
            .iter()
            .map(|word| word.replace("film.mkv", name).replace(TO_BOB, address))
            .collect();
        let sending = self.started("alice", &send, "");
        let began = Instant::now();
        loop {
            if let Some(transfer) = self.status(status, name)
                && transfer["chunks_checkpointed"].as_u64().unwrap() >= 2
            {
                assert_eq!(transfer["stage"], "in_progress");
                return (
                    sending,
                    transfer["transfer_id"].as_str().unwrap().to_owned(),
                );
            }
            assert!(
                began.elapsed() < Duration::from_secs(60),
                "nothing is on its way"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// The files in Bob's inbox by name: their IDs, states and digests.
    fn inbox(&mut self, list: &[String]) -> BTreeMap<String, Value> {
        let list = self.started("bob", list, "").end().done();
        let entries = list["entries"].as_array().unwrap().iter();
        entries
            .map(|entry| {
                (
                    entry["file_name"].as_str().unwrap().to_owned(),
                    entry.clone(),
                )
            })
            .collect()
    }

    /// Ends both `atp serve`, and looks for what must not be left.
    fn close(mut self) {
        for service in self.serving.values_mut() {
            service.ask_to_stop();
        }
        for service in self.serving.values_mut() {
            service.has_stopped();
        }
        nothing_half_written(&self.root);
    }
}

fn digest_of(content: &[u8]) -> String {
    hex::encode(Sha256::digest(content))
}

/// The TCP ports on which a process listens. Only Linux tells.
fn listening_ports(process: u32) -> BTreeSet<u16> {
    let sockets = fs::read_dir(format!("/proc/{process}/fd")).unwrap();
    let sockets: BTreeSet<String> = sockets
        .filter_map(|open| fs::read_link(open.ok()?.path()).ok())
        .filter_map(|link| {
            let socket = link.to_str()?.strip_prefix("socket:[")?;
            Some(socket.strip_suffix(']')?.to_owned())
        })
        .collect();
    ["tcp", "tcp6"]
        .iter()
        .flat_map(|table| {
            let table = fs::read_to_string(format!("/proc/{process}/net/{table}"));
            let table = table.unwrap_or_default();
            let rows: Vec<Vec<String>> = table
                .lines()
                .skip(1)
                .map(|row| row.split_whitespace().map(str::to_owned).collect())
                .collect();
            rows
        })
        // The fields: 1 the address, 3 the state, 9 the inode.
        .filter(|row| row[3] == "0A" && sockets.contains(&row[9]))
        .map(|row| u16::from_str_radix(row[1].rsplit(':').next().unwrap(), 16).unwrap())
        .collect()
}

fn port_of(address: &str) -> u16 {
    address.rsplit(':').next().unwrap().parse().unwrap()
}

// ---------------------------------------------------------------------------
// E2E-ATPNET-02 and, for its commands, E2E-ATPNET-12
// ---------------------------------------------------------------------------

/// Two machines do what the page says, from the first token to the end of the services.
#[test]
fn e2e_atpnet_02_two_machines_follow_the_page() {
    const TEST: &str = "e2e_atpnet_02_two_machines_follow_the_page";
    let _alone = lock(&ONE_AT_A_TIME);
    let mut steps = Run::new("E2E-ATPNET-02", TEST);
    steps.bead = HOSTED;
    let mut two = Machines::new();

    steps.step("all", "without the new options no new port", || {
        no_new_port(&two)
    });
    let mut serve = [Vec::new(), Vec::new()];
    steps.step("all", "tokens and services", || {
        two.exchange_tokens();
        serve = two.start_services();
        let ports = two.serving.values().map(|service| {
            let named = Process::addresses(&service.ready);
            assert_eq!(named.len(), 3, "{}", service.ready);
            if cfg!(target_os = "linux") {
                let named = named.iter().map(|address| port_of(address)).collect();
                assert_eq!(listening_ports(service.child.id()), named);
            }
            named.len()
        });
        json!({ "listeners": ports.sum::<usize>() })
    });
    steps.secrets.extend(two.secrets.clone());
    steps.step("discovery", "pair", || {
        two.pair();
        Value::Null
    });
    steps.secrets.extend(two.secrets.clone());
    steps.step("discovery", "share and get", || a_shared_file(&mut two));
    steps.secrets.extend(two.secrets.clone());
    sent_files(&mut steps, &mut two, &serve[1]);
    steps.step("all", "a token opens only what the page says", || {
        what_the_common_token_opens(&mut two)
    });

    let mut words = Run::new("E2E-ATPNET-12", TEST);
    words.bead = HOSTED;
    words.secrets.clone_from(&two.secrets);
    words.step("all", "no secret in a command line", || {
        no_secret_in_a_command_line(&two)
    });
    steps.step("all", "stop", move || {
        let left = &two.page;
        assert!(left.is_empty(), "nobody ran these of the page: {left:?}");
        two.close();
        Value::Null
    });
    steps.end();
    words.end();
}

/// `atp serve` as before: it receives at one address, and nothing else listens.
fn no_new_port(two: &Machines) -> Value {
    let words = "asupersync atp serve --listen 127.0.0.1:0 --data-dir plain";
    let words: Vec<String> = words.split(' ').map(str::to_owned).collect();
    let mut service = Process::start(&mut two.command("alice", &words));
    let listens = service.address("listen_address").to_owned();
    assert_eq!(
        service.ready,
        json!({ "message": "listening", "listen_address": listens })
    );
    if cfg!(target_os = "linux") {
        let ports = listening_ports(service.child.id());
        assert_eq!(ports, BTreeSet::from([port_of(&listens)]));
    }
    service.ask_to_stop();
    service.has_stopped();
    let made = fs::read_dir(two.home("alice").join("plain")).unwrap();
    let made: Vec<_> = made.map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(made, ["inbox"]);
    json!({ "listeners": 1 })
}

fn a_shared_file(two: &mut Machines) -> Value {
    let notes = content(21, 3 * 64 * 1024 + 5);
    two.file("alice", "notes.txt", &notes);
    let (code, get) = two.share();
    let got = two.started("bob", &get, &format!("{code}\n")).end().done();
    assert_eq!(got["verified_sha256"], digest_of(&notes));
    let there = two.home("bob").join("notes.txt");
    assert!(fs::read(&there).unwrap() == notes);
    // One download is what the page says. The file must not be the reason why there is no second.
    fs::rename(&there, there.with_extension("first")).unwrap();
    let again = two.started("bob", &get, &format!("{code}\n")).end();
    assert_ne!(again.code, Some(0), "a second download");
    assert!(!there.exists(), "a second download");
    json!({ "sha256": digest_of(&notes), "second_download": again.error })
}

/// Send, inbox, resume and cancel. `serve` is the command that starts Bob's services.
fn sent_files(steps: &mut Run, two: &mut Machines, serve: &[String]) {
    let film = content(22, 5 * 64 * 1024 + 77);
    let mut words = [Vec::new(), Vec::new(), Vec::new()];
    steps.step("transfer", "send, and take it out of the inbox", || {
        two.file("alice", "film.mkv", &film);
        let send = two.next("alice", "asupersync atp send film.mkv");
        let sent = two.started("alice", &send, "").end().done();
        assert_eq!(sent["status"], "completed");
        let list = two.next("bob", "asupersync atp inbox list");
        let entry = two.inbox(&list).remove("film.mkv").expect("the film");
        assert_eq!(entry["transfer_id"], sent["transfer_id"]);
        assert_eq!(
            (&entry["state"], &entry["sha256_hex"]),
            (&json!("pending"), &json!(digest_of(&film)))
        );
        two.stands_for("bob", "TRANSFER_ID", entry["transfer_id"].as_str().unwrap());
        let accept = two.next("bob", "asupersync atp inbox accept TRANSFER_ID ~/film.mkv");
        two.started("bob", &accept, "").end().done();
        assert!(fs::read(two.home("bob").join("film.mkv")).unwrap() == film);
        words = [send, list, accept];
        json!({ "transfer_id": sent["transfer_id"], "sha256": digest_of(&film) })
    });
    let [send, list, accept] = words;
    let status = two.next("alice", "asupersync atp transfer-status TRANSFER_ID");

    let long = content(23, 2 * 1024 * 1024 + 9);
    steps.step("transfer", "the command ends by force", || {
        two.file("alice", "long.bin", &long);
        let way = SlowWay::to(two.real("alice", TO_BOB));
        let (sending, id) = two.is_sending(&send, &status, "long.bin", &way.address);
        sending.kill();
        let began = Instant::now();
        while two.status(&status, "long.bin").unwrap()["stage"] != "published" {
            assert!(began.elapsed() < Duration::from_secs(120), "it stopped");
            thread::sleep(Duration::from_millis(100));
        }
        let entry = two.inbox(&list).remove("long.bin").expect("the long file");
        assert_eq!(entry["sha256_hex"], digest_of(&long));
        json!({ "transfer_id": id, "sha256": entry["sha256_hex"] })
    });

    steps.step("transfer", "resume after a kill of the receiver", || {
        two.file("alice", "big.bin", &long);
        let way = SlowWay::to(two.real("alice", TO_BOB));
        let (sending, id) = two.is_sending(&send, &status, "big.bin", &way.address);
        two.serving.get_mut("bob").unwrap().kill();
        let sent = sending.end();
        assert_ne!(sent.code, Some(0), "nobody was there to finish it");
        assert_eq!(sent.transfer, id, "the ID to go on with");
        two.stands_for("alice", "TRANSFER_ID", &id);
        // The command as it is on the page, with the ID.
        let shown = two.started("alice", &status, "").end().done();
        assert_eq!(shown["transfers"][0]["transfer_id"], *id);
        assert_eq!(shown["transfers"][0]["stage"], "checkpointed");
        two.serve("bob", serve);
        assert_eq!(two.inbox(&list).get("big.bin"), None, "it is not complete");
        let resumed = two.run("alice", "resume TRANSFER_ID", "").done();
        assert_eq!(resumed["status"], "completed");
        let from = resumed["resumed_from_bytes"].as_u64().unwrap();
        assert!(from >= 2 * 64 * 1024, "it began again: {from}");
        assert_eq!(two.inbox(&list)["big.bin"]["transfer_id"], *id);
        two.stands_for("bob", "TRANSFER_ID", &id);
        let accept: Vec<String> = accept
            .iter()
            .map(|word| word.replace("film.mkv", "big.bin"))
            .collect();
        two.started("bob", &accept, "").end().done();
        assert!(fs::read(two.home("bob").join("big.bin")).unwrap() == long);
        json!({ "transfer_id": id, "error_code": sent.error, "resumed_from_bytes": from,
            "sha256": digest_of(&long) })
    });

    steps.step("transfer", "cancel", || {
        two.file("alice", "wrong.bin", &long);
        let way = SlowWay::to(two.real("alice", TO_BOB));
        let (sending, id) = two.is_sending(&send, &status, "wrong.bin", &way.address);
        two.stands_for("alice", "TRANSFER_ID", &id);
        let cancelled = two.run("alice", "cancel TRANSFER_ID", "").done();
        assert_eq!(cancelled["status"], "cancelled_before_publication");
        let sent = sending.end();
        assert_ne!(sent.code, Some(0), "it was cancelled");
        assert_eq!(two.inbox(&list).get("wrong.bin"), None);
        json!({ "transfer_id": id, "error_code": sent.error })
    });
}

/// What Bob gets with the token that he shares with Alice, at her services.
fn what_the_common_token_opens(two: &mut Machines) -> Value {
    let own = fs::read_to_string(two.home("alice").join("alice.token")).unwrap();
    for (path, _) in state_of(&two.home("bob")) {
        let content = fs::read(&path).unwrap();
        let has = String::from_utf8_lossy(&content).contains(own.trim());
        assert!(!has, "{} has Alice's own token", path.display());
    }
    let control = two.real("alice", "127.0.0.1:7302").to_owned();
    let discovery = two.real("bob", TO_ALICE).to_owned();
    let film = two.home("alice").join("film.mkv");
    let film = film.to_str().unwrap();
    let hers = two.real("alice", "TRANSFER_ID").to_owned();
    let send = format!("send {film} alice@127.0.0.1:1");
    let mut errors = BTreeMap::new();
    for (service, caller, words) in [
        // A name alone changes nothing.
        (&control, "alice", "transfer-status"),
        (&control, "bob", &*send),
        (&control, "bob", &*format!("resume {hers}")),
        (&control, "bob", &*format!("cancel {hers}")),
        (&discovery, "bob", &*format!("share {film}")),
        (&discovery, "bob", "pair initiate --peer-hint carol"),
    ] {
        let line = format!(
            "asupersync atp {words} --service {service} --caller {caller} \
             --auth-token-file between.token"
        );
        let line: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        let ran = two.started("bob", &line, "").end();
        assert_ne!(ran.code, Some(0), "Bob may {words}");
        let what = words.split(' ').next().unwrap();
        errors.insert(format!("{caller} {what}"), ran.error);
    }
    let errors = json!(errors);
    let expected = json!({
        "alice transfer-status": "atp_unauthenticated",
        "bob send": "atp_forbidden_hidden",
        "bob resume": "atp_forbidden_hidden",
        "bob cancel": "atp_forbidden_hidden",
        "bob share": "atp_discovery_forbidden",
        "bob pair": "atp_discovery_forbidden",
    });
    assert_eq!(errors, expected);
    json!({ "error_codes": errors })
}

fn no_secret_in_a_command_line(two: &Machines) -> Value {
    let find = |lines: &[String]| {
        let lines = lines.iter();
        let lines = lines.filter(|line| two.secrets.iter().any(|secret| line.contains(secret)));
        lines.count()
    };
    // First that this finds one. The confirmation waits for an answer of a service that is none.
    let nobody = TcpListener::bind("127.0.0.1:0").unwrap();
    let nobody = nobody.local_addr().unwrap().to_string();
    let secret = two.secrets.iter().find(|secret| secret.contains(' '));
    let secret = secret.expect("the phrase").as_str();
    let mut planted = command(&two.root, &["pair", "confirm", "atp://pair/pair_0", secret]);
    planted
        .args(["--service", &nobody, "--caller", "bob"])
        .arg("--auth-token-file")
        .arg(two.home("bob").join("between.token"));
    let planted = Started::new(planted);
    let line = planted.line.clone();
    planted.kill();
    assert_eq!(find(&[line]), 1, "it does not find a secret");

    let known = two.lines.iter().filter(|line| !line.is_empty()).count();
    // A command that ended before anybody could look had its words from the page.
    assert!(known > 20, "only {known} of {} are known", two.lines.len());
    assert_eq!(find(&two.lines), 0, "a command line has a secret");
    json!({ "command_lines": known })
}

// ---------------------------------------------------------------------------
// E2E-ATPNET-16
// ---------------------------------------------------------------------------

/// SIGTERM reaches all services while a download, a transfer between two machines, a mailbox
/// upload and a `swarm get` run. After a restart the same commands finish all four.
#[test]
fn e2e_atpnet_16_sigterm_in_the_middle_of_everything() {
    let _alone = lock(&ONE_AT_A_TIME);
    let film = content(16, 8 * 1024 * 1024 + 3);
    let mut steps = Run::new(
        "E2E-ATPNET-16",
        "e2e_atpnet_16_sigterm_in_the_middle_of_everything",
    );
    steps.bead = HOSTED;
    let mut scene = Scene::start(&film);
    let mut two = Machines::new();
    two.exchange_tokens();
    let serve = two.start_services();
    two.pair();
    two.file("alice", "notes.txt", &film);
    two.file("alice", "film.mkv", &film);
    let (code, get) = two.share();
    steps.secrets.extend(two.secrets.clone());
    let typed = format!("{code}\n");
    let send = two.next("alice", "asupersync atp send film.mkv");
    let source = scene.file("letter.bin", &film);
    let relay = scene.relay.address("listen_addr").to_owned();
    let donor = scene.donor.address("listen_addr").to_owned();

    let mut transfer = String::new();
    steps.step("all", "SIGTERM while everything runs", || {
        let download = SlowWay::to(two.real("bob", TO_ALICE));
        let delivery = SlowWay::to(two.real("alice", TO_BOB));
        let upload = SlowWay::to(&relay);
        let parts = SlowWay::to(&donor);
        let slowly = |words: &[String], on_page: &str, way: &SlowWay| -> Vec<String> {
            let words = words.iter();
            words
                .map(|word| word.replace(on_page, &way.address))
                .collect()
        };
        let running = [
            two.started("bob", &slowly(&get, TO_ALICE, &download), &typed),
            two.started("alice", &slowly(&send, TO_BOB, &delivery), ""),
            Started::new(scene.send(&upload.address, &source)),
            Started::new(scene.collect(&parts.address, "collected")),
        ];
        for way in [&download, &delivery, &upload, &parts] {
            way.is_busy();
        }
        let mut services: Vec<_> = two.serving.values_mut().collect();
        services.extend([&mut scene.relay, &mut scene.donor]);
        let asked = Instant::now();
        for service in &services {
            service.ask_to_stop();
        }
        for service in services {
            service.has_stopped();
        }
        let took = u64::try_from(asked.elapsed().as_millis()).unwrap();
        let names = ["get", "send", "mailbox send", "swarm get"];
        let ended = names.into_iter().zip(running.map(Started::end));
        let ended: BTreeMap<_, _> = ended
            .map(|(name, ran)| {
                // None was killed, and none says that it is done.
                assert!(matches!(ran.code, Some(1..)), "{name}: {:?}", ran.code);
                if name == "send" {
                    transfer.clone_from(&ran.transfer);
                }
                (name, json!([ran.code, ran.error]))
            })
            .collect();
        assert_ne!(transfer, "", "the ID to go on with");
        for path in ["notes.txt", "film.mkv"] {
            assert!(!two.home("bob").join(path).exists(), "{path} is there");
        }
        assert!(!scene.root.join("collected/sealed.bin").exists());
        json!({ "all_stopped_ms": took, "ended": ended })
    });

    steps.step("all", "after a restart all four are finished", || {
        two.serve("alice", &serve[0]);
        two.serve("bob", &serve[1]);
        scene.relay = Scene::serve_relay(&scene.root, &relay);
        scene.donor = Scene::serve_donor(&scene.root, &donor);
        two.started("bob", &get, &typed).end().done();
        assert!(fs::read(two.home("bob").join("notes.txt")).unwrap() == film);

        let resume = format!(
            "asupersync atp resume {transfer} --remote-data-addr {TO_BOB} \
             --service 127.0.0.1:7302 --caller alice --auth-token-file alice.token \
             --timeout-ms 60000"
        );
        let resume: Vec<String> = resume.split_whitespace().map(str::to_owned).collect();
        let resumed = two.started("alice", &resume, "").end().done();
        let from = resumed["resumed_from_bytes"].as_u64().unwrap();
        assert!(from > 0, "it began again");
        let list = two.next("bob", "asupersync atp inbox list");
        assert_eq!(two.inbox(&list)["film.mkv"]["sha256_hex"], digest_of(&film));

        let sent = run(scene.send(&relay, &source)).done();
        let id = sent["transfer_id"].as_str().unwrap();
        run(scene.receive(&relay, id, "mail")).done();
        assert!(fs::read(scene.root.join("mail/letter.bin")).unwrap() == film);
        run(scene.collect(&donor, "collected")).done();
        assert!(fs::read(scene.root.join("collected/sealed.bin")).unwrap() == film);
        json!({ "sha256": digest_of(&film), "resumed_from_bytes": from })
    });
    steps.step("all", "nothing is left", move || {
        two.close();
        scene.close();
        Value::Null
    });
    steps.end();
}

// ---------------------------------------------------------------------------
// E2E-ATPNET-03
// ---------------------------------------------------------------------------

/// On each of the services somebody in the middle repeats sessions and requests, alters answers and
/// adds bytes. The control of every step is the honest session through the same middle.
#[test]
fn e2e_atpnet_03_nobody_in_the_middle_can_repeat_or_alter_anything() {
    let _alone = lock(&ONE_AT_A_TIME);
    let letter = content(3, 5 * CHUNK + 77);
    let scene = Scene::start(&letter);
    let mut run = Run::new(
        "E2E-ATPNET-03",
        "e2e_atpnet_03_nobody_in_the_middle_can_repeat_or_alter_anything",
    );
    between_callers_and_discovery(&mut run, &scene, &letter);
    between_callers_and_the_transfer_service(&mut run, &scene, &letter);
    between_two_transfer_services(&mut run, &scene);
    between_peers_and_the_relay(&mut run, &scene, &letter);
    between_a_receiver_and_a_donor(&mut run, &scene, &letter);
    run.step("all", "nothing is left", move || {
        scene.close();
        Value::Null
    });
    run.end();
}

fn between_callers_and_discovery(steps: &mut Run, scene: &Scene, letter: &[u8]) {
    const SERVICE: &str = "discovery";
    let state = scene.root.join("discovery");
    let middle = Middle::before(scene.discovery());
    let source = scene.file("shared.bin", letter);
    let mut code = String::new();
    let mut sessions = Vec::new();
    steps.step(SERVICE, "an honest session", || {
        let share = ["share", source.to_str().unwrap(), "--policy", "open"];
        let mut share = scene.ask(scene.discovery(), "alice", &share);
        share.args(["--max-downloads", "100"]);
        code = run(share).done()["share_code"].as_str().unwrap().to_owned();
        let get = scene.get(&middle.address, &code, "got-honest");
        let (got, carried) = middle.during(Act::PassOn, || run(get));
        got.done();
        let file = scene.root.join("got-honest/shared.bin");
        assert!(fs::read(file).unwrap() == letter, "another content");
        sessions = carried;
        json!({ "bytes_wire": sessions[0].bytes(), "bytes_disk": letter.len() })
    });
    steps.step(SERVICE, "a session said again", || {
        middle.say_again(&sessions, &state);
        json!({ "sessions": sessions.len() })
    });
    steps.step(SERVICE, "a request sent twice", || {
        let get = scene.get(&middle.address, &code, "got-twice");
        let ran = middle.repeat(|| run(get));
        assert_ne!(ran.code, Some(0));
        json!({ "error_code": ran.error })
    });
    // The first answer describes the file, the second is its first piece.
    for (which, step) in [(0, "an altered answer"), (1, "an altered piece")] {
        steps.step(SERVICE, step, || {
            let to = format!("got-altered-{which}");
            let get = scene.get(&middle.address, &code, &to);
            let (ran, _) = middle.during(Act::Alter(which), || run(get));
            assert_eq!(ran.error, "atp_integrity_failed", "{}", ran.detail);
            assert!(state_of(&scene.root.join(to)).is_empty(), "a file came");
            json!({ "error_code": ran.error })
        });
    }
}

fn between_callers_and_the_transfer_service(steps: &mut Run, scene: &Scene, letter: &[u8]) {
    const SERVICE: &str = "transfer-control";
    let state = scene.root.join("sending");
    let middle = Middle::before(scene.sending());
    let source = scene.file("ordered.bin", letter);
    let mut sessions = Vec::new();
    steps.step(SERVICE, "an honest session", || {
        let start = || start_transfer(&middle.address, "ordered", &source, scene.data());
        let (done, carried) = middle.during(Act::PassOn, start);
        assert!(published(&done.unwrap()) == letter, "another content");
        sessions = carried;
        json!({ "transfer_id": "ordered", "bytes_wire": sessions[0].bytes() })
    });
    steps.step(SERVICE, "a session said again", || {
        middle.say_again(&sessions, &state);
        json!({ "sessions": sessions.len() })
    });
    steps.step(SERVICE, "a request sent twice", || {
        let resume = scene.ask(&middle.address, "alice", &["resume", "ordered"]);
        let ran = middle.repeat(|| run(resume));
        assert_ne!(ran.code, Some(0));
        json!({ "transfer_id": "ordered", "error_code": ran.error })
    });
    steps.step(SERVICE, "an altered answer", || {
        let status = scene.ask(&middle.address, "alice", &["transfer-status"]);
        let (ran, _) = middle.during(Act::Alter(0), || run(status));
        // What the service did is not known then, and the command says how to find out.
        assert_eq!(ran.error, "atp_service_lost_reply", "{}", ran.detail);
        json!({ "error_code": ran.error })
    });
}

fn between_two_transfer_services(steps: &mut Run, scene: &Scene) {
    const SERVICE: &str = "transfer-data";
    let state = scene.root.join("receiving");
    let middle = Middle::before(scene.data());
    let letter = content(4, 8 * CHUNK);
    let source = scene.file("streamed.bin", &letter);
    let start = |id: &str| start_transfer(scene.sending(), id, &source, &middle.address);
    let not_published = |id: &str| {
        let published = state.join("published").join(id);
        assert!(state_of(&published).is_empty(), "{id} was published");
    };
    let mut sessions = Vec::new();
    steps.step(SERVICE, "an honest session", || {
        let (done, carried) = middle.during(Act::PassOn, || start("honest"));
        assert!(published(&done.unwrap()) == letter, "another content");
        sessions = carried;
        json!({ "transfer_id": "honest", "bytes_wire": sessions[0].bytes() })
    });
    steps.step(SERVICE, "a session said again", || {
        middle.say_again(&sessions, &state);
        json!({ "sessions": sessions.len() })
    });
    steps.step(SERVICE, "a request sent twice", || {
        let error = refusal(middle.repeat(|| start("twice")));
        not_published("twice");
        json!({ "transfer_id": "twice", "error_code": error })
    });
    // The first answer says what the receiver has, the second that it stored a piece, and the last
    // that it published the file.
    for (which, id) in [(0, "altered-0"), (1, "altered-1"), (9, "altered-9")] {
        steps.step(SERVICE, &format!("answer {which} altered"), || {
            let (outcome, _) = middle.during(Act::Alter(which), || start(id));
            let error = refusal(outcome);
            assert_eq!(error, "atp_integrity_failed");
            if which < 9 {
                not_published(id);
            }
            json!({ "transfer_id": id, "error_code": error })
        });
    }

    // One transfer that is broken off twice, and then arrives whole.
    let partial = || fs::read(only_file(&state.join("staging"), "broken")).unwrap();
    steps.step(SERVICE, "bytes that the sender did not send", || {
        let (outcome, _) = middle.during(Act::AddPiece, || start("broken"));
        let error = refusal(outcome);
        assert!(partial() == letter[..CHUNK], "more than the first piece");
        json!({ "transfer_id": "broken", "error_code": error, "bytes_disk": CHUNK })
    });
    let resume = |force: bool| {
        let to = ["resume", "broken", "--remote-data-addr", &middle.address];
        let mut resume = scene.ask(scene.sending(), "alice", &to);
        resume.args(force.then_some("--force"));
        resume
    };
    steps.step(SERVICE, "an old order to begin again", || {
        let (ran, carried) = middle.during(Act::BreakAt(2), || run(resume(true)));
        assert_ne!(ran.code, Some(0));
        assert!(partial() == letter[..2 * CHUNK], "not the first two pieces");
        let offer = String::from_utf8_lossy(&carried[0].requests[0].body).into_owned();
        assert!(offer.contains("\"force_restart\":true"), "not that order");
        middle.say_again(&carried, &state);
        assert!(partial() == letter[..2 * CHUNK], "it began again");
        json!({ "transfer_id": "broken", "bytes_disk": 2 * CHUNK })
    });
    steps.step(SERVICE, "the rest of an interrupted transfer", || {
        let done = run(resume(false)).done();
        assert_eq!(done["status"], "completed");
        assert_eq!(done["resumed_from_bytes"], 2 * CHUNK);
        assert_eq!(done["publication_count"], 1);
        let file = done["published_path"].as_str().unwrap();
        assert!(fs::read(file).unwrap() == letter, "another content");
        json!({ "transfer_id": "broken", "bytes_disk": letter.len() })
    });
}

fn between_peers_and_the_relay(steps: &mut Run, scene: &Scene, letter: &[u8]) {
    const SERVICE: &str = "relay";
    let state = scene.root.join("relay");
    let middle = Middle::before(scene.relay.address("listen_addr"));
    // The relay knows a file by its content, so every step sends another one.
    let file = |name: &str| {
        let source = scene.root.join(name);
        fs::write(&source, [name.as_bytes(), letter].concat()).unwrap();
        source
    };
    let mut sent = Vec::new();
    let mut fetched = Vec::new();
    steps.step(SERVICE, "an honest session", || {
        let source = file("mail-honest");
        let send = scene.send(&middle.address, &source);
        let (ran, carried) = middle.during(Act::PassOn, || run(send));
        let id = ran.done()["transfer_id"].as_str().unwrap().to_owned();
        sent = carried;
        let receive = scene.receive(&middle.address, &id, "mail");
        let (ran, carried) = middle.during(Act::PassOn, || run(receive));
        ran.done();
        fetched = carried;
        let arrived = fs::read(scene.root.join("mail/mail-honest")).unwrap();
        assert!(arrived == fs::read(source).unwrap(), "another content");
        let kept = settled(&state).into_keys();
        let chunks = kept.filter(|path| path.extension().is_some_and(|end| end == "sealed"));
        let chunks = chunks.count();
        assert_eq!(chunks, 0, "the relay keeps chunks of a finished transfer");
        json!({ "transfer_id": id, "chunk_count": chunks, "bytes_wire": sent[0].bytes() })
    });
    steps.step(SERVICE, "a session said again", || {
        middle.say_again(&sent, &state);
        middle.say_again(&fetched, &state);
        json!({ "sessions": sent.len() + fetched.len() })
    });
    steps.step(SERVICE, "a request sent twice", || {
        let send = scene.send(&middle.address, &file("mail-twice"));
        let ran = middle.repeat(|| run(send));
        assert_ne!(ran.code, Some(0));
        json!({ "error_code": ran.error })
    });
    // The last answer to a sender says that the relay accepted the file.
    for (from_the_end, step) in [(false, "an altered answer"), (true, "\"accepted\" altered")] {
        steps.step(SERVICE, step, || {
            let last = sent[0].answers.len() - 1;
            let which = if from_the_end { last } else { 0 };
            let send = scene.send(&middle.address, &file(&format!("mail-altered-{which:02}")));
            let (ran, _) = middle.during(Act::Alter(which), || run(send));
            assert_eq!(ran.error, "atp_integrity_failed", "{}", ran.detail);
            json!({ "error_code": ran.error, "answer": which })
        });
    }
    steps.step(SERVICE, "\"accepted\" from an old session", || {
        let before = settled(&state);
        let old = sent[0].answers.clone();
        let send = scene.send(&middle.address, &file("mail-swallowed"));
        let (ran, carried) = middle.during(Act::AnswerWith(old), || run(send));
        assert_eq!(ran.error, "atp_integrity_failed", "{}", ran.detail);
        assert_eq!(carried[0].requests.len(), 1, "the first old answer counted");
        assert!(settled(&state) == before, "the relay heard of it");
        json!({ "error_code": ran.error })
    });
    steps.step(SERVICE, "an upload of 31 MiB", || {
        let source = scene.root.join("mail-large");
        fs::write(&source, content(5, 31 * 1024 * 1024)).unwrap();
        let mut send = scene.send(&middle.address, &source);
        send.args(["--chunk-size", "262144"]);
        let (ran, carried) = middle.during(Act::PassOn, || run(send));
        ran.done();
        assert!(carried.len() < 10, "{} connections", carried.len());
        let bytes: usize = carried.iter().map(Carried::bytes).sum();
        let requests: usize = carried.iter().map(|session| session.requests.len()).sum();
        assert!(requests > 124, "{requests} requests for 124 chunks");
        json!({ "connections": carried.len(), "requests": requests, "bytes_wire": bytes })
    });
}

fn between_a_receiver_and_a_donor(steps: &mut Run, scene: &Scene, letter: &[u8]) {
    const SERVICE: &str = "swarm-donor";
    let middle = Middle::before(scene.donor.address("listen_addr"));
    let mut sessions = Vec::new();
    steps.step(SERVICE, "an honest session", || {
        let collect = scene.collect(&middle.address, "swarm-honest");
        let (ran, carried) = middle.during(Act::PassOn, || run(collect));
        ran.done();
        let arrived = fs::read(scene.root.join("swarm-honest/sealed.bin")).unwrap();
        assert!(arrived == letter, "another content");
        sessions = carried;
        json!({ "transfer_id": scene.sealed, "bytes_wire": sessions[0].bytes() })
    });
    steps.step(SERVICE, "a session said again", || {
        // The only state of a donor is the file that it was started with.
        middle.say_again(&sessions, &scene.root.join("keys"));
        json!({ "sessions": sessions.len() })
    });
    steps.step(SERVICE, "a request sent twice", || {
        let collect = scene.collect(&middle.address, "swarm-twice");
        let ran = middle.repeat(|| run(collect));
        assert_ne!(ran.code, Some(0));
        json!({ "error_code": ran.error })
    });
    // The first answer describes the file, the second is a chunk.
    for (which, step) in [(0, "an altered answer"), (1, "an altered chunk")] {
        steps.step(SERVICE, step, || {
            let to = format!("swarm-altered-{which}");
            let collect = scene.collect(&middle.address, &to);
            let (ran, _) = middle.during(Act::Alter(which), || run(collect));
            assert_eq!(ran.error, "atp_integrity_failed", "{}", ran.detail);
            assert!(state_of(&scene.root.join(to)).is_empty(), "a file came");
            json!({ "error_code": ran.error })
        });
    }
}

// ---------------------------------------------------------------------------
// E2E-ATPNET-04
// ---------------------------------------------------------------------------

/// Callers with a token get no more than what they were given.
#[test]
fn e2e_atpnet_04_callers_get_only_what_they_may_have() {
    let _alone = lock(&ONE_AT_A_TIME);
    let scene = Scene::start(b"not used here");
    let mut run = Run::new(
        "E2E-ATPNET-04",
        "e2e_atpnet_04_callers_get_only_what_they_may_have",
    );
    twenty_at_once(&mut run, &scene);
    a_token_without_its_phrase(&mut run, &scene);
    paths_out_of_the_roots(&mut run, &scene);
    let in_memory = Scene::start_in_memory(b"not used here");
    a_cancel_while_it_runs(&mut run, &in_memory);
    run.step("all", "nothing is left", move || {
        scene.close();
        in_memory.close();
        Value::Null
    });
    run.end();
}

fn twenty_at_once(steps: &mut Run, scene: &Scene) {
    let letter = content(6, 1024 * 1024);
    let source = scene.file("wanted.bin", &letter);
    // The second one is the control.
    for (places, step) in [(1, "20 get a share for one"), (20, "20 get a share for 20")] {
        steps.step("discovery", step, || {
            let share = ["share", source.to_str().unwrap(), "--policy", "open"];
            let mut share = scene.ask(scene.discovery(), "alice", &share);
            share.args(["--max-downloads", &places.to_string()]);
            let shared = run(share).done();
            let code = shared["share_code"].as_str().unwrap();
            let to = |number: usize| format!("share-for-{places}-{number}");
            let started: Vec<Started> = (0..20)
                .map(|number| {
                    let mut get = scene.get(scene.discovery(), code, &to(number));
                    get.args(["--timeout-ms", "60000"]);
                    Started::new(get)
                })
                .collect();
            let mut arrived = 0;
            for (number, started) in started.into_iter().enumerate() {
                let ran = started.end();
                let file = scene.root.join(to(number)).join("wanted.bin");
                if ran.code == Some(0) {
                    arrived += 1;
                    assert!(fs::read(file).unwrap() == letter, "another content");
                } else {
                    assert_eq!(ran.error, "atp_quota_exceeded", "{}", ran.detail);
                    assert!(!file.exists(), "a refused one has the file");
                }
            }
            assert_eq!(arrived, places, "files that arrived");
            json!({ "places": places, "arrived": arrived })
        });
    }
}

/// The phrase of a pairing, for somebody who has its token and knows the way in which it used to be
/// made: both came from one digest of what others know or can try.
fn phrase_from(token: &str, owner_tag: &str) -> Option<String> {
    const WORDS: [&str; 32] = [
        "amber", "atlas", "birch", "cedar", "coral", "delta", "ember", "flint", "grove", "haven",
        "ivory", "jasper", "kelp", "larch", "maple", "north", "ochre", "pearl", "quartz", "ridge",
        "sable", "taper", "umber", "verge", "willow", "xenon", "yarrow", "zenith", "acorn",
        "basalt", "cinder", "dune",
    ];
    let id = token
        .strip_prefix("atp://pair/pair_")?
        .split('/')
        .next()
        .map(hex::decode)?
        .ok()?;
    let now = UNIX_EPOCH.elapsed().unwrap().as_secs();
    let seeds = (now - 30..=now).flat_map(|second| (0..300).map(move |file| (second, file)));
    seeds
        .map(|(second, file)| Sha256::digest(format!("pair:{owner_tag}:{second}:{file}:bob")))
        .find(|digest| id == digest[..8])
        .map(|digest| {
            let words = [8, 9, 10].map(|at| WORDS[usize::from(digest[at]) % WORDS.len()]);
            words.join(" ")
        })
}

fn a_token_without_its_phrase(steps: &mut Run, scene: &Scene) {
    let service = scene.discovery();
    let initiate = || {
        let pair = ["pair", "initiate", "--peer-hint", "bob"];
        let begun = run(scene.ask(service, "alice", &pair)).done();
        ["pairing_token", "confirmation_phrase"].map(|name| begun[name].as_str().unwrap().into())
    };
    let confirm = |token: &str, phrase: &str| {
        let pair = ["pair", "confirm", token, phrase];
        run(scene.ask(service, "bob", &pair))
    };
    // No text of this step may show the phrase.
    steps.step("discovery", "the token alone does not pair", || {
        let [token, phrase]: [String; 2] = initiate();
        let guess = phrase_from(&token, &accounts()[0].peer_tag());
        assert!(guess.is_none_or(|guess| guess != phrase), "it follows");
        let list = run(scene.ask(service, "bob", &["pair", "list", "--detailed"])).done();
        assert!(!list.to_string().contains(&phrase), "the list tells it");
        let mut errors = Vec::new();
        for wrong in ["amber", "atlas", "birch", "cedar"] {
            let ran = confirm(&token, &[wrong; 4].join(" "));
            assert_ne!(ran.code, Some(0), "a wrong phrase pairs");
            errors.push(ran.error);
        }
        let mismatch = "atp_pair_confirmation_mismatch";
        assert_eq!(errors[..3], [mismatch; 3]);
        // The session is over now, also for the right phrase.
        let ran = confirm(&token, &phrase);
        assert_eq!(ran.error, "atp_discovery_invalid_state");
        assert_eq!(errors[3], ran.error);
        let list = run(scene.ask(service, "alice", &["pair", "list"])).done();
        assert_eq!(list["accepted_peers"], json!([]), "somebody was paired");
        json!({ "attempts": errors.len() + 1, "error_code": ran.error })
    });
    steps.step("discovery", "the token with its phrase pairs", || {
        let [token, phrase]: [String; 2] = initiate();
        assert_eq!(confirm(&token, &phrase).done()["status"], "confirmed");
        Value::Null
    });
}

fn paths_out_of_the_roots(steps: &mut Run, scene: &Scene) {
    let outside = scene.root.join("outside");
    fs::create_dir(&outside).unwrap();
    let secret = b"nobody was given this";
    let plan = outside.join("plan.txt");
    fs::write(&plan, secret).unwrap();
    let (files, accepted) = (scene.root.join("files"), scene.root.join("accepted"));
    symlink(&outside, files.join("way-out")).unwrap();
    symlink(&plan, files.join("plan-link.txt")).unwrap();
    symlink(&outside, accepted.join("way-out")).unwrap();
    let letter = b"this is for Bob";
    let given = scene.file("given.txt", letter);
    let start = |id: &str, source: &Path| {
        let sent = start_transfer(scene.sending(), id, source, scene.data());
        sent.map(|done| published(&done))
    };

    steps.step("transfer-control", "a file outside of the root", || {
        let ways = [
            (plan.clone(), "atp_forbidden_hidden"),
            (files.join("way-out/plan.txt"), "atp_forbidden_hidden"),
            (files.join("plan-link.txt"), "atp_forbidden_hidden"),
            (files.join("../outside/plan.txt"), "invalid_argument"),
        ];
        for (number, (way, expected)) in ways.iter().enumerate() {
            let way = way.strip_prefix(&scene.root).unwrap();
            let sent = start(&format!("out-{number}"), &scene.root.join(way));
            let error = sent.expect_err("it was sent").cli_error_type();
            assert_eq!(error, *expected, "{}", way.display());
        }
        let digest = hex::encode(Sha256::digest(secret));
        for service in ["sending", "receiving"] {
            let copy = settled(&scene.root.join(service));
            assert!(!copy.values().any(|one| *one == digest), "a copy is left");
        }
        json!({ "ways": ways.len() })
    });
    // Alice puts a file into Bob's inbox, and he names the place for it.
    let accept = |id: &str, to: &Path| {
        let (peer, token) = PEERS[0];
        let stage = ControlRequest::StageInboxEntry(StageInboxEntryRequest {
            transfer_id: id.to_owned(),
            recipient: "bob".to_owned(),
            source_peer: "alice".to_owned(),
            file_name: "given.txt".to_owned(),
            source_path: given.clone(),
            expires_at_epoch_secs: None,
        });
        AtpTransferClient::new(scene.receiving(), peer, token)
            .call(&format!("stage-{id}"), &stage)
            .unwrap();
        let accept = ["inbox", "accept", id, to.to_str().unwrap()];
        run(scene.ask(scene.receiving(), "bob", &accept))
    };
    steps.step("transfer-control", "a place outside of the root", || {
        let ways = [outside.join("new.txt"), accepted.join("way-out/new.txt")];
        for (number, way) in ways.iter().enumerate() {
            let ran = accept(&format!("place-{number}"), way);
            assert_eq!(ran.error, "atp_forbidden_hidden", "{}", ran.detail);
        }
        let left = state_of(&outside).into_keys();
        assert_eq!(left.collect::<Vec<_>>(), [plan.clone()]);
        json!({ "ways": ways.len() })
    });
    steps.step("transfer-control", "a file and a place inside", || {
        assert_eq!(start("inside", &given).unwrap(), letter);
        let to = accepted.join("new.txt");
        accept("place-inside", &to).done();
        assert_eq!(fs::read(to).unwrap(), letter);
        Value::Null
    });
}

/// A slow way to a service: 8 KiB each 25 ms.
struct SlowWay {
    address: String,
    /// How many bytes took it, in both directions together.
    passed: Arc<AtomicU64>,
    /// While this is set, nothing gets through.
    blocked: Arc<AtomicBool>,
}

impl SlowWay {
    fn to(service: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let passed = Arc::new(AtomicU64::new(0));
        let blocked = Arc::new(AtomicBool::new(false));
        let service = service.to_owned();
        let count = Arc::clone(&passed);
        let closed = Arc::clone(&blocked);
        thread::spawn(move || {
            for caller in listener.incoming().map_while(Result::ok) {
                // While the service is away, the way ends here.
                let Ok(service) = TcpStream::connect(&service) else {
                    continue;
                };
                let up = (caller.try_clone().unwrap(), service.try_clone().unwrap());
                for (mut from, mut to) in [up, (service, caller)] {
                    let count = Arc::clone(&count);
                    let closed = Arc::clone(&closed);
                    thread::spawn(move || {
                        let mut part = [0_u8; 8 * 1024];
                        while let Ok(read @ 1..) = from.read(&mut part) {
                            thread::sleep(Duration::from_millis(25));
                            while closed.load(Ordering::Relaxed) {
                                thread::sleep(Duration::from_millis(5));
                            }
                            if to.write_all(&part[..read]).is_err() {
                                break;
                            }
                            count.fetch_add(read as u64, Ordering::Relaxed);
                        }
                        let _ = to.shutdown(Shutdown::Both);
                        let _ = from.shutdown(Shutdown::Both);
                    });
                }
            }
        });
        Self {
            address,
            passed,
            blocked,
        }
    }

    /// Waits until a good part of a file is on its way.
    fn is_busy(&self) {
        let began = Instant::now();
        while self.passed.load(Ordering::Relaxed) < 200 * 1024 {
            assert!(began.elapsed() < Duration::from_secs(60), "nothing comes");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn a_cancel_while_it_runs(steps: &mut Run, scene: &Scene) {
    const SOON: Duration = Duration::from_secs(1);
    let source = scene.file("long.bin", &content(7, 4 * 1024 * 1024));
    let way = SlowWay::to(scene.data());
    let (peer, token) = PEERS[0];
    let service = scene.sending();
    let client = AtpTransferClient::new(service, peer, token);
    steps.step("transfer-control", "a cancel while the file runs", || {
        let (answer, took, outcome, chunks) = thread::scope(|scope| {
            let sending = scope.spawn(|| start_transfer(service, "long", &source, &way.address));
            // It has to be on its way. That the service says so in time is a part of the test.
            let began = Instant::now();
            let chunks = loop {
                let asked = Instant::now();
                let status = ControlRequest::TransferStatus {
                    transfer_id: None,
                    explain: false,
                };
                let status = client.call("look", &status).unwrap();
                let took = asked.elapsed();
                assert!(took < SOON, "the status took {took:?}");
                let ControlResponse::TransferStatus(status) = status else {
                    panic!("not the answer to a question for the status");
                };
                let of_it = status
                    .transfers
                    .iter()
                    .find(|one| one.transfer_id == "long");
                if let Some(running) = of_it.filter(|one| one.chunks_checkpointed >= 3) {
                    assert_eq!(running.stage, "in_progress");
                    break running.chunks_checkpointed;
                }
                assert!(began.elapsed() < Duration::from_secs(30), "it does not run");
                thread::sleep(Duration::from_millis(20));
            };
            let cancel = ControlRequest::Cancel {
                transfer_id: "long".to_owned(),
                reason: "changed my mind".to_owned(),
                force: false,
            };
            // The receiver cannot be told now. A service that waits for the end of the transfer gives
            // it a second for that, and then its own answer is late.
            way.blocked.store(true, Ordering::Relaxed);
            let asked = Instant::now();
            let answer = client.call("stop", &cancel);
            let took = asked.elapsed();
            way.blocked.store(false, Ordering::Relaxed);
            (answer, took, sending.join().unwrap(), chunks)
        });
        let ControlResponse::Cancel(cancelled) = answer.unwrap() else {
            panic!("not the answer to a cancel");
        };
        assert_eq!(cancelled.status, "cancelled_before_publication");
        assert!(took < SOON, "the cancel took {took:?}");
        let error = refusal(outcome);
        assert_eq!(error, "atp_invalid_state_transition");
        let there = state_of(&scene.root.join("receiving/published/long"));
        assert!(there.is_empty(), "it was published");
        let took = u64::try_from(took.as_millis()).unwrap();
        json!({ "transfer_id": "long", "stage": "in_progress", "chunk_count": chunks,
            "answer_ms": took, "error_code": error,
            "files_in_memory": scene.root.starts_with(MEMORY) })
    });
}

// ---------------------------------------------------------------------------
// E2E-ATPNET-05
// ---------------------------------------------------------------------------

/// Forty connections that only take up room do not keep an honest caller waiting, and no service
/// keeps them for long.
#[test]
fn e2e_atpnet_05_bad_connections_hold_nobody_up() {
    let _alone = lock(&ONE_AT_A_TIME);
    let letter = content(8, 3 * CHUNK);
    let scene = Scene::start(&letter);
    let mut run_ = Run::new(
        "E2E-ATPNET-05",
        "e2e_atpnet_05_bad_connections_hold_nobody_up",
    );
    let source = scene.file("urgent.bin", &letter);
    let mut honest = |service: &str, address: &str, work: &dyn Fn() -> Duration| {
        run_.step(service, "forty bad connections", || besieged(address, work));
    };
    honest("discovery", scene.discovery(), &|| {
        let list = scene.ask(scene.discovery(), "bob", &["pair", "list"]);
        in_time(run(list))
    });
    honest("transfer-control", scene.sending(), &|| {
        let status = scene.ask(scene.sending(), "alice", &["transfer-status"]);
        in_time(run(status))
    });
    honest("transfer-data", scene.data(), &|| {
        let began = Instant::now();
        let sent = start_transfer(scene.sending(), "urgent", &source, scene.data());
        assert!(published(&sent.unwrap()) == letter, "another content");
        began.elapsed()
    });
    let relay = scene.relay.address("listen_addr");
    honest("relay", relay, &|| in_time(run(scene.send(relay, &source))));
    let donor = scene.donor.address("listen_addr");
    honest("swarm-donor", donor, &|| {
        let took = in_time(run(scene.collect(donor, "urgent")));
        let arrived = fs::read(scene.root.join("urgent/sealed.bin")).unwrap();
        assert!(arrived == letter, "another content");
        took
    });
    run_.step("all", "nothing is left", move || {
        scene.close();
        Value::Null
    });
    run_.end();
}

/// How long a command took that had to succeed. Its own limits apply.
fn in_time(ran: Ran) -> Duration {
    let took = ran.took;
    ran.done();
    took
}

/// Runs `honest` while twenty connections say nothing to the service and twenty others one byte a
/// second.
fn besieged(service: &str, honest: impl FnOnce() -> Duration) -> Value {
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let mut crowd: Vec<TcpStream> = (0..40).map(|_| connect(service)).collect();
    for stream in &mut crowd {
        // Without this the connections might only be waiting for the service to accept them.
        read_greeting(stream).expect("the service takes the connection");
        // A name of 255 bytes, of which few will ever come.
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
    }
    let (silent, slow) = crowd.split_at(20);
    let over = AtomicBool::new(false);
    let (took, longest) = thread::scope(|scope| {
        let stop = Stop(&over);
        scope.spawn(|| {
            for tenth in 0_u32.. {
                if over.load(Ordering::Relaxed) {
                    break;
                }
                if tenth.is_multiple_of(10) {
                    for mut stream in slow {
                        let _ = stream.write_all(&[255]);
                    }
                }
                thread::sleep(Duration::from_millis(100));
            }
        });
        let began = Instant::now();
        let took = honest();
        for (number, mut stream) in silent.iter().chain(slow).enumerate() {
            let waiting = Instant::now();
            let end = loop {
                match stream.read(&mut [0]) {
                    // A signal ends a read that has a time limit. The limit stays the same.
                    Err(error)
                        if error.kind() == ErrorKind::Interrupted
                            && waiting.elapsed() < Duration::from_secs(20) => {}
                    end => break end,
                }
            };
            match end {
                Ok(0) => {}
                Err(error) if error.kind() == ErrorKind::ConnectionReset => {}
                other => panic!("bad connection {number} is still there: {other:?}"),
            }
        }
        drop(stop);
        (took, began.elapsed())
    });
    let milliseconds = |time: Duration| u64::try_from(time.as_millis()).unwrap();
    json!({
        "connections": crowd.len(),
        "honest_ms": milliseconds(took),
        "all_closed_ms": milliseconds(longest),
    })
}
