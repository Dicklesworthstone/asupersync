//! The ATP services between processes: somebody who sees and changes every byte, callers who want
//! more than they may have, and connections that only take up room.
//!
//! The relay and the donor are the commands of `asupersync`, and so is every client that has a
//! command. No command starts the discovery and the transfer service yet
//! (asupersync-bi2462.231.1), so this program starts itself again as their host. Each step prints a
//! row behind `E2E_ROW `, one JSON object. Suite: asupersync-bi2462.294.10; its other scenarios
//! join this file together with the repairs that they prove.

#![cfg(all(feature = "cli", unix))]

use asupersync::atp::discovery_service::{
    AtpDiscoveryService, DiscoveryPeerAccount, DiscoveryServiceConfig,
};
use asupersync::atp::transfer_service::{
    AtpTransferClient, AtpTransferService, CallerCredential, ControlRequest, ControlResponse,
    StageInboxEntryRequest, StartTransferRequest, TransferOperationResponse, TransferServiceConfig,
    TransferServiceError,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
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
/// For a process that should have ended long ago.
const PATIENT: Duration = Duration::from_secs(300);

/// The scenarios start processes and hold time limits, so they do not run beside each other.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// The host of the services that no command starts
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
}

impl Process {
    fn start(command: &mut Command) -> Self {
        let command = command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.spawn().expect("start a service");
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut process = Self {
            input: child.stdin.take(),
            child,
            ready: Value::Null,
        };
        let (tell, heard) = mpsc::channel();
        thread::spawn(move || {
            for line in output.lines().map_while(Result::ok) {
                let said = line.find('{').map(|at| serde_json::from_str(&line[at..]));
                if let Some(Ok(said @ Value::Object(_))) = said
                    && said["status"] == "listening"
                {
                    let _ = tell.send(said);
                }
            }
        });
        let ready = heard.recv_timeout(Duration::from_secs(90));
        process.ready = ready.expect("the service listens");
        process
    }

    fn address(&self, field: &str) -> &str {
        self.ready[field].as_str().expect("an address")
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

// ---------------------------------------------------------------------------
// The commands
// ---------------------------------------------------------------------------

/// How a command ended.
struct Ran {
    code: Option<i32>,
    said: Value,
    /// The type of its error.
    error: String,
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
struct Started(Child, Instant);

impl Started {
    fn new(mut command: Command) -> Self {
        let command = command.stdin(Stdio::null()).stdout(Stdio::piped());
        let child = command.stderr(Stdio::piped()).spawn();
        Self(child.expect("start asupersync"), Instant::now())
    }

    /// Its output fits into a pipe, so nobody has to read it before the end.
    fn end(mut self) -> Ran {
        while self.0.try_wait().expect("wait for asupersync").is_none() {
            if self.1.elapsed() > PATIENT {
                let _ = self.0.kill();
                let _ = self.0.wait();
                panic!("a command had not ended after {PATIENT:?}");
            }
            thread::sleep(Duration::from_millis(5));
        }
        let took = self.1.elapsed();
        let output = self.0.wait_with_output().expect("the output of asupersync");
        let detail = String::from_utf8_lossy(&output.stderr).into_owned();
        let last = detail.trim().lines().last().unwrap_or_default();
        let error: Value = serde_json::from_str(detail.trim())
            .or_else(|_| serde_json::from_str(last))
            .unwrap_or_default();
        Ran {
            code: output.status.code(),
            said: serde_json::from_slice(&output.stdout).unwrap_or_default(),
            error: error["type"].as_str().unwrap_or_default().to_owned(),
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
        let dir = TempDir::new().unwrap();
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
        let mut relay = command(&root, &["relay", "serve", "--listen", "127.0.0.1:0"]);
        relay
            .args(["--profile", "relay-mailbox", "--data-dir"])
            .arg(root.join("relay"))
            .arg("--accounts")
            .arg(&accounts);
        let relay = Process::start(&mut relay);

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
        let mut donor = command(&root, &["swarm", "donor", "--listen", "127.0.0.1:0"]);
        donor
            .arg("--dataset")
            .arg(root.join("sealed.dataset"))
            .arg("--accounts")
            .arg(&accounts);
        Self {
            host,
            relay,
            donor: Process::start(&mut donor),
            sealed: sealed["transfer_id"].as_str().unwrap().to_owned(),
            root,
            _dir: dir,
        }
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
        let services = [self.sending(), self.receiving(), self.data()];
        let others = [
            self.discovery(),
            self.relay.address("listen_addr"),
            self.donor.address("listen_addr"),
        ];
        let addresses: Vec<String> = services.into_iter().chain(others).map(Into::into).collect();
        drop(self.host.input.take());
        let asked = Instant::now();
        let status = loop {
            if let Some(status) = self.host.child.try_wait().unwrap() {
                break status;
            }
            assert!(asked.elapsed() < Duration::from_secs(60), "the host stays");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "the host of the services: {status}");
        // Their clean end is a part of asupersync-bi2462.231.1.
        self.relay.kill();
        self.donor.kill();
        for address in addresses {
            assert!(
                TcpStream::connect(&address).is_err(),
                "{address} still listens"
            );
        }
        for path in state_of(&self.root).keys() {
            let name = path.file_name().unwrap().to_string_lossy();
            assert!(!name.starts_with(".atp-staged."), "{name} is left");
        }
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
    scenario: &'static str,
    test: &'static str,
    failed: Vec<String>,
}

impl Run {
    const fn new(scenario: &'static str, test: &'static str) -> Self {
        Self {
            scenario,
            test,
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
            "bead_id": "asupersync-bi2462.231",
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
        for secret in PEERS
            .map(|(_, token)| token)
            .into_iter()
            .chain([END_TO_END])
        {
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
    a_cancel_while_it_runs(&mut run, &scene);
    run.step("all", "nothing is left", move || {
        scene.close();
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

/// A slow way to a service: 8 KiB each 25 ms. Returns its address.
fn slow_way(service: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let service = service.to_owned();
    thread::spawn(move || {
        for caller in listener.incoming().map_while(Result::ok) {
            let service = connect(&service);
            let up = (caller.try_clone().unwrap(), service.try_clone().unwrap());
            for (mut from, mut to) in [up, (service, caller)] {
                thread::spawn(move || {
                    let mut part = [0_u8; 8 * 1024];
                    while let Ok(read @ 1..) = from.read(&mut part) {
                        thread::sleep(Duration::from_millis(25));
                        if to.write_all(&part[..read]).is_err() {
                            break;
                        }
                    }
                    let _ = to.shutdown(Shutdown::Both);
                    let _ = from.shutdown(Shutdown::Both);
                });
            }
        }
    });
    address
}

fn a_cancel_while_it_runs(steps: &mut Run, scene: &Scene) {
    const SOON: Duration = Duration::from_secs(1);
    let source = scene.file("long.bin", &content(7, 4 * 1024 * 1024));
    let way = slow_way(scene.data());
    let (peer, token) = PEERS[0];
    let client = AtpTransferClient::new(scene.sending(), peer, token);
    steps.step("transfer-control", "a cancel while the file runs", || {
        let (answer, took, outcome, chunks) = thread::scope(|scope| {
            let sending = scope.spawn(|| start_transfer(scene.sending(), "long", &source, &way));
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
            let asked = Instant::now();
            let answer = client.call("stop", &cancel);
            let took = asked.elapsed();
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
            "answer_ms": took, "error_code": error })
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
            match stream.read(&mut [0]) {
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
