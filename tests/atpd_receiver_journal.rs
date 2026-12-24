//! Real executable receiver restoration, composed with journaled sender restart.
//! TLS relay faults are opaque; disk and WAL witnesses precede process kills.
//! Only test-owned processes are signalled. All fixtures/history are retained.
#![cfg(all(
    unix,
    feature = "atp-cli",
    feature = "tls",
    not(target_arch = "wasm32")
))]

use asupersync::net::atp::sdk::native_auth::live::commit::resume::journal::file::SenderJournalFile;
use asupersync::net::atp::sdk::native_auth::live::commit::resume::receiver_journal::file::ReceiverJournalFile;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_atpd-live");
const WAIT: Duration = Duration::from_secs(20);

struct Fixture {
    root: PathBuf,
    inbox: PathBuf,
    allowed: String,
    next: AtomicUsize,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap().keep();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let inbox = root.join("inbox");
        std::fs::create_dir(&inbox).unwrap();
        std::fs::set_permissions(&inbox, std::fs::Permissions::from_mode(0o700)).unwrap();
        let fixture: Value =
            serde_json::from_str(include_str!("fixtures/atp_native_auth_identities.json")).unwrap();
        std::fs::write(root.join("ca.pem"), fixture["ca"].as_str().unwrap()).unwrap();
        for name in ["server", "allowed", "unlisted"] {
            std::fs::write(
                root.join(format!("{name}.pem")),
                fixture["identities"][name]["certificate"].as_str().unwrap(),
            )
            .unwrap();
            let path = root.join(format!("{name}.key"));
            std::fs::write(&path, fixture["identities"][name]["key"].as_str().unwrap()).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let cert = CertificateDer::pem_reader_iter(&mut BufReader::new(
            fixture["identities"]["allowed"]["certificate"]
                .as_str()
                .unwrap()
                .as_bytes(),
        ))
        .next()
        .unwrap()
        .unwrap();
        Self {
            root,
            inbox,
            allowed: hex::encode(Sha256::digest(cert.as_ref())),
            next: AtomicUsize::new(0),
        }
    }
    fn unique(&self, kind: &str) -> PathBuf {
        self.root.join(format!(
            "{}.{kind}",
            self.next.fetch_add(1, Ordering::SeqCst)
        ))
    }
    fn identity(&self, name: &str) -> Value {
        json!({"certificate": self.root.join(format!("{name}.pem")),
            "private_key": self.root.join(format!("{name}.key"))})
    }
    fn json_file(&self, value: &Value) -> PathBuf {
        let path = self.unique("json");
        std::fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        path
    }
    fn source(&self, bytes: &[u8]) -> PathBuf {
        let path = self.unique("source");
        std::fs::write(&path, bytes).unwrap();
        path
    }
    fn receiver_config(&self, workers: usize, maximum: usize) -> Value {
        json!({"schema_version": 1, "bind": "127.0.0.1:0", "identity": self.identity("server"),
            "client_ca": self.root.join("ca.pem"), "clients": [{"certificate_sha256": self.allowed,
                "directory": self.inbox, "max_retained_bytes": maximum, "max_retained_entries": 2}],
            "max_connections": 1, "workers": workers, "epoch_bytes": 4096,
            "max_transfer_bytes": maximum, "operation_timeout_secs": 3, "shutdown_grace_secs": 1})
    }
    fn sender_config(&self, address: SocketAddr, workers: usize, maximum: usize) -> Value {
        json!({"schema_version": 1, "remote": address, "server_name": "localhost",
            "server_ca": self.root.join("ca.pem"), "identity": self.identity("allowed"),
            "workers": workers, "epoch_bytes": 4096, "max_transfer_bytes": maximum,
            "operation_timeout_secs": 3})
    }
    fn receiver(
        &self,
        config: &Value,
        wal: &Path,
        data: &Path,
        create: Option<u32>,
        delay: u64,
    ) -> Process {
        self.launch(self.receiver_command(
            config,
            wal,
            data,
            create.map(|snapshots| (snapshots, 1_048_576)),
            delay,
        ))
    }
    fn compact_receiver(
        &self,
        config: &Value,
        wal: &Path,
        data: &Path,
        intent: &Path,
        create: Option<(u32, u64)>,
        delay: u64,
    ) -> Process {
        let mut command = self.receiver_command(config, wal, data, create, delay);
        command.arg("--intent").arg(intent);
        self.launch(command)
    }
    fn receiver_command(
        &self,
        config: &Value,
        wal: &Path,
        data: &Path,
        create: Option<(u32, u64)>,
        delay: u64,
    ) -> Command {
        let mut command = Command::new(BINARY);
        command
            .arg(if create.is_some() {
                "receive-journaled"
            } else {
                "resume-receiver"
            })
            .arg("--config")
            .arg(self.json_file(config))
            .arg("--journal")
            .arg(wal)
            .arg("--data")
            .arg(data)
            .arg("--retry-delay-ms")
            .arg(delay.to_string())
            .args(["--proof-recovery-secs", "60"]);
        if let Some((snapshots, journal_bytes)) = create {
            command
                .args(["--attempts", "8", "--max-snapshots"])
                .arg(snapshots.to_string())
                .arg("--max-journal-bytes")
                .arg(journal_bytes.to_string());
        }
        command
    }
    fn shared_receiver(&self, config: &Value, catalog: &Path, compact: bool) -> Process {
        let mut command = Command::new(BINARY);
        command
            .arg("serve-journaled")
            .arg("--config")
            .arg(self.json_file(config))
            .arg("--catalog")
            .arg(catalog)
            .args([
                "--max-sessions",
                "1",
                "--max-sessions-per-client",
                "1",
                "--max-session-keys",
                "1",
                "--attempts-per-session",
                "8",
                "--idle-retention-secs",
                "60",
                "--proof-recovery-secs",
                "60",
            ]);
        if compact {
            command.args([
                "--journal-profile",
                "compact",
                "--journal-snapshots",
                "262144",
                "--journal-bytes",
                "16384",
            ]);
        } else {
            // A restarted command's defaults and ceilings apply only to NEW keys.
            command.args(["--journal-snapshots", "32", "--journal-bytes", "1024"]);
        }
        self.launch(command)
    }
    fn sender(
        &self,
        config: &Value,
        wal: &Path,
        input: &Path,
        create: bool,
        delay: u64,
    ) -> Process {
        let mut command = Command::new(BINARY);
        command
            .arg(if create {
                "send-journaled"
            } else {
                "resume-journaled"
            })
            .arg("--config")
            .arg(self.json_file(config))
            .arg("--journal")
            .arg(wal)
            .arg("--input")
            .arg(input)
            .arg("--retry-delay-ms")
            .arg(delay.to_string());
        if create {
            command.args(["--attempts", "8", "--max-snapshots", "64"]);
        }
        self.launch(command)
    }
    fn launch(&self, mut command: Command) -> Process {
        let log = self.unique("stderr");
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&log)
                .unwrap(),
        );
        let mut child = command.spawn().unwrap();
        let output = child.stdout.take().unwrap();
        let (send, events) = mpsc::channel();
        let reader = thread::spawn(move || {
            for line in BufReader::new(output).lines() {
                let value = line
                    .map_err(|e| e.to_string())
                    .and_then(|line| serde_json::from_str(&line).map_err(|e| e.to_string()));
                if send.send(value).is_err() {
                    break;
                }
            }
        });
        Process {
            child,
            reader: Some(reader),
            events,
            log,
            saw_ready: false,
        }
    }
}

struct Process {
    child: Child,
    reader: Option<JoinHandle<()>>,
    events: mpsc::Receiver<Result<Value, String>>,
    log: PathBuf,
    saw_ready: bool,
}
impl Process {
    fn until(&mut self, name: &str) -> Value {
        for _ in 0..128 {
            let event = self
                .events
                .recv_timeout(WAIT)
                .unwrap_or_else(|error| {
                    // The worker that ran the test is out of reach afterwards, and so is the log file.
                    panic!(
                        "missing {name}: {error}; {:?}; stderr of {:?}: {}",
                        self.child.try_wait(),
                        self.log.file_name(),
                        std::fs::read_to_string(&self.log).unwrap_or_else(|e| e.to_string())
                    )
                })
                .unwrap();
            self.saw_ready |= event["event"] == "ready";
            if event["event"] == name {
                return event;
            }
        }
        panic!("event bound exceeded waiting for {name}");
    }
    fn exit(&mut self) -> ExitStatus {
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                start.elapsed() < WAIT,
                "process deadline; log {}",
                self.log.display()
            );
            thread::sleep(Duration::from_millis(5));
        };
        if let Some(reader) = self.reader.take() {
            reader.join().unwrap();
        }
        status
    }
    fn crash(&mut self) {
        self.child.kill().unwrap();
        assert!(!self.exit().success());
    }
    fn stop(&mut self, committed: bool) -> Value {
        kill(
            Pid::from_raw(i32::try_from(self.child.id()).unwrap()),
            Signal::SIGTERM,
        )
        .unwrap();
        let result = self.until("receive_result");
        assert_eq!(result["drained"], true);
        assert_eq!(self.exit().success(), committed);
        result
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn relay_copy(
    mut from: TcpStream,
    mut to: TcpStream,
    stop: Arc<AtomicBool>,
    cut: Option<(PathBuf, Arc<AtomicBool>)>,
) {
    let mut bytes = [0; 4096];
    while !stop.load(Ordering::SeqCst) {
        let count = match from.read(&mut bytes) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => break,
        };
        if let Some((path, flag)) = &cut {
            if std::fs::metadata(path).is_ok_and(|m| m.len() >= 4096)
                && !flag.swap(true, Ordering::SeqCst)
            {
                break; // Discard encrypted ACK bytes after the actual data witness.
            }
        }
        if to.write_all(&bytes[..count]).is_err() {
            break;
        }
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}
struct Relay {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    cut: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    worker: Option<JoinHandle<()>>,
}
impl Relay {
    fn new(target: SocketAddr, data: PathBuf) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let cut = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(AtomicUsize::new(0));
        let (stopped, cut_flag, count) = (
            Arc::clone(&stop),
            Arc::clone(&cut),
            Arc::clone(&connections),
        );
        let worker = thread::spawn(move || {
            let mut jobs = Vec::new();
            while !stopped.load(Ordering::SeqCst) {
                let incoming = match listener.accept() {
                    Ok((tcp, _)) => tcp,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(error) => panic!("relay accept: {error}"),
                };
                assert!(count.fetch_add(1, Ordering::SeqCst) < 16);
                let outgoing = TcpStream::connect_timeout(&target, WAIT).unwrap();
                for tcp in [&incoming, &outgoing] {
                    tcp.set_read_timeout(Some(Duration::from_millis(100)))
                        .unwrap();
                    tcp.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
                }
                let (a, b, stop) = (
                    incoming.try_clone().unwrap(),
                    outgoing.try_clone().unwrap(),
                    Arc::clone(&stopped),
                );
                jobs.push(thread::spawn(move || relay_copy(a, b, stop, None)));
                let (stop, flag, path) =
                    (Arc::clone(&stopped), Arc::clone(&cut_flag), data.clone());
                jobs.push(thread::spawn(move || {
                    relay_copy(outgoing, incoming, stop, Some((path, flag)))
                }));
            }
            for job in jobs {
                job.join().unwrap();
            }
        });
        Self {
            address,
            stop,
            cut,
            connections,
            worker: Some(worker),
        }
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
    }
}

// Independent complete-WAL verification, not the production file decoder.
fn receiver_records(path: &Path) -> Vec<Vec<u8>> {
    let bytes = std::fs::read(path).unwrap();
    assert!(bytes.len() <= 1_048_576);
    assert_eq!(&bytes[..8], b"ATPRFL01");
    let checksum = |previous: &[u8], body: &[u8]| {
        let mut h = Sha256::new();
        h.update(b"asupersync.atp.receiver-file-journal.v1");
        h.update(previous);
        h.update(body);
        h.finalize().to_vec()
    };
    let mut previous = checksum(&[], &bytes[..64]);
    assert_eq!(&bytes[64..96], previous);
    let mut offset = 96;
    let mut states = Vec::new();
    while offset < bytes.len() {
        let frame = &bytes[offset..offset + 16];
        assert_eq!(
            u64::from_be_bytes(frame[..8].try_into().unwrap()),
            states.len() as u64
        );
        assert_eq!(&frame[12..], &[0; 4]);
        let size = u32::from_be_bytes(frame[8..12].try_into().unwrap()) as usize;
        assert!((317..=65_933).contains(&size));
        let end = offset + 16 + size;
        let digest = checksum(&previous, &bytes[offset..end]);
        assert_eq!(&bytes[end..end + 32], digest);
        let state = &bytes[offset + 16..end];
        assert_eq!(&state[..8], b"ATPRCV01");
        let mut h = Sha256::new();
        h.update(b"asupersync.atp.receiver-checkpoint.v1");
        h.update(&state[..size - 32]);
        assert_eq!(&state[size - 32..], h.finalize().as_slice());
        states.push(state.to_vec());
        previous = digest;
        offset = end + 32;
    }
    assert_eq!(offset, bytes.len());
    states
}

struct Interrupted {
    receiver_config: Value,
    sender_config: Value,
    receiver_wal: PathBuf,
    sender_wal: PathBuf,
    data: PathBuf,
    source: PathBuf,
    bytes: Vec<u8>,
    address: SocketAddr,
    relay: Relay,
}
fn interrupt(fixture: &Fixture, workers: usize) -> Interrupted {
    let bytes: Vec<_> = (0_usize..12293)
        .map(|n| ((n * 29) ^ (n / 251)).to_le_bytes()[0])
        .collect();
    let source = fixture.source(&bytes);
    let data = fixture.inbox.join("transfer.data");
    let receiver_wal = fixture.unique("receiver-wal");
    let sender_wal = fixture.unique("sender-wal");
    let mut receiver_config = fixture.receiver_config(workers, bytes.len());
    let mut receiver = fixture.receiver(&receiver_config, &receiver_wal, &data, Some(64), 60_000);
    let ready = receiver.until("ready");
    assert_eq!(ready["mode"], "journaled_single");
    let address = ready["address"].as_str().unwrap().parse().unwrap();
    receiver_config["bind"] = json!(address);
    let relay = Relay::new(address, data.clone());
    let sender_config = fixture.sender_config(relay.address, workers, bytes.len());
    let mut sender = fixture.sender(&sender_config, &sender_wal, &source, true, 60_000);
    let sent = sender.until("journal_attempt");
    let received = receiver.until("receiver_journal_attempt");
    assert!(relay.cut.load(Ordering::SeqCst));
    assert_eq!(sent["retry_eligible"], true);
    assert_eq!(sent["journal"]["source_eof"], false);
    assert_eq!(sent["journal"]["saved_pending_bytes"], 4096);
    assert_eq!(received["transfer"]["flushed_prefix_bytes"], 4096);
    assert_eq!(received["checkpoint"]["phase"], "receiving");
    assert_eq!(std::fs::read(&data).unwrap(), bytes[..4096]);
    assert_eq!(receiver_records(&receiver_wal).last().unwrap()[280], 0);
    assert!(ReceiverJournalFile::open_existing(&receiver_wal, &data).is_err());
    assert!(SenderJournalFile::open_existing(&sender_wal).is_err());
    sender.crash();
    receiver.crash();
    let saved = SenderJournalFile::open_existing(&sender_wal)
        .unwrap()
        .checkpoint()
        .unwrap();
    assert!(!saved.source_eof());
    assert_eq!(saved.attempts(), 1);
    Interrupted {
        receiver_config,
        sender_config,
        receiver_wal,
        sender_wal,
        data,
        source,
        bytes,
        address,
        relay,
    }
}

#[test]
fn both_executables_restart_before_eof_and_complete_the_original_receiver_inode() {
    for workers in [1, 2] {
        let fixture = Fixture::new();
        let state = interrupt(&fixture, workers);
        let old_wal = std::fs::read(&state.receiver_wal).unwrap();
        let inode = std::fs::metadata(&state.data).unwrap();
        let mut receiver = fixture.receiver(
            &state.receiver_config,
            &state.receiver_wal,
            &state.data,
            None,
            25,
        );
        let ready = receiver.until("ready");
        assert_eq!(ready["restored"], true);
        assert_eq!(ready["address"], json!(state.address));
        assert_eq!(ready["checkpoint"]["prefix_bytes"], 4096);
        assert_eq!(ready["attempt_limit"], 8);
        let mut sender = fixture.sender(
            &state.sender_config,
            &state.sender_wal,
            &state.source,
            false,
            25,
        );
        let sent = sender.until("send_result");
        assert!(sender.exit().success());
        let received = receiver.until("receiver_journal_attempt");
        assert_eq!(sent["transfer"]["status"], "complete");
        assert_eq!(received["transfer"]["status"], "complete");
        assert_eq!(sent["transfer"]["receipt"], received["transfer"]["receipt"]);
        assert_eq!(sent["transfer"]["attempts"], 2);
        assert_eq!(received["transfer"]["attempts"], 2);
        assert_eq!(received["checkpoint"]["phase"], "committed");
        // Quiesce the owner before parsing the entire WAL: a new accept attempt
        // can append its counter while a reader otherwise snapshots the file.
        let ended = receiver.stop(true);
        assert_eq!(std::fs::read(&state.data).unwrap(), state.bytes);
        let after = std::fs::metadata(&state.data).unwrap();
        assert_eq!((after.dev(), after.ino()), (inode.dev(), inode.ino()));
        assert_eq!(std::fs::read_dir(&fixture.inbox).unwrap().count(), 2); // original file and lock, no second reservation
        assert_eq!(
            sent["transfer"]["receipt"]["sha256"],
            hex::encode(Sha256::digest(&state.bytes))
        );
        assert!(
            std::fs::read(&state.receiver_wal)
                .unwrap()
                .starts_with(&old_wal)
        );
        assert_eq!(
            receiver_records(&state.receiver_wal).last().unwrap()[280],
            2
        );
        assert_eq!(ended["durable_receipt"], sent["transfer"]["receipt"]);
        assert_eq!(ended["sender_receipt_observed"], false);
        assert_eq!(ended["atomic_publication"], false);
        assert_eq!(state.relay.connections.load(Ordering::SeqCst), 2);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn compact_receiver_executable_resumes_a_large_file_with_a_small_wal() {
    const WAL_LIMIT: u64 = 16_384;
    for workers in [1, 2] {
        let fixture = Fixture::new();
        let bytes: Vec<_> = (0_usize..524_288)
            .map(|n| ((n * 29) ^ (n / 251)).to_le_bytes()[0])
            .collect();
        let source = fixture.source(&bytes);
        let data = fixture.inbox.join("large.data");
        let wal = fixture.unique("receiver-wal");
        let intent = fixture.unique("receiver-intent");
        let sender_wal = fixture.unique("sender-wal");
        let mut config = fixture.receiver_config(workers, bytes.len());
        config["epoch_bytes"] = json!(65_536);
        config["operation_timeout_secs"] = json!(8);
        let mut original = fixture.compact_receiver(
            &config,
            &wal,
            &data,
            &intent,
            Some((262_144, WAL_LIMIT)),
            60_000,
        );
        let ready = original.until("ready");
        assert_eq!(ready["mode"], "journaled_single");
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 128);
        assert_eq!(std::fs::metadata(&intent).unwrap().len(), 131_328);
        let address = ready["address"].as_str().unwrap().parse().unwrap();
        config["bind"] = json!(address);
        let relay = Relay::new(address, data.clone());
        let mut send_config = fixture.sender_config(relay.address, workers, bytes.len());
        send_config["epoch_bytes"] = json!(65_536);
        send_config["operation_timeout_secs"] = json!(8);
        let mut sender = fixture.sender(&send_config, &sender_wal, &source, true, 60_000);
        let sent = sender.until("journal_attempt");
        let received = original.until("receiver_journal_attempt");
        // The opaque relay drops the first ACK after the data exists. Both
        // real processes then park in their explicitly long retry delay; the
        // kill cannot race a subsequent epoch or completed publication.
        assert!(relay.cut.load(Ordering::SeqCst));
        assert_eq!(sent["retry_eligible"], true);
        assert_eq!(sent["journal"]["saved_pending_bytes"], 65_536);
        assert_eq!(sent["journal"]["source_eof"], false);
        assert_eq!(received["transfer"]["flushed_prefix_bytes"], 65_536);
        assert_eq!(received["checkpoint"]["phase"], "receiving");
        assert_eq!(std::fs::read(&data).unwrap(), bytes[..65_536]);
        assert!(ReceiverJournalFile::open_existing_compact(&wal, &data, &intent).is_err());
        sender.crash();
        original.crash();
        let before = std::fs::read(&wal).unwrap();
        let intent_before = std::fs::read(&intent).unwrap();
        assert_eq!(&before[..8], b"ATPRFL02");
        assert_eq!(
            u32::from_be_bytes(before[8..12].try_into().unwrap()),
            262_144
        );
        assert_eq!(
            u64::from_be_bytes(before[16..24].try_into().unwrap()),
            WAL_LIMIT
        );
        let saved = ReceiverJournalFile::open_existing_compact(&wal, &data, &intent)
            .unwrap()
            .checkpoint()
            .unwrap();
        assert_eq!(saved.prefix().bytes, 65_536);
        assert_eq!(saved.attempts(), 1);
        let data_inode = std::fs::metadata(&data).unwrap().ino();
        let wal_inode = std::fs::metadata(&wal).unwrap().ino();
        let intent_inode = std::fs::metadata(&intent).unwrap().ino();

        // Reopen is explicit: neither omission nor a byte-identical foreign
        // intent inode silently selects another profile or repairs history.
        let foreign = fixture.unique("foreign-intent");
        std::fs::copy(&intent, &foreign).unwrap();
        for use_foreign in [false, true] {
            let mut refused = if use_foreign {
                fixture.compact_receiver(&config, &wal, &data, &foreign, None, 25)
            } else {
                fixture.receiver(&config, &wal, &data, None, 25)
            };
            assert!(!refused.exit().success());
            assert!(
                refused
                    .events
                    .try_iter()
                    .all(|event| event.unwrap()["event"] != "ready")
            );
            assert_eq!(std::fs::read(&wal).unwrap(), before);
            assert_eq!(std::fs::read(&intent).unwrap(), intent_before);
            assert_eq!(std::fs::read(&data).unwrap(), bytes[..65_536]);
        }

        let mut restored = fixture.compact_receiver(&config, &wal, &data, &intent, None, 60_000);
        let ready = restored.until("ready");
        assert_eq!(ready["restored"], true);
        assert_eq!(ready["address"], json!(address));
        assert_eq!(ready["checkpoint"]["prefix_bytes"], 65_536);
        let mut sender = fixture.sender(&send_config, &sender_wal, &source, false, 25);
        let sent = sender.until("send_result");
        assert!(
            sender.exit().success(),
            "resumed sender failed: {}",
            std::fs::read_to_string(&sender.log).unwrap()
        );
        let received = restored.until("receiver_journal_attempt");
        assert_eq!(sent["transfer"]["status"], "complete");
        assert_eq!(received["transfer"]["status"], "complete");
        assert_eq!(sent["transfer"]["receipt"], received["transfer"]["receipt"]);
        assert_eq!(received["transfer"]["attempts"], 2);
        assert_eq!(received["checkpoint"]["phase"], "committed");
        let ended = restored.stop(true);
        assert_eq!(ended["durable_receipt"], sent["transfer"]["receipt"]);
        assert_eq!(std::fs::read(&data).unwrap(), bytes);
        assert_eq!(std::fs::metadata(&data).unwrap().ino(), data_inode);
        assert_eq!(std::fs::metadata(&wal).unwrap().ino(), wal_inode);
        assert_eq!(std::fs::metadata(&intent).unwrap().ino(), intent_inode);
        assert_eq!(std::fs::metadata(&intent).unwrap().len(), 131_328);
        assert_eq!(std::fs::read_dir(&fixture.inbox).unwrap().count(), 2);
        let complete = std::fs::read(&wal).unwrap();
        assert!(complete.starts_with(&before));
        assert!(complete.len() as u64 <= WAL_LIMIT);
        assert!(bytes.len() as u64 > WAL_LIMIT);
        let reopened = ReceiverJournalFile::open_existing_compact(&wal, &data, &intent).unwrap();
        let receipt = reopened.checkpoint().unwrap().committed_receipt().unwrap();
        assert_eq!(receipt.prefix.bytes, bytes.len() as u64);
        assert_eq!(
            receipt.source_sha256.as_slice(),
            Sha256::digest(&bytes).as_slice()
        );
        assert_eq!(relay.connections.load(Ordering::SeqCst), 2);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn shared_compact_receiver_restarts_with_its_recorded_profile_and_original_inodes() {
    const WAL_LIMIT: u64 = 16_384;
    const INTENT_BYTES: u64 = 131_328;
    for workers in [1, 2] {
        let fixture = Fixture::new();
        let bytes: Vec<_> = (0_usize..524_288)
            .map(|n| ((n * 29) ^ (n / 251)).to_le_bytes()[0])
            .collect();
        let source = fixture.source(&bytes);
        let directory = fixture.unique("receiver-catalog");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let catalog = directory.join("sessions.catalog");
        let mut initialize = Command::new(BINARY);
        initialize
            .arg("init-receiver-catalog")
            .arg("--path")
            .arg(&catalog)
            .args(["--max-keys", "1", "--max-total-journal-bytes"])
            .arg((WAL_LIMIT + INTENT_BYTES).to_string());
        let mut initialized = fixture.launch(initialize);
        assert_eq!(
            initialized.until("receiver_catalog_initialized")["maximum_total_journal_bytes"],
            WAL_LIMIT + INTENT_BYTES
        );
        assert!(initialized.exit().success());

        let data = fixture.inbox.join("transfer-0000000000000000.data");
        let wal = directory.join("transfer-0000000000000000.wal");
        let intent = directory.join("transfer-0000000000000000.intent");
        let sender_wal = fixture.unique("sender-wal");
        let mut config = fixture.receiver_config(workers, bytes.len());
        config["epoch_bytes"] = json!(65_536);
        config["operation_timeout_secs"] = json!(8);
        let mut original = fixture.shared_receiver(&config, &catalog, true);
        let ready = original.until("ready");
        assert_eq!(ready["mode"], "shared_journaled");
        assert_eq!(ready["new_session_journal_profile"], "compact");
        let address = ready["address"].as_str().unwrap().parse().unwrap();
        config["bind"] = json!(address);
        let relay = Relay::new(address, data.clone());
        let mut send_config = fixture.sender_config(relay.address, workers, bytes.len());
        send_config["epoch_bytes"] = json!(65_536);
        send_config["operation_timeout_secs"] = json!(8);
        let mut sender = fixture.sender(&send_config, &sender_wal, &source, true, 60_000);
        let sent = sender.until("journal_attempt");
        let received = original.until("journal_completion");
        assert!(relay.cut.load(Ordering::SeqCst));
        assert_eq!(sent["retry_eligible"], true);
        assert_eq!(sent["journal"]["saved_pending_bytes"], 65_536);
        assert_eq!(sent["journal"]["source_eof"], false);
        assert_eq!(received["transfer"]["flushed_prefix_bytes"], 65_536);
        assert_eq!(received["journal"]["journal_profile"], "compact");
        assert_eq!(received["journal"]["checkpoint"]["phase"], "receiving");
        assert_eq!(std::fs::read(&data).unwrap(), bytes[..65_536]);
        sender.crash();
        original.crash();

        let original_catalog = std::fs::read(&catalog).unwrap();
        let before = std::fs::read(&wal).unwrap();
        assert_eq!(&before[..8], b"ATPRFL02");
        assert_eq!(u32::from_be_bytes(before[8..12].try_into().unwrap()), 262_144);
        assert_eq!(u64::from_be_bytes(before[16..24].try_into().unwrap()), WAL_LIMIT);
        let saved = ReceiverJournalFile::open_existing_compact(&wal, &data, &intent)
            .unwrap()
            .checkpoint()
            .unwrap();
        assert_eq!(saved.prefix().bytes, 65_536);
        assert_eq!(saved.attempts(), 1);
        let inodes = [&catalog, &wal, &data, &intent].map(|path| {
            let metadata = std::fs::metadata(path).unwrap();
            (metadata.dev(), metadata.ino())
        });

        // Omitting --journal-profile deliberately requests the legacy default
        // with smaller NEW-session ceilings. The claimed key must still reopen
        // the compact WAL and intent, retaining their original larger ceilings.
        let mut restored = fixture.shared_receiver(&config, &catalog, false);
        let ready = restored.until("ready");
        assert_eq!(ready["mode"], "shared_journaled");
        assert_eq!(ready["new_session_journal_profile"], "legacy");
        assert_eq!(ready["address"], json!(address));
        let mut sender = fixture.sender(&send_config, &sender_wal, &source, false, 25);
        let sent = sender.until("send_result");
        assert!(
            sender.exit().success(),
            "shared resumed sender failed: {}",
            std::fs::read_to_string(&sender.log).unwrap()
        );
        let received = restored.until("journal_completion");
        assert_eq!(sent["transfer"]["status"], "complete");
        assert_eq!(received["transfer"]["status"], "complete");
        assert_eq!(sent["transfer"]["receipt"], received["transfer"]["receipt"]);
        assert_eq!(sent["transfer"]["attempts"], 2);
        assert_eq!(received["transfer"]["attempts"], 2);
        assert_eq!(received["proof_write_confirmed"], true);
        assert_eq!(received["journal"]["journal_profile"], "compact");
        assert_eq!(received["journal"]["checkpoint"]["phase"], "committed");
        kill(
            Pid::from_raw(i32::try_from(restored.child.id()).unwrap()),
            Signal::SIGTERM,
        )
        .unwrap();
        assert_eq!(restored.until("stopped")["drained"], true);
        assert!(restored.exit().success());

        assert_eq!(std::fs::read(&data).unwrap(), bytes);
        for (path, inode) in [&catalog, &wal, &data, &intent].into_iter().zip(inodes) {
            let metadata = std::fs::metadata(path).unwrap();
            assert_eq!((metadata.dev(), metadata.ino()), inode);
        }
        assert_eq!(std::fs::read(&catalog).unwrap(), original_catalog);
        assert_eq!(std::fs::metadata(&intent).unwrap().len(), INTENT_BYTES);
        assert_eq!(std::fs::read_dir(&fixture.inbox).unwrap().count(), 2);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 3);
        let complete = std::fs::read(&wal).unwrap();
        assert!(complete.starts_with(&before));
        assert!(complete.len() as u64 <= WAL_LIMIT);
        assert!(bytes.len() as u64 > WAL_LIMIT);
        let reopened = ReceiverJournalFile::open_existing_compact(&wal, &data, &intent).unwrap();
        let receipt = reopened.checkpoint().unwrap().committed_receipt().unwrap();
        assert_eq!(receipt.prefix.bytes, bytes.len() as u64);
        assert_eq!(receipt.source_sha256.as_slice(), Sha256::digest(&bytes).as_slice());
        assert_eq!(relay.connections.load(Ordering::SeqCst), 2);
        drop(reopened);

        // Retain a real Finalizing boundary from the completed compact history,
        // simulating a process loss after data sync but before Committed. Only
        // this test-owned WAL is shortened; the original data and intent remain.
        let mut offset = 128;
        let mut finalizing_end = None;
        while offset < complete.len() {
            let size = u32::from_be_bytes(
                complete[offset + 8..offset + 12].try_into().unwrap(),
            ) as usize;
            let end = offset + 16 + size + 32;
            assert!(end <= complete.len());
            assert_eq!(&complete[offset + 16..offset + 24], b"ATPRCV01");
            match complete[offset + 16 + 280] {
                1 => finalizing_end = Some(end),
                2 => assert!(finalizing_end.is_some()),
                0 => assert!(finalizing_end.is_none()),
                other => panic!("invalid checkpoint phase {other}"),
            }
            offset = end;
        }
        assert_eq!(offset, complete.len());
        let cut = finalizing_end.expect("the completed history contains its final intent");
        assert!(cut < complete.len());
        let file = OpenOptions::new().write(true).open(&wal).unwrap();
        file.set_len(cut as u64).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let stranded = std::fs::read(&wal).unwrap();
        let saved = ReceiverJournalFile::open_existing_compact(&wal, &data, &intent)
            .unwrap()
            .checkpoint()
            .unwrap();
        assert!(saved.committed_receipt().is_none());
        assert_eq!(saved.prefix().bytes, bytes.len() as u64);
        assert!(SenderJournalFile::open_existing(&sender_wal)
            .unwrap()
            .checkpoint()
            .unwrap()
            .source_eof());

        // The shared adapter owns this exact built-in file sink and catalog key.
        // Its blocking factory verifies/syncs the final intent and only then
        // restores the committed session for a fresh authenticated Proof exchange.
        let mut resolved = fixture.shared_receiver(&config, &catalog, false);
        assert_eq!(resolved.until("ready")["new_session_journal_profile"], "legacy");
        let mut sender = fixture.sender(&send_config, &sender_wal, &source, false, 25);
        let recovered = sender.until("send_result");
        assert!(sender.exit().success());
        let completion = resolved.until("journal_completion");
        assert_eq!(recovered["transfer"]["status"], "complete");
        assert_eq!(recovered["transfer"]["receipt"], sent["transfer"]["receipt"]);
        assert_eq!(completion["transfer"]["receipt"], sent["transfer"]["receipt"]);
        assert_eq!(completion["transfer"]["receipt_reused"], true);
        assert_eq!(completion["transfer"]["attempts"], 3);
        assert_eq!(completion["proof_write_confirmed"], true);
        assert_eq!(completion["journal"]["journal_profile"], "compact");
        assert_eq!(completion["journal"]["checkpoint"]["phase"], "committed");
        kill(
            Pid::from_raw(i32::try_from(resolved.child.id()).unwrap()),
            Signal::SIGTERM,
        )
        .unwrap();
        assert_eq!(resolved.until("stopped")["drained"], true);
        assert!(resolved.exit().success());
        assert_eq!(std::fs::read(&data).unwrap(), bytes);
        assert_eq!(std::fs::read(&catalog).unwrap(), original_catalog);
        for (path, inode) in [&catalog, &wal, &data, &intent].into_iter().zip(inodes) {
            let metadata = std::fs::metadata(path).unwrap();
            assert_eq!((metadata.dev(), metadata.ino()), inode);
        }
        assert!(std::fs::read(&wal).unwrap().starts_with(&stranded));
        assert!(std::fs::metadata(&wal).unwrap().len() <= WAL_LIMIT);
        assert_eq!(std::fs::read_dir(&fixture.inbox).unwrap().count(), 2);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 3);
        assert_eq!(relay.connections.load(Ordering::SeqCst), 3);
    }
}

#[test]
fn compact_receiver_intent_preflight_refuses_aliases_and_inbox_paths_before_creation() {
    for location in ["journal", "data", "inbox", "relative", "existing"] {
        let fixture = Fixture::new();
        let wal = fixture.unique("receiver-wal");
        let data = fixture.inbox.join("transfer.data");
        let intent = match location {
            "journal" => wal.clone(),
            "data" => data.clone(),
            "inbox" => fixture.inbox.join("receiver.intent"),
            "relative" => PathBuf::from("receiver.intent"),
            // A leftover intent: the SDK would create the journal and data
            // file before failing on it, and clean up neither.
            "existing" => {
                let path = fixture.unique("receiver-intent");
                std::fs::write(&path, b"left over").unwrap();
                path
            }
            _ => unreachable!(),
        };
        let mut refused = fixture.compact_receiver(
            &fixture.receiver_config(1, 8),
            &wal,
            &data,
            &intent,
            Some((32, 16_384)),
            25,
        );
        assert!(!refused.exit().success());
        assert!(
            refused
                .events
                .try_iter()
                .all(|event| event.unwrap()["event"] != "ready")
        );
        assert!(!wal.exists());
        assert!(!data.exists());
        assert_eq!(std::fs::read_dir(&fixture.inbox).unwrap().count(), 0);
        if location == "existing" {
            assert_eq!(std::fs::read(&intent).unwrap(), b"left over");
        }
    }
}

#[test]
fn changed_data_and_unreserved_growth_are_refused_before_restored_readiness() {
    for tamper in [true, false] {
        let fixture = Fixture::new();
        let mut state = interrupt(&fixture, 1);
        let before = std::fs::read(&state.receiver_wal).unwrap();
        if tamper {
            let mut file = OpenOptions::new().write(true).open(&state.data).unwrap();
            file.write_all(&[state.bytes[0] ^ 1]).unwrap();
            file.sync_all().unwrap();
        } else {
            // Restart must reserve the missing suffix in addition to unrelated files.
            std::fs::write(fixture.inbox.join("retained-other"), b"x").unwrap();
            state.receiver_config["clients"][0]["max_retained_entries"] = json!(3);
        }
        let data = std::fs::read(&state.data).unwrap();
        let mut refused = fixture.receiver(
            &state.receiver_config,
            &state.receiver_wal,
            &state.data,
            None,
            25,
        );
        if tamper {
            assert_eq!(
                refused.until("receive_result")["transfer"]["status"],
                "preparation_refused"
            );
            assert!(!refused.saw_ready);
        }
        assert!(!refused.exit().success());
        assert!(
            refused
                .events
                .try_iter()
                .all(|event| event.unwrap()["event"] != "ready")
        );
        assert_eq!(std::fs::read(&state.receiver_wal).unwrap(), before);
        assert_eq!(std::fs::read(&state.data).unwrap(), data);
        assert!(TcpStream::connect_timeout(&state.address, Duration::from_millis(250)).is_err());
        assert_eq!(state.relay.connections.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn ordinary_and_empty_receivers_use_actual_peer_proof_not_data_file_existence() {
    for bytes in [b"command-level receipt".as_slice(), b"".as_slice()] {
        let fixture = Fixture::new();
        let maximum = bytes.len().max(1);
        let wal = fixture.unique("receiver-wal");
        let data = fixture.inbox.join("transfer.data");
        let mut receiver = fixture.receiver(
            &fixture.receiver_config(2, maximum),
            &wal,
            &data,
            Some(32),
            25,
        );
        let ready = receiver.until("ready");
        assert!(ready["checkpoint"].is_null());
        assert_eq!(std::fs::metadata(&data).unwrap().len(), 0);
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 96);
        let address = ready["address"].as_str().unwrap().parse().unwrap();
        let mut sender = fixture.sender(
            &fixture.sender_config(address, 1, maximum),
            &fixture.unique("sender-wal"),
            &fixture.source(bytes),
            true,
            25,
        );
        let sent = sender.until("send_result");
        assert!(sender.exit().success());
        let received = receiver.until("receiver_journal_attempt");
        assert_eq!(received["checkpoint"]["phase"], "committed");
        assert_eq!(received["transfer"]["receipt"], sent["transfer"]["receipt"]);
        let ended = receiver.stop(true);
        assert_eq!(std::fs::read(&data).unwrap(), bytes);
        assert_eq!(receiver_records(&wal).last().unwrap()[280], 2);
        assert_eq!(ended["durable_receipt"], sent["transfer"]["receipt"]);
    }
}

/// A crash between the `Finalizing` and `Committed` appends leaves a complete,
/// synced data file. That state is reproduced exactly by cutting a finished WAL
/// back to its `Finalizing` record (same inode, record boundary).
#[test]
fn a_receiver_left_in_finalizing_completes_only_with_resolve_finalizing() {
    let fixture = Fixture::new();
    let bytes = b"complete before the crash".as_slice();
    let wal = fixture.unique("receiver-wal");
    let data = fixture.inbox.join("transfer.data");
    let mut config = fixture.receiver_config(1, bytes.len());
    let mut receiver = fixture.receiver(&config, &wal, &data, Some(32), 25);
    let address: SocketAddr = receiver.until("ready")["address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    config["bind"] = json!(address);
    let mut sender = fixture.sender(
        &fixture.sender_config(address, 1, bytes.len()),
        &fixture.unique("sender-wal"),
        &fixture.source(bytes),
        true,
        25,
    );
    let sent = sender.until("send_result");
    assert!(sender.exit().success());
    let receipt = sent["transfer"]["receipt"].clone();
    let received = receiver.until("receiver_journal_attempt");
    assert_eq!(received["checkpoint"]["phase"], "committed");
    assert_eq!(receiver.stop(true)["durable_receipt"], receipt);

    let records = receiver_records(&wal);
    let finalizing = records
        .iter()
        .rposition(|state| state[280] == 1)
        .expect("a finished WAL holds its Finalizing record");
    let (kept, after) = records.split_at(finalizing + 1);
    assert!(!after.is_empty(), "Committed follows Finalizing");
    assert!(
        after.iter().all(|state| state[280] == 2),
        "only Committed records follow Finalizing"
    );
    let cut = 96 + kept.iter().map(|state| 48 + state.len()).sum::<usize>();
    let file = OpenOptions::new().write(true).open(&wal).unwrap();
    file.set_len(u64::try_from(cut).unwrap()).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert_eq!(receiver_records(&wal).last().unwrap()[280], 1);
    let stranded = std::fs::read(&wal).unwrap();
    let inode = std::fs::metadata(&data).unwrap().ino();

    // The default restore still refuses Finalizing and changes nothing.
    let mut refused = fixture.receiver(&config, &wal, &data, None, 25);
    assert!(!refused.exit().success());
    let log = std::fs::read_to_string(&refused.log).unwrap();
    assert!(log.contains("unresolved"), "refusal reason: {log}");
    assert_eq!(std::fs::read(&wal).unwrap(), stranded);

    let resolving = || {
        let mut command = fixture.receiver_command(&config, &wal, &data, None, 25);
        command.arg("--resolve-finalizing");
        fixture.launch(command)
    };

    // Data that no longer matches the final intent is refused, untouched.
    let mut writer = OpenOptions::new().write(true).open(&data).unwrap();
    writer.write_all(b"X").unwrap();
    writer.sync_all().unwrap();
    let mut changed = resolving();
    assert!(!changed.exit().success());
    assert_eq!(std::fs::read(&wal).unwrap(), stranded);
    let mut writer = OpenOptions::new().write(true).open(&data).unwrap();
    writer.write_all(&bytes[..1]).unwrap();
    writer.sync_all().unwrap();
    drop(writer);

    // With the flag, the retained data is verified and recorded Committed, and
    // only the final-Proof exchange is restored.
    let mut resolved = resolving();
    assert_eq!(resolved.until("finalizing_resolved")["receipt"], receipt);
    let ready = resolved.until("ready");
    assert_eq!(ready["restored"], true);
    assert_eq!(ready["checkpoint"]["phase"], "committed");
    let records = receiver_records(&wal);
    // The resolution adds one Committed record and uses no attempt. Each attempt after `ready` saves its own
    // count before it accepts anyone, so records with a higher count may already follow.
    let attempts = |state: &[u8]| u32::from_be_bytes(state[272..276].try_into().unwrap());
    let before = attempts(&kept[finalizing]);
    let added: Vec<_> = records[kept.len()..]
        .iter()
        .map(|state| (state[280], attempts(state)))
        .collect();
    let expected: Vec<_> = (before..)
        .map(|count| (2, count))
        .take(added.len())
        .collect();
    assert!(!added.is_empty(), "no record of the resolution");
    assert_eq!(added, expected, "Finalizing was saved in attempt {before}");
    assert!(std::fs::read(&wal).unwrap().starts_with(&stranded));
    assert_eq!(std::fs::read(&data).unwrap(), bytes);
    assert_eq!(std::fs::metadata(&data).unwrap().ino(), inode);
    kill(
        Pid::from_raw(i32::try_from(resolved.child.id()).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    assert_eq!(resolved.until("receive_result")["durable_receipt"], receipt);
    let _ = resolved.exit();
}

#[test]
fn receiver_snapshot_exhaustion_prevents_data_writes_and_remains_exhausted_on_restore() {
    let fixture = Fixture::new();
    let wal = fixture.unique("receiver-wal");
    let data = fixture.inbox.join("transfer.data");
    let mut config = fixture.receiver_config(1, 8);
    let mut receiver = fixture.receiver(&config, &wal, &data, Some(1), 25);
    let address = receiver.until("ready")["address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    config["bind"] = json!(address);
    let mut send_config = fixture.sender_config(address, 1, 8);
    send_config["operation_timeout_secs"] = json!(1);
    let mut sender = fixture.sender(
        &send_config,
        &fixture.unique("sender-wal"),
        &fixture.source(b"12345678"),
        true,
        25,
    );
    let received = receiver.until("receive_result");
    assert!(!receiver.exit().success());
    assert_eq!(received["transfer"]["status"], "journal_blocked");
    assert_eq!(received["transfer"]["persistence"]["storage_full"], true);
    assert!(received["durable_receipt"].is_null());
    assert_eq!(std::fs::metadata(&data).unwrap().len(), 0);
    let before = std::fs::read(&wal).unwrap();
    assert_eq!(receiver_records(&wal).len(), 1);
    assert_ne!(
        sender.until("send_result")["transfer"]["status"],
        "complete"
    );
    assert!(!sender.exit().success());
    let mut restored = fixture.receiver(&config, &wal, &data, None, 25);
    let result = restored.until("receive_result");
    assert!(!restored.exit().success());
    assert_eq!(result["transfer"]["status"], "journal_blocked");
    assert_eq!(std::fs::read(&wal).unwrap(), before);
    assert_eq!(std::fs::metadata(&data).unwrap().len(), 0);
}

#[test]
fn killed_before_first_handshake_receiver_can_reopen_empty_inode_and_complete() {
    let fixture = Fixture::new();
    let wal = fixture.unique("receiver-wal");
    let data = fixture.inbox.join("transfer.data");
    let bytes = b"one original entry";
    let mut config = fixture.receiver_config(1, bytes.len());
    // The inbox lock and the one data file. A restart that charged the file again would be refused.
    config["clients"][0]["max_retained_entries"] = json!(2);
    let mut receiver = fixture.receiver(&config, &wal, &data, Some(32), 25);
    assert!(receiver.until("ready")["checkpoint"].is_null());
    receiver.crash();
    let inode = std::fs::metadata(&data).unwrap().ino();
    let header = std::fs::read(&wal).unwrap();
    let mut command = fixture.receiver_command(&config, &wal, &data, Some((32, 1_048_576)), 25);
    command.arg("--reopen-unstarted");
    let mut reopened = fixture.launch(command);
    let ready = reopened.until("ready");
    assert!(ready["checkpoint"].is_null());
    assert_eq!(std::fs::read(&wal).unwrap(), header);
    let address = ready["address"].as_str().unwrap().parse().unwrap();
    let mut sender = fixture.sender(
        &fixture.sender_config(address, 1, bytes.len()),
        &fixture.unique("sender-wal"),
        &fixture.source(bytes),
        true,
        25,
    );
    let sent = sender.until("send_result");
    assert!(sender.exit().success());
    let received = reopened.until("receiver_journal_attempt");
    assert_eq!(received["checkpoint"]["phase"], "committed");
    assert_eq!(received["transfer"]["receipt"], sent["transfer"]["receipt"]);
    reopened.stop(true);
    assert_eq!(std::fs::read(&data).unwrap(), bytes);
    assert_eq!(std::fs::metadata(&data).unwrap().ino(), inode);
}

#[test]
fn preflight_never_recreates_history_and_tls_refusal_never_creates_a_checkpoint() {
    let fixture = Fixture::new();
    let wal = fixture.unique("receiver-wal");
    let data = fixture.inbox.join("transfer.data");
    let mut config = fixture.receiver_config(1, 8);
    config["bind"] = json!("127.0.0.1:9443");
    let mut missing = fixture.receiver(&config, &wal, &data, None, 25);
    assert!(!missing.exit().success());
    assert!(!wal.exists());
    assert!(!data.exists());
    assert!(
        missing
            .events
            .try_iter()
            .all(|event| event.unwrap()["event"] != "ready")
    );
    config["bind"] = json!("127.0.0.1:0");
    let mut receiver = fixture.receiver(&config, &wal, &data, Some(16), 25);
    let address = receiver.until("ready")["address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mut wrong = fixture.sender_config(address, 1, 8);
    wrong["identity"] = fixture.identity("unlisted");
    let mut command = Command::new(BINARY);
    command
        .args(["send-journaled", "--config"])
        .arg(fixture.json_file(&wrong))
        .arg("--journal")
        .arg(fixture.unique("sender-wal"))
        .arg("--input")
        .arg(fixture.source(b"refused"))
        .args([
            "--attempts",
            "1",
            "--max-snapshots",
            "8",
            "--retry-delay-ms",
            "25",
        ]);
    let mut sender = fixture.launch(command);
    let result = receiver.until("receiver_journal_attempt");
    assert_eq!(result["transfer"]["status"], "tls_failed");
    assert!(result["checkpoint"].is_null());
    assert_ne!(
        sender.until("send_result")["transfer"]["status"],
        "complete"
    );
    assert!(!sender.exit().success());
    assert_eq!(std::fs::metadata(&wal).unwrap().len(), 96);
    assert_eq!(std::fs::metadata(&data).unwrap().len(), 0);
    receiver.stop(false);
}

/// The number of complete records in a journal to which its owner may still be appending.
fn complete_records(path: &Path) -> usize {
    let bytes = std::fs::read(path).unwrap();
    let mut offset = 96;
    let mut records = 0;
    while let Some(frame) = bytes.get(offset..offset + 16) {
        let size = u32::from_be_bytes(frame[8..12].try_into().unwrap()) as usize;
        offset += 16 + size + 32;
        if offset > bytes.len() {
            break;
        }
        records += 1;
    }
    records
}

/// Three full epochs and five bytes.
fn four_epochs() -> Vec<u8> {
    (0_usize..12293)
        .map(|n| ((n * 29) ^ (n / 251)).to_le_bytes()[0])
        .collect()
}

/// The records up to and including the first `Committed` one of a transfer that nothing disturbs.
fn records_of_an_undisturbed_transfer() -> usize {
    let fixture = Fixture::new();
    let bytes = four_epochs();
    let wal = fixture.unique("receiver-wal");
    let data = fixture.inbox.join("transfer.data");
    let mut receiver = fixture.receiver(
        &fixture.receiver_config(1, bytes.len()),
        &wal,
        &data,
        Some(64),
        25,
    );
    let address = receiver.until("ready")["address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mut sender = fixture.sender(
        &fixture.sender_config(address, 1, bytes.len()),
        &fixture.unique("sender-wal"),
        &fixture.source(&bytes),
        true,
        25,
    );
    assert_eq!(
        sender.until("send_result")["transfer"]["status"],
        "complete"
    );
    assert!(sender.exit().success());
    receiver.stop(true);
    let committed = receiver_records(&wal)
        .iter()
        .position(|state| state[280] == 2)
        .expect("a finished journal holds its Committed record");
    committed + 1
}

/// The header of a sender's journal, before its first snapshot.
const SENDER_HEADER: u64 = 48;

/// Kills receiver and sender as soon as the receiver's journal holds `wanted` records, and completes the
/// transfer with new processes. Returns the number of records that the kill really left, and the phase.
///
/// The receiver writes its first record before it answers the handshake, and the sender its first snapshot
/// after the answer. A pair killed between the two has no transfer in common: `docs/atpd_sender_journal.md`
/// refuses to resume such a sender, so both sides start again with new files.
fn kill_and_complete(wanted: usize) -> (usize, u8) {
    let started = Instant::now();
    let fixture = Fixture::new();
    let bytes = four_epochs();
    let digest = hex::encode(Sha256::digest(&bytes));
    let workers = 1 + wanted % 2;
    let source = fixture.source(&bytes);
    let data = fixture.inbox.join("transfer.data");
    let receiver_wal = fixture.unique("receiver-wal");
    let sender_wal = fixture.unique("sender-wal");
    let mut config = fixture.receiver_config(workers, bytes.len());
    let mut receiver = fixture.receiver(&config, &receiver_wal, &data, Some(64), 25);
    let address: SocketAddr = receiver.until("ready")["address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    config["bind"] = json!(address);
    let sender_config = fixture.sender_config(address, workers, bytes.len());
    let mut sender = fixture.sender(&sender_config, &sender_wal, &source, true, 25);
    let killed_pid = receiver.child.id();
    let waiting = Instant::now();
    while complete_records(&receiver_wal) < wanted {
        assert!(
            waiting.elapsed() < WAIT,
            "no record {wanted}; log {}",
            receiver.log.display()
        );
        thread::yield_now();
    }
    receiver.crash();
    let _ = sender.child.kill();
    let sender_was_done = sender.exit().success();

    // Reads the whole journal, so a torn record would fail here.
    let left = std::fs::read(&receiver_wal).unwrap();
    let records = receiver_records(&receiver_wal);
    let phase = records.last().unwrap()[280];
    let partial = std::fs::read(&data).unwrap();
    assert_eq!(partial, bytes[..partial.len()]);
    let inode = std::fs::metadata(&data).unwrap().ino();
    assert!(!sender_was_done || phase == 2, "a proof before the commit");

    let in_common = std::fs::metadata(&sender_wal).unwrap().len() > SENDER_HEADER;
    let (receiver_wal, data, sender_wal, inode) = if in_common {
        (receiver_wal, data, sender_wal, inode)
    } else {
        assert_eq!((records.len(), phase, partial.len()), (1, 0, 0));
        let mut refused = fixture.sender(&sender_config, &sender_wal, &source, false, 25);
        assert!(!refused.exit().success());
        assert_eq!(
            refused.events.try_iter().count(),
            0,
            "a refusal before any attempt"
        );
        assert_eq!(std::fs::metadata(&sender_wal).unwrap().len(), SENDER_HEADER);
        // The abandoned file stays in the inbox and counts there.
        config["clients"][0]["max_retained_entries"] = json!(3);
        let data = fixture.inbox.join("again.data");
        (
            fixture.unique("receiver-wal"),
            data,
            fixture.unique("sender-wal"),
            0,
        )
    };
    let mut receiver = if in_common {
        let mut command = fixture.receiver_command(&config, &receiver_wal, &data, None, 25);
        if phase == 1 {
            command.arg("--resolve-finalizing");
        }
        fixture.launch(command)
    } else {
        fixture.receiver(&config, &receiver_wal, &data, Some(64), 25)
    };
    assert_eq!(receiver.until("ready")["restored"], in_common);
    if !sender_was_done {
        let mut sender = fixture.sender(&sender_config, &sender_wal, &source, !in_common, 25);
        let sent = sender.until("send_result");
        assert_eq!(sent["transfer"]["status"], "complete", "{sent}");
        assert_eq!(sent["transfer"]["receipt"]["sha256"], digest);
        assert!(sender.exit().success());
        while receiver.until("receiver_journal_attempt")["transfer"]["status"] != "complete" {}
    }
    let restarted_pid = receiver.child.id();
    kill(
        Pid::from_raw(i32::try_from(restarted_pid).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    let ended = receiver.until("receive_result");
    let _ = receiver.exit();
    assert_eq!(ended["durable_receipt"]["sha256"], digest, "{ended}");
    assert_eq!(std::fs::read(&data).unwrap(), bytes);
    if in_common {
        assert_eq!(std::fs::metadata(&data).unwrap().ino(), inode);
        assert!(std::fs::read(&receiver_wal).unwrap().starts_with(&left));
    }
    // The file and its lock: the new process received into the old file, unless that one was abandoned.
    let files = std::fs::read_dir(&fixture.inbox).unwrap().count();
    assert_eq!(files, if in_common { 2 } else { 3 });
    assert_eq!(receiver_records(&receiver_wal).last().unwrap()[280], 2);

    let row = json!({
        "schema_version": 1, "bead_id": "asupersync-bi2462.234",
        "scenario_id": "E2E-ATPNET-15", "step": "kill_and_resume",
        "commit": std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned()),
        "killed_at": {"wanted_records": wanted, "records": records.len(), "phase": phase,
            "data_bytes": partial.len()},
        "pid": killed_pid, "restarted_pid": restarted_pid, "sender_was_done": sender_was_done,
        "resumed": in_common, "bytes": bytes.len(), "sha256": digest, "observed_outcome": "passed",
        "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap(),
    });
    println!("E2E_ROW {row}");
    (records.len(), phase)
}

/// E2E-ATPNET-15. The kernel keeps what a killed process has written, so this shows recovery from the
/// death of the processes, not from a power cut.
#[test]
fn a_transfer_killed_after_any_journal_record_is_completed_by_new_processes() {
    let committed = records_of_an_undisturbed_transfer();
    assert!(
        committed >= 6,
        "four epochs, Finalizing and Committed need more than {committed} records"
    );
    let mut phases = [false; 3];
    for wanted in 1..=committed {
        // The receiver can write one more record before the signal ends it. Such a transfer has to be
        // completed as well, but it does not count for `wanted`.
        let mut tries = 0;
        loop {
            let (found, phase) = kill_and_complete(wanted);
            phases[usize::from(phase)] = true;
            if found == wanted {
                break;
            }
            tries += 1;
            assert!(tries < 20, "no kill left exactly {wanted} records");
        }
    }
    assert_eq!(
        phases, [true; 3],
        "killed while receiving, finalizing and after the commit"
    );
}
