//! `atp serve` and `atpd start` drain and exit 0 on SIGINT/SIGTERM (vlf155).
//!
//! br-asupersync-vlf155. Each test runs a real daemon binary and signals it. The first signal must
//! cancel the receive loop: an in-flight receive is aborted and drained, so no
//! staging directory survives and the aborted transfer is reported; a final
//! stopped status follows; the process exits 0.
//!
//! `atpd` first takes no more transfers and lets the running ones go on for most of
//! `service.shutdown_timeout_secs` (asupersync-fas2rq). It aborts what is left then.
//!
//! Before the fix `atp serve` installed no handler, so the signal's default
//! action killed it (no exit code, terminating signal 15 or 2) and left an
//! in-flight receive's staging directory behind. `atpd` caught the signal but
//! never cancelled its transfer listeners: the runtime teardown dropped an
//! in-flight receive without reporting it, and the listeners never returned.
//!
//! Gated on `atp-cli` and `atpd-daemon`: both binaries, and so
//! `CARGO_BIN_EXE_atp` and `CARGO_BIN_EXE_atpd`, exist only with those
//! features. Run with
//! `cargo test --features atp-cli,atpd-daemon --test atp_daemon_signal_shutdown`.
#![cfg(all(unix, feature = "atp-cli", feature = "atpd-daemon"))]

use asupersync::cx::Cx;
use asupersync::net::atp::transport_common::FilterSet;
use asupersync::net::atp::transport_tcp::{TransferConfig, send_path_filtered};
use asupersync::runtime::RuntimeBuilder;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const ATP_BIN: &str = env!("CARGO_BIN_EXE_atp");
const ATPD_BIN: &str = env!("CARGO_BIN_EXE_atpd");
/// Upper bound for a daemon to report readiness, or a probe connection.
const READY_LIMIT: Duration = Duration::from_secs(30);
/// Upper bound for a daemon to exit after the first signal.
///
/// It is well below the receive loops' 60 s idle accept wait, so an idle
/// daemon that exits in time was woken by the signal, not by a timeout.
const EXIT_LIMIT: Duration = Duration::from_secs(20);
/// Upper bound for a daemon's pipes to close once the process has exited.
const PIPE_LIMIT: Duration = Duration::from_secs(10);
/// Upper bound for a transfer to put its staging directory on disk.
const IN_FLIGHT_LIMIT: Duration = Duration::from_secs(30);
/// Longest the parked TCP sender stays parked if the test never releases it.
const SENDER_PARK_LIMIT: Duration = Duration::from_secs(120);
/// Upper bound for the released TCP sender to finish.
///
/// It fails, because its peer is gone. The bound exceeds the 60 s transport
/// idle timeout, the sender's worst case.
const SENDER_FINISH_LIMIT: Duration = Duration::from_secs(90);
/// Size of each of the two payload files: four 256 KiB ATP-over-TCP chunks.
const ENTRY_BYTES: usize = 1024 * 1024;
/// RQ receiver quiet window after a round marker, in milliseconds.
///
/// The receiver commits only after this window, so the transfer stays in
/// flight, with its staging directory on disk, for the whole test.
const RQ_HOLD_TAIL_DRAIN_MS: &str = "600000";
/// QUIC sender cap in bytes per second.
///
/// The 4 MiB payload then takes about a minute, far longer than the test needs
/// to signal the receiver.
const QUIC_HOLD_BWLIMIT: &str = "65536";
const TCP_STAGING_PREFIX: &str = ".atp-staging-";
const RQ_STAGING_PREFIX: &str = ".atp-rq-staging-";
const QUIC_STAGING_PREFIX: &str = ".atp-quic-staging-";
const ATP_FAILED_PREFIX: &str = "atp: transfer failed: ";
/// The RQ symbol-auth key the other RQ loopback tests use.
const VALID_KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const ATPD_FAILED: &str = "ATP transfer failed: ";
const ATPD_QUIC_FAILED: &str = "ATP QUIC transfer failed";
const ATPD_COMMITTED: &str = "committed to inbox";
const ATPD_FINISHING: &str = "ATP daemon takes no more transfers; the running ones have";
/// `service.shutdown_timeout_secs` for the tests whose transfer never goes on: ten seconds in which
/// it could, and five for the cleanup. The sum is below [`EXIT_LIMIT`].
const PARKED_STOP_SECS: u64 = 15;
const ATPD_LISTENER_DRAINED: &str = "ATP transfer listener drained and stopped";
const ATPD_LISTENERS_DRAINED: &str = "ATP transfer listeners drained";
const ATPD_STOPPED: &str = "ATP daemon stopped";

// Canonical CA + leaf chain shared with the other ATP QUIC loopback tests. The
// leaf has SAN DNS:localhost / IP:127.0.0.1 and is valid until 2126.
const LEAF_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBwTCCAWigAwIBAgIUTQyiZ96ufyKHVqRYRZBXpRQABGMwCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMYXRwcS10ZXN0LWNhMCAXDTI2MDYxNjA1MTYyM1oYDzIxMjYw\n\
NTIzMDUxNjIzWjAUMRIwEAYDVQQDDAlhdHBxLXRlc3QwWTATBgcqhkjOPQIBBggq\n\
hkjOPQMBBwNCAASqge/wCghqQ7mK2i0YFNQQqYuxtyBbxlDvlrJDWhuXLXcrwcK4\n\
eQkpN3QBVt6JLUpAuYpUrQYUSL28G0cYl4hdo4GSMIGPMBoGA1UdEQQTMBGCCWxv\n\
Y2FsaG9zdIcEfwAAATATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAA\n\
MA4GA1UdDwEB/wQEAwIHgDAdBgNVHQ4EFgQUTWWIxYJyvXlJNVcDd8An36rhuMQw\n\
HwYDVR0jBBgwFoAUG872eUJJNl9C6SZHmR9sCRNzvtYwCgYIKoZIzj0EAwIDRwAw\n\
RAIgOkNWPyvljX7zxCWN9sJ/rpX7XV5ubXvNrPdV70sF8oECIGtMuJr6XEmcump1\n\
YuX2YYZ2gAU6aNU/up/PediXcN5u\n\
-----END CERTIFICATE-----\n";

const LEAF_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpE59cRbMDhBIZaha\n\
UPAvB8O86PWbkhxy/8cx/FrSa1ShRANCAASqge/wCghqQ7mK2i0YFNQQqYuxtyBb\n\
xlDvlrJDWhuXLXcrwcK4eQkpN3QBVt6JLUpAuYpUrQYUSL28G0cYl4hd\n\
-----END PRIVATE KEY-----\n";

const CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBlDCCATugAwIBAgIUYOTxo/FMMZjqCnJT+IDmJ2BNux0wCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMYXRwcS10ZXN0LWNhMCAXDTI2MDYxNjA1MTYyM1oYDzIxMjYw\n\
NTIzMDUxNjIzWjAXMRUwEwYDVQQDDAxhdHBxLXRlc3QtY2EwWTATBgcqhkjOPQIB\n\
BggqhkjOPQMBBwNCAASAsNg5paEJFgZwYGu7aCzsZYPyDyjzzcT7fi3O5JHGW0xA\n\
pTqjgqykWTDkyfwdITXWXIfrx2D2+QwoGXOV4OFSo2MwYTAdBgNVHQ4EFgQUG872\n\
eUJJNl9C6SZHmR9sCRNzvtYwHwYDVR0jBBgwFoAUG872eUJJNl9C6SZHmR9sCRNz\n\
vtYwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwID\n\
RwAwRAIgFLcs0Qdsy190QfKzpvLj28srfpw6wZ2PURF20N+twm8CIFZMWnG65VsE\n\
WkX8ykcdUfalGtZ1XFOTo+aaWs+3gyI1\n\
-----END CERTIFICATE-----\n";

/// A fresh scratch root with no symlinked ancestor.
///
/// macOS `$TMPDIR` lives under `/var -> /private/var`, and the ATP receivers
/// reject a destination with a symlinked ancestor. Roots are kept for
/// forensics, like the other ATP loopback tests.
fn scratch_root(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let root = std::env::temp_dir().join(format!(
        "asupersync-daemon-signal-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("create scratch root");
    root.canonicalize().expect("canonicalize scratch root")
}

fn write_file(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent directory");
    }
    std::fs::write(path, contents).expect("write file");
}

/// Writes a payload directory of two files, `entry_bytes` each.
fn write_payload(root: &Path, entry_bytes: usize) -> PathBuf {
    let source = root.join("payload");
    let bytes: Vec<u8> = (0..entry_bytes).map(|index| (index % 251) as u8).collect();
    write_file(&source.join("a.bin"), &bytes);
    write_file(&source.join("b.bin"), &bytes);
    source
}

/// The QUIC receiver's certificate and key, and the CA its senders trust.
struct TlsFiles {
    cert: PathBuf,
    key: PathBuf,
    ca: PathBuf,
}

fn write_tls_files(root: &Path) -> TlsFiles {
    let tls = TlsFiles {
        cert: root.join("tls/leaf.pem"),
        key: root.join("tls/leaf.key"),
        ca: root.join("tls/ca.pem"),
    };
    write_file(&tls.cert, LEAF_CERT_PEM.as_bytes());
    write_file(&tls.key, LEAF_KEY_PEM.as_bytes());
    write_file(&tls.ca, CA_CERT_PEM.as_bytes());
    tls
}

/// A loopback address whose UDP port was free a moment ago.
///
/// Persistent QUIC serve needs a fixed port; the other QUIC loopback tests
/// reserve one the same way.
fn reserve_udp_port() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("reserve a UDP port");
    socket.local_addr().expect("reserved UDP address")
}

/// Every entry of `dir` as a file name, sorted; empty if `dir` does not exist.
fn dir_entries(dir: &Path) -> Vec<String> {
    let read = match std::fs::read_dir(dir) {
        Ok(read) => read,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => panic!("read {}: {error}", dir.display()),
    };
    let mut names: Vec<String> = read
        .map(|entry| {
            entry
                .expect("read directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

fn with_prefix(entries: &[String], prefix: &str) -> Vec<String> {
    entries
        .iter()
        .filter(|name| name.starts_with(prefix))
        .cloned()
        .collect()
}

/// Polls `dir` until an entry starting with `prefix` appears; empty if none did.
fn wait_for_entry(dir: &Path, prefix: &str, limit: Duration) -> Vec<String> {
    let deadline = Instant::now() + limit;
    loop {
        let found = with_prefix(&dir_entries(dir), prefix);
        if !found.is_empty() || Instant::now() >= deadline {
            return found;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn count_prefixed(lines: &[String], prefix: &str) -> usize {
    lines.iter().filter(|line| line.starts_with(prefix)).count()
}

fn count_containing(lines: &[String], needle: &str) -> usize {
    lines.iter().filter(|line| line.contains(needle)).count()
}

fn signal_name(signal: Option<i32>) -> String {
    signal.map_or_else(
        || "none".to_string(),
        |raw| Signal::try_from(raw).map_or_else(|_| format!("signal {raw}"), |sig| sig.to_string()),
    )
}

fn describe_status(status: Option<ExitStatus>) -> String {
    status.map_or_else(
        || format!("still running after {EXIT_LIMIT:?} (then killed)"),
        |status| {
            format!(
                "exit code {:?}, terminating signal {}",
                status.code(),
                signal_name(status.signal())
            )
        },
    )
}

/// Removes ANSI CSI sequences, so a colored log line still matches its text.
fn strip_ansi(line: &str) -> String {
    let mut plain = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            plain.push(c);
            continue;
        }
        // CSI: ESC '[' parameters, then one final byte in '@'..='~'.
        if chars.next() == Some('[') {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        }
    }
    plain
}

/// Forwards each line read from `pipe`, without ANSI escapes, to the receiver.
fn line_channel(pipe: impl Read + Send + 'static) -> mpsc::Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(pipe).lines() {
            let Ok(line) = line else { break };
            if sender.send(strip_ansi(&line)).is_err() {
                break;
            }
        }
    });
    receiver
}

/// Appends lines from `lines` to `into` until its sender hangs up.
///
/// Gives up after `PIPE_LIMIT` and records that the pipe was still open.
fn drain_lines(lines: &mpsc::Receiver<String>, into: &mut Vec<String>, pipe: &str) {
    let deadline = Instant::now() + PIPE_LIMIT;
    loop {
        match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(line) => into.push(line),
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                into.push(format!("<{pipe} still open after {PIPE_LIMIT:?}>"));
                return;
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Pipe {
    Stdout,
    Stderr,
}

/// A child process and its output.
///
/// Dropping it kills and reaps a child that is still running, so no test path
/// leaves a process behind.
struct Process {
    label: &'static str,
    child: Option<Child>,
    stdout: mpsc::Receiver<String>,
    stderr: mpsc::Receiver<String>,
    stdout_seen: Vec<String>,
    stderr_seen: Vec<String>,
}

impl Process {
    fn spawn(label: &'static str, command: &mut Command) -> Self {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("start {label}: {error}"));
        let out = child.stdout.take();
        let err = child.stderr.take();
        let (Some(out), Some(err)) = (out, err) else {
            let _ = child.kill();
            let _ = child.wait();
            unreachable!("both {label} pipes were requested");
        };
        Self {
            label,
            child: Some(child),
            stdout: line_channel(out),
            stderr: line_channel(err),
            stdout_seen: Vec::new(),
            stderr_seen: Vec::new(),
        }
    }

    /// Reads `pipe` until `find` returns `Some` for a line; `None` if none did.
    fn wait_for<T>(
        &mut self,
        pipe: Pipe,
        limit: Duration,
        mut find: impl FnMut(&str) -> Option<T>,
    ) -> Option<T> {
        let deadline = Instant::now() + limit;
        let (lines, seen) = match pipe {
            Pipe::Stdout => (&self.stdout, &mut self.stdout_seen),
            Pipe::Stderr => (&self.stderr, &mut self.stderr_seen),
        };
        while let Ok(line) = lines.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            let found = find(&line);
            seen.push(line);
            if found.is_some() {
                return found;
            }
        }
        None
    }

    fn signal(&self, signal: Signal) {
        let id = self.child.as_ref().expect("child is owned").id();
        let pid = Pid::from_raw(i32::try_from(id).expect("PID fits pid_t"));
        kill(pid, signal)
            .unwrap_or_else(|error| panic!("send {signal} to {}: {error}", self.label));
    }

    fn is_running(&mut self) -> bool {
        self.child.as_mut().is_some_and(|child| {
            child
                .try_wait()
                .unwrap_or_else(|error| panic!("poll {}: {error}", self.label))
                .is_none()
        })
    }

    /// Waits up to `limit` for the process to exit.
    ///
    /// Returns `None` if it was still running; it is then killed and reaped, so
    /// its output can still be collected.
    fn wait_exit(&mut self, limit: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + limit;
        loop {
            let child = self.child.as_mut().expect("child is owned");
            let polled = child
                .try_wait()
                .unwrap_or_else(|error| panic!("poll {}: {error}", self.label));
            if let Some(status) = polled {
                self.child = None;
                return Some(status);
            }
            if Instant::now() >= deadline {
                self.kill();
                return None;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Kills and reaps the process if it has not been reaped yet.
    fn kill(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Every line of `pipe`, read until it closes.
    fn all_lines(&mut self, pipe: Pipe) -> Vec<String> {
        let (lines, seen, name) = match pipe {
            Pipe::Stdout => (&self.stdout, &mut self.stdout_seen, "stdout"),
            Pipe::Stderr => (&self.stderr, &mut self.stderr_seen, "stderr"),
        };
        let mut all = std::mem::take(seen);
        drain_lines(lines, &mut all, name);
        all
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.kill();
    }
}

/// An in-process ATP-over-TCP sender that parks after its first file.
///
/// It parks inside the progress callback, after the first entry's bytes were
/// written and before the second entry starts, so the receiver holds an open
/// staging directory and cannot commit until the sender is released.
struct ParkedSender {
    parked: mpsc::Receiver<(u64, u64)>,
    release: mpsc::Sender<()>,
    outcome: mpsc::Receiver<Result<bool, String>>,
}

impl ParkedSender {
    fn start(addr: SocketAddr, source: PathBuf) -> Self {
        let (parked_tx, parked) = mpsc::channel();
        let (release, release_rx) = mpsc::channel::<()>();
        let (outcome_tx, outcome) = mpsc::channel();
        thread::spawn(move || {
            let runtime = RuntimeBuilder::multi_thread()
                .build()
                .expect("sender runtime");
            let result = runtime.block_on(runtime.handle().spawn(async move {
                let cx = Cx::current().expect("sender cx");
                let filter = FilterSet::new();
                // Taken at the first mid-transfer progress report, so the
                // sender parks exactly once.
                let mut park = Some((parked_tx, release_rx));
                send_path_filtered(
                    &cx,
                    addr,
                    &source,
                    TransferConfig::default(),
                    "vlf155-parked-sender",
                    &filter,
                    move |sent, total| {
                        if sent < total
                            && let Some((parked_tx, release_rx)) = park.take()
                        {
                            let _ = parked_tx.send((sent, total));
                            let _ = release_rx.recv_timeout(SENDER_PARK_LIMIT);
                        }
                    },
                )
                .await
            }));
            let _ = outcome_tx.send(
                result
                    .map(|report| report.receipt.committed)
                    .map_err(|error| error.to_string()),
            );
        });
        Self {
            parked,
            release,
            outcome,
        }
    }

    /// Waits for the park point and returns `(bytes_sent, total_bytes)` there.
    fn wait_parked(&self) -> (u64, u64) {
        self.parked
            .recv_timeout(IN_FLIGHT_LIMIT)
            .unwrap_or_else(|error| {
                panic!(
                    "the sender did not reach its park point within {IN_FLIGHT_LIMIT:?}: {error}"
                )
            })
    }

    /// Releases the sender and returns whether it reported a committed receipt.
    fn finish(self) -> Result<bool, String> {
        let Self {
            release, outcome, ..
        } = self;
        drop(release);
        outcome
            .recv_timeout(SENDER_FINISH_LIMIT)
            .unwrap_or_else(|error| {
                Err(format!(
                    "sender did not finish within {SENDER_FINISH_LIMIT:?}: {error}"
                ))
            })
    }
}

// ─── atp serve ───────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
enum AtpTransport {
    Tcp,
    Rq,
    Quic,
}

impl AtpTransport {
    const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Rq => "rq",
            Self::Quic => "quic",
        }
    }

    /// The `listening` line's prefix, and the text that follows the address.
    const fn listening_line(self) -> (&'static str, &'static str) {
        match self {
            Self::Tcp => ("atp: tcp listening on ", ", dest "),
            Self::Rq => ("atp: rq control listening on ", " (udp on "),
            Self::Quic => ("atp: quic listening on ", ", dest "),
        }
    }

    const fn staging_prefix(self) -> &'static str {
        match self {
            Self::Tcp => TCP_STAGING_PREFIX,
            Self::Rq => RQ_STAGING_PREFIX,
            Self::Quic => QUIC_STAGING_PREFIX,
        }
    }
}

/// `atp serve <dest>` on loopback for `transport`, plus `extra` arguments.
///
/// RQ authenticates symbols with the shared test key, as the other RQ loopback
/// tests do. QUIC presents the canonical leaf certificate on a reserved port.
fn atp_serve_command(root: &Path, dest: &Path, transport: AtpTransport, extra: &[&str]) -> Command {
    let mut command = Command::new(ATP_BIN);
    command
        .arg("serve")
        .arg(dest)
        .args(["--transport", transport.name()]);
    match transport {
        AtpTransport::Tcp => {
            command.args(["--listen", "127.0.0.1:0"]);
        }
        AtpTransport::Rq => {
            command.args([
                "--listen",
                "127.0.0.1:0",
                "--no-delta",
                "--rq-auth-key-hex",
                VALID_KEY_HEX,
            ]);
        }
        AtpTransport::Quic => {
            let tls = write_tls_files(root);
            command
                .arg("--listen")
                .arg(reserve_udp_port().to_string())
                .arg("--no-delta")
                .arg("--server-cert")
                .arg(&tls.cert)
                .arg("--server-key")
                .arg(&tls.key);
        }
    }
    command.args(extra);
    command
}

/// Reads the daemon's `listening` line on stderr and returns its address.
fn atp_listening(daemon: &mut Process, transport: AtpTransport) -> SocketAddr {
    let (prefix, after) = transport.listening_line();
    daemon
        .wait_for(Pipe::Stderr, READY_LIMIT, |line| {
            let (address, _) = line.strip_prefix(prefix)?.split_once(after)?;
            address.parse().ok()
        })
        .unwrap_or_else(|| {
            panic!(
                "atp serve printed no `{prefix}` line within {READY_LIMIT:?}; stderr: {:?}",
                daemon.stderr_seen
            )
        })
}

/// What an `atp serve` daemon left behind after a signal.
struct AtpStop {
    status: Option<ExitStatus>,
    stdout: Vec<String>,
    stderr: Vec<String>,
    dest_entries: Vec<String>,
}

fn stop_atp(daemon: &mut Process, signal: Signal, dest: &Path) -> AtpStop {
    daemon.signal(signal);
    let status = daemon.wait_exit(EXIT_LIMIT);
    AtpStop {
        status,
        stdout: daemon.all_lines(Pipe::Stdout),
        stderr: daemon.all_lines(Pipe::Stderr),
        dest_entries: dir_entries(dest),
    }
}

/// The problems with an `atp serve` stop.
///
/// It must exit 0, print the final status on both pipes, report exactly
/// `failed_lines` failed transfers, and leave the destination empty.
fn atp_stop_problems(
    stop: &AtpStop,
    signal: Signal,
    transport: AtpTransport,
    listen: SocketAddr,
    aborted: u64,
    failed_lines: usize,
) -> Vec<String> {
    let name = transport.name();
    let mut problems = Vec::new();
    if stop.status.and_then(|status| status.code()) != Some(0) {
        problems.push(format!(
            "{signal} must stop atp serve ({name}) with exit 0; got {}",
            describe_status(stop.status)
        ));
    }
    let expected = serde_json::json!({
        "event": "atp_serve_stopped",
        "transport": name,
        "listen_address": listen.to_string(),
        "aborted_receives": aborted,
    });
    let events: Vec<Option<Value>> = stop
        .stdout
        .iter()
        .map(|line| serde_json::from_str(line).ok())
        .collect();
    if events != [Some(expected.clone())] {
        problems.push(format!(
            "stdout must be exactly the final event {expected}; got {:?}",
            stop.stdout
        ));
    }
    let stopped =
        format!("atp: {name} serve stopped on {listen}; aborted {aborted} in-flight receive(s)");
    let stopped_lines = stop.stderr.iter().filter(|line| **line == stopped).count();
    if stopped_lines != 1 {
        problems.push(format!(
            "stderr must carry `{stopped}` once; found it {stopped_lines} time(s)"
        ));
    }
    let failed = count_prefixed(&stop.stderr, ATP_FAILED_PREFIX);
    if failed != failed_lines {
        problems.push(format!(
            "expected {failed_lines} failed-transfer line(s) on stderr; got {failed}"
        ));
    }
    let staging = with_prefix(&stop.dest_entries, transport.staging_prefix());
    if !staging.is_empty() {
        problems.push(format!(
            "staging directories survived the stop: {staging:?}"
        ));
    }
    if !stop.dest_entries.is_empty() {
        problems.push(format!(
            "the destination must stay empty: {:?}",
            stop.dest_entries
        ));
    }
    problems
}

/// An idle `atp serve` stops on `signal` with exit 0 and its final status.
///
/// For TCP and RQ a probe connection that closes at once is accepted and
/// reported as a failed transfer before the signal. The report proves the loop
/// runs and is back in its idle accept wait (60 s for TCP, unbounded for RQ),
/// so an exit within `EXIT_LIMIT` means the signal woke that wait. QUIC's idle
/// accept also waits 60 s for a handshake, and its stop must report no
/// transfer at all.
fn assert_idle_atp_serve_stops(label: &str, transport: AtpTransport, signal: Signal) {
    let root = scratch_root(label);
    let dest = root.join("inbox");
    let mut daemon = Process::spawn(
        "atp serve",
        &mut atp_serve_command(&root, &dest, transport, &[]),
    );
    let listen = atp_listening(&mut daemon, transport);

    let probes = if matches!(transport, AtpTransport::Quic) {
        0
    } else {
        drop(TcpStream::connect(listen).expect("probe the daemon's listener"));
        let reported = daemon.wait_for(Pipe::Stderr, READY_LIMIT, |line| {
            line.starts_with(ATP_FAILED_PREFIX).then_some(())
        });
        assert!(
            reported.is_some(),
            "atp serve ({}) never reported the probe connection; stderr so far: {:?}",
            transport.name(),
            daemon.stderr_seen
        );
        1
    };

    let stop = stop_atp(&mut daemon, signal, &dest);
    let problems = atp_stop_problems(&stop, signal, transport, listen, 0, probes);
    assert!(
        problems.is_empty(),
        "{problems:#?}\nscratch root: {}\nstdout: {:#?}\nstderr: {:#?}",
        root.display(),
        stop.stdout,
        stop.stderr
    );
}

#[test]
fn atp_serve_tcp_sigterm_idle_exits_zero_with_a_stopped_event() {
    assert_idle_atp_serve_stops("tcp-idle-term", AtpTransport::Tcp, Signal::SIGTERM);
}

#[test]
fn atp_serve_tcp_sigint_idle_exits_zero_with_a_stopped_event() {
    assert_idle_atp_serve_stops("tcp-idle-int", AtpTransport::Tcp, Signal::SIGINT);
}

#[test]
fn atp_serve_rq_sigterm_idle_exits_zero_with_a_stopped_event() {
    assert_idle_atp_serve_stops("rq-idle-term", AtpTransport::Rq, Signal::SIGTERM);
}

#[cfg(feature = "tls-ring")]
#[test]
fn atp_serve_quic_sigterm_idle_exits_zero_and_reports_no_transfer() {
    assert_idle_atp_serve_stops("quic-idle-term", AtpTransport::Quic, Signal::SIGTERM);
}

/// SIGTERM during a TCP transfer aborts the receive through the drain.
///
/// The formerly failing state is witnessed before the signal: the sender is
/// parked mid-transfer and the receive's staging directory is on disk.
#[test]
fn atp_serve_tcp_sigterm_mid_transfer_drains_the_receive() {
    let root = scratch_root("tcp-in-flight");
    let source = write_payload(&root, ENTRY_BYTES);
    let dest = root.join("inbox");
    let mut daemon = Process::spawn(
        "atp serve",
        &mut atp_serve_command(&root, &dest, AtpTransport::Tcp, &[]),
    );
    let listen = atp_listening(&mut daemon, AtpTransport::Tcp);
    let sender = ParkedSender::start(listen, source);
    let (sent, total) = sender.wait_parked();
    assert!(
        0 < sent && sent < total,
        "the sender must park mid-transfer, at {sent} of {total} bytes"
    );
    let staging_before = wait_for_entry(&dest, TCP_STAGING_PREFIX, IN_FLIGHT_LIMIT);
    assert!(
        !staging_before.is_empty(),
        "the in-flight receive never put a staging directory into {}: {:?}",
        dest.display(),
        dir_entries(&dest)
    );

    let stop = stop_atp(&mut daemon, Signal::SIGTERM, &dest);
    let send_outcome = sender.finish();
    let mut problems = atp_stop_problems(&stop, Signal::SIGTERM, AtpTransport::Tcp, listen, 1, 1);
    if send_outcome == Ok(true) {
        problems.push("the sender reported a committed receipt for an aborted transfer".into());
    }
    assert!(
        problems.is_empty(),
        "{problems:#?}\nstaging before the signal: {staging_before:?}\nsender outcome: \
         {send_outcome:?}\nscratch root: {}\nstdout: {:#?}\nstderr: {:#?}",
        root.display(),
        stop.stdout,
        stop.stderr
    );
}

/// SIGTERM during an RQ transfer aborts the receive in place.
///
/// The receiver's 600 s quiet window after the sender's round marker keeps the
/// transfer uncommitted with its staging directory on disk. A receiver repair
/// overhead above 1.001 rules out the control-stream source lane, so the
/// transfer takes the UDP spray path that has that window. The staging
/// directory is witnessed before the signal.
#[test]
fn atp_serve_rq_sigterm_mid_transfer_drains_the_receive() {
    let root = scratch_root("rq-in-flight");
    let source = write_payload(&root, ENTRY_BYTES);
    let dest = root.join("inbox");
    let hold = [
        "--rq-tail-drain-ms",
        RQ_HOLD_TAIL_DRAIN_MS,
        "--repair-overhead",
        "1.05",
    ];
    let mut daemon = Process::spawn(
        "atp serve",
        &mut atp_serve_command(&root, &dest, AtpTransport::Rq, &hold),
    );
    let listen = atp_listening(&mut daemon, AtpTransport::Rq);
    let mut sender = Process::spawn(
        "atp send",
        Command::new(ATP_BIN)
            .arg("send")
            .arg(&source)
            .arg(listen.to_string())
            .args(["--transport", "rq", "--no-delta", "--streams", "1"])
            .args([
                "--repair-overhead",
                "1.05",
                "--rq-auth-key-hex",
                VALID_KEY_HEX,
            ]),
    );
    let staging_before = wait_for_entry(&dest, RQ_STAGING_PREFIX, IN_FLIGHT_LIMIT);
    if staging_before.is_empty() {
        sender.kill();
        panic!(
            "the RQ receive never put a staging directory into {}: {:?}\nsender stderr: {:?}",
            dest.display(),
            dir_entries(&dest),
            sender.all_lines(Pipe::Stderr)
        );
    }

    let stop = stop_atp(&mut daemon, Signal::SIGTERM, &dest);
    sender.kill();
    let problems = atp_stop_problems(&stop, Signal::SIGTERM, AtpTransport::Rq, listen, 1, 1);
    assert!(
        problems.is_empty(),
        "{problems:#?}\nstaging before the signal: {staging_before:?}\nscratch root: {}\n\
         stdout: {:#?}\nstderr: {:#?}",
        root.display(),
        stop.stdout,
        stop.stderr
    );
}

/// SIGTERM during a QUIC transfer aborts the receive and reports it.
///
/// The sender's `--bwlimit` cap keeps the 4 MiB transfer in flight for about a
/// minute (a capped sender never takes QUIC's unpaced source-stream lane). The
/// staging directory and a still-running sender are witnessed before the
/// signal.
#[cfg(feature = "tls-ring")]
#[test]
fn atp_serve_quic_sigterm_mid_transfer_drains_the_receive() {
    let root = scratch_root("quic-in-flight");
    let source = write_payload(&root, 2 * ENTRY_BYTES);
    let dest = root.join("inbox");
    let mut daemon = Process::spawn(
        "atp serve",
        &mut atp_serve_command(&root, &dest, AtpTransport::Quic, &[]),
    );
    let listen = atp_listening(&mut daemon, AtpTransport::Quic);
    let tls = write_tls_files(&root);
    let mut sender = Process::spawn(
        "atp send",
        Command::new(ATP_BIN)
            .arg("send")
            .arg(&source)
            .arg(listen.to_string())
            .args([
                "--transport",
                "quic",
                "--no-delta",
                "--bwlimit",
                QUIC_HOLD_BWLIMIT,
            ])
            .args(["--server-name", "localhost", "--ca"])
            .arg(&tls.ca),
    );
    let staging_before = wait_for_entry(&dest, QUIC_STAGING_PREFIX, IN_FLIGHT_LIMIT);
    let sending = sender.is_running();
    if staging_before.is_empty() || !sending {
        sender.kill();
        panic!(
            "the QUIC transfer was not in flight (staging {staging_before:?}, sender running \
             {sending}) in {}: {:?}\nsender stderr: {:?}",
            dest.display(),
            dir_entries(&dest),
            sender.all_lines(Pipe::Stderr)
        );
    }

    let stop = stop_atp(&mut daemon, Signal::SIGTERM, &dest);
    sender.kill();
    let problems = atp_stop_problems(&stop, Signal::SIGTERM, AtpTransport::Quic, listen, 1, 1);
    assert!(
        problems.is_empty(),
        "{problems:#?}\nstaging before the signal: {staging_before:?}\nscratch root: {}\n\
         stdout: {:#?}\nstderr: {:#?}",
        root.display(),
        stop.stdout,
        stop.stderr
    );
}

// ─── atpd ────────────────────────────────────────────────────────────────────

/// The config file of every `atpd` in this suite, below its scratch root.
const ATPD_CONFIG: &str = "config.toml";

/// A complete daemon config. `atpd` refuses to start with a `--config` path that does not exist.
fn atpd_config(data: &Path, diagnostics: SocketAddr) -> Value {
    serde_json::json!({
        "identity": {
            "peer_id": "peer-uninitialized",
            "private_key_path": data.join("identity/private.key"),
            "device_name": "daemon-signal-test",
            "team_memberships": [],
        },
        "network": {
            "bind_addr": "127.0.0.1:0",
            "enable_quic": false,
            "enable_relay": false,
            "enable_mailbox": false,
            "discovery": {
                "enable_local": false,
                "enable_relay_discovery": false,
                "relay_servers": [],
                "bootstrap_peers": [],
            },
        },
        "storage": {
            "data_dir": data,
            "cache_dir": data.join("cache"),
            "max_cache_size": 1048576,
            "cache_retention_secs": 60,
            "journal": {
                "enable": true,
                "journal_path": data.join("journal"),
                "max_journal_size": 1048576,
                "rotation_policy": "daily",
            },
        },
        "transfers": {
            "max_concurrent": 2,
            "default_timeout_secs": 30,
            "max_transfer_size": 1048576,
            "enable_bandwidth_limit": false,
        },
        "service": {
            "auto_start": false,
            "restart_policy": "Never",
            "shutdown_timeout_secs": 2,
            "health_check": {
                "enable": false,
                "interval_secs": 30,
                "timeout_secs": 1,
                "failure_threshold": 1,
            },
        },
        "diagnostics": {
            "enable_metrics": true,
            "metrics_bind": diagnostics,
            "enable_debug": false,
            "logging": { "level": "info", "format": "json" },
        },
    })
}

fn write_atpd_config(root: &Path, config: &Value) -> PathBuf {
    let path = root.join(ATPD_CONFIG);
    let text = toml::to_string(config).expect("serialize daemon config");
    write_file(&path, text.as_bytes());
    path
}

/// `atpd` with a scratch config path, PID file and no color.
fn atpd_command(root: &Path) -> Command {
    let mut command = Command::new(ATPD_BIN);
    command
        .env("NO_COLOR", "1")
        .arg("--config")
        .arg(root.join(ATPD_CONFIG))
        .arg("--pid-file")
        .arg(root.join("atpd.pid"));
    command
}

/// Writes a config with the daemon's own limits for a drain and a transfer, runs
/// `atpd init --new-identity` and returns the daemon's data directory.
fn init_atpd(root: &Path) -> PathBuf {
    init_atpd_with_stop_bound(root, 30)
}

fn init_atpd_with_stop_bound(root: &Path, shutdown_timeout_secs: u64) -> PathBuf {
    let data = root.join("atpd-data");
    let any = "127.0.0.1:0".parse().expect("loopback address");
    let mut config = atpd_config(&data, any);
    config["service"]["shutdown_timeout_secs"] = serde_json::json!(shutdown_timeout_secs);
    config["transfers"]["max_transfer_size"] = serde_json::json!(107_374_182_400_u64);
    write_atpd_config(root, &config);
    let output = atpd_command(root)
        .args(["init", "--new-identity", "--data-dir"])
        .arg(&data)
        .output()
        .expect("run atpd init");
    assert!(
        output.status.success(),
        "atpd init failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    data
}

/// Starts `atpd start` on loopback ports with `extra` arguments.
fn start_atpd(root: &Path, data: &Path, extra: &[String]) -> Process {
    Process::spawn(
        "atpd start",
        atpd_command(root)
            .args(["start", "--bind", "127.0.0.1:0"])
            .args(["--diagnostics-bind", "127.0.0.1:0", "--data-dir"])
            .arg(data)
            .args(extra),
    )
}

/// The `bind_addr=` field of a tracing line that contains `marker`.
fn tracing_bind_addr(line: &str, marker: &str) -> Option<SocketAddr> {
    if !line.contains(marker) {
        return None;
    }
    line.split_whitespace().find_map(|part| {
        let value = part.strip_prefix("bind_addr=")?;
        value.trim_end_matches(',').parse().ok()
    })
}

/// Waits until atpd is up; returns its TCP listener.
///
/// atpd installs its signal listener before its transfer listeners bind and
/// starts the diagnostics endpoint last, so the diagnostics line means that a
/// signal takes the daemon's stop path. A listener logs its own `bound and
/// accepting` line after it reports the bind, so the lines can arrive in any
/// order.
fn atpd_ready(daemon: &mut Process, quic: bool) -> SocketAddr {
    let mut transfer = None;
    let mut quic_bound = !quic;
    let mut diagnostics = false;
    let ready = daemon.wait_for(Pipe::Stdout, READY_LIMIT, |line| {
        if transfer.is_none() {
            transfer = tracing_bind_addr(line, "ATP transfer listener bound and accepting");
        }
        quic_bound |= line.contains("ATP QUIC transfer listener bound and accepting");
        diagnostics |= line.contains("ATP daemon diagnostics endpoint started");
        transfer.filter(|_| quic_bound && diagnostics)
    });
    ready.unwrap_or_else(|| {
        panic!(
            "atpd did not report its listeners (QUIC: {quic}) and diagnostics within \
             {READY_LIMIT:?}; stdout: {:?}; stderr: {:?}",
            daemon.stdout_seen, daemon.stderr_seen
        )
    })
}

/// What an `atpd` daemon left behind after a signal.
struct AtpdStop {
    status: Option<ExitStatus>,
    log: Vec<String>,
    inbox_entries: Vec<String>,
}

fn stop_atpd(daemon: &mut Process, signal: Signal, inbox: &Path) -> AtpdStop {
    daemon.signal(signal);
    let status = daemon.wait_exit(EXIT_LIMIT);
    let mut log = daemon.all_lines(Pipe::Stdout);
    log.extend(daemon.all_lines(Pipe::Stderr));
    AtpdStop {
        status,
        log,
        inbox_entries: dir_entries(inbox),
    }
}

/// The problems with an `atpd` stop.
///
/// It must exit 0, its TCP listener must return through its drain, the drain
/// summary must count `aborted` receives, exactly `failed_lines` failed
/// transfers must be logged, and the inbox must stay empty.
fn atpd_stop_problems(stop: &AtpdStop, aborted: u64, failed_lines: usize) -> Vec<String> {
    let mut problems = Vec::new();
    if stop.status.and_then(|status| status.code()) != Some(0) {
        problems.push(format!(
            "SIGTERM must stop atpd with exit 0; got {}",
            describe_status(stop.status)
        ));
    }
    for (needle, wanted) in [
        (ATPD_LISTENER_DRAINED, 1),
        (ATPD_LISTENERS_DRAINED, 1),
        (ATPD_STOPPED, 1),
        (ATPD_FAILED, failed_lines),
        (ATPD_QUIC_FAILED, 0),
        (ATPD_COMMITTED, 0),
    ] {
        let found = count_containing(&stop.log, needle);
        if found != wanted {
            problems.push(format!(
                "the log must carry `{needle}` {wanted} time(s); found {found}"
            ));
        }
    }
    let summary = format!("aborted_receives={aborted}");
    let summaries = stop
        .log
        .iter()
        .filter(|line| line.contains(ATPD_LISTENERS_DRAINED) && line.contains(&summary))
        .count();
    if summaries != 1 {
        problems.push(format!(
            "the drain summary must report `{summary}`; matching lines: {summaries}"
        ));
    }
    let staging = with_prefix(&stop.inbox_entries, ".atp-");
    if !staging.is_empty() {
        problems.push(format!(
            "staging directories survived the stop: {staging:?}"
        ));
    }
    if !stop.inbox_entries.is_empty() {
        problems.push(format!(
            "the inbox must stay empty: {:?}",
            stop.inbox_entries
        ));
    }
    problems
}

/// An idle atpd stops on SIGTERM: its listener returns, exit 0.
///
/// A probe connection that closes at once is reported as a failed transfer
/// before the signal, which proves the TCP listener runs and is back in its
/// 60 s idle accept wait.
#[test]
fn atpd_sigterm_idle_drains_the_listener_and_exits_zero() {
    let root = scratch_root("atpd-idle");
    let data = init_atpd(&root);
    let inbox = data.join("inbox");
    let mut daemon = start_atpd(&root, &data, &[]);
    let listen = atpd_ready(&mut daemon, false);
    drop(TcpStream::connect(listen).expect("probe atpd's transfer listener"));
    let probed = daemon.wait_for(Pipe::Stdout, READY_LIMIT, |line| {
        line.contains(ATPD_FAILED).then_some(())
    });
    assert!(
        probed.is_some(),
        "atpd never reported the probe connection; stdout so far: {:?}",
        daemon.stdout_seen
    );

    let stop = stop_atpd(&mut daemon, Signal::SIGTERM, &inbox);
    let problems = atpd_stop_problems(&stop, 0, 1);
    assert!(
        problems.is_empty(),
        "{problems:#?}\nscratch root: {}\nlog: {:#?}",
        root.display(),
        stop.log
    );
}

/// The problems with an `atpd` that was stopped during one transfer, which could finish.
fn atpd_finish_problems(stop: &AtpdStop, inbox: &Path, source: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    if stop.status.and_then(|status| status.code()) != Some(0) {
        problems.push(format!(
            "SIGTERM must stop atpd with exit 0; got {}",
            describe_status(stop.status)
        ));
    }
    for needle in [
        ATPD_FINISHING,
        ATPD_COMMITTED,
        ATPD_LISTENER_DRAINED,
        ATPD_LISTENERS_DRAINED,
        ATPD_STOPPED,
        "aborted_receives=0",
    ] {
        let found = count_containing(&stop.log, needle);
        if found != 1 {
            problems.push(format!("the log must carry `{needle}` once; found {found}"));
        }
    }
    let folder = source.file_name().expect("source folder").to_string_lossy();
    let folder = folder.into_owned();
    if stop.inbox_entries != [folder.as_str()] {
        problems.push(format!(
            "the inbox must hold `{folder}` and nothing else: {:?}",
            stop.inbox_entries
        ));
    }
    for name in ["a.bin", "b.bin"] {
        let sent = std::fs::read(source.join(name)).expect("source file");
        match std::fs::read(inbox.join(&folder).join(name)) {
            Ok(received) if received == sent => {}
            Ok(_) => problems.push(format!("{name} differs from its source")),
            Err(error) => problems.push(format!("{name} is not in the inbox: {error}")),
        }
    }
    problems
}

/// SIGTERM lets a running transfer finish: it is committed on both sides, and new clients are
/// turned away meanwhile (asupersync-fas2rq).
///
/// `atpd` used to abort every running receive at the first signal.
#[test]
fn atpd_sigterm_lets_a_running_transfer_finish() {
    let root = scratch_root("atpd-finish");
    let data = init_atpd(&root);
    let inbox = data.join("inbox");
    let source = write_payload(&root, ENTRY_BYTES);
    let mut daemon = start_atpd(&root, &data, &[]);
    let listen = atpd_ready(&mut daemon, false);
    let sender = ParkedSender::start(listen, source.clone());
    let (sent, total) = sender.wait_parked();
    assert!(
        0 < sent && sent < total,
        "the sender must park mid-transfer, at {sent} of {total} bytes"
    );

    daemon.signal(Signal::SIGTERM);
    // A daemon that aborts the transfer ends its output instead.
    let finishing = daemon.wait_for(Pipe::Stdout, READY_LIMIT, |line| {
        line.contains(ATPD_FINISHING).then_some(())
    });
    // The socket closes a moment after that line. The sender stays parked until then.
    let refused_by = Instant::now() + Duration::from_secs(5);
    let refused = loop {
        if TcpStream::connect(listen).is_err() {
            break true;
        }
        if Instant::now() >= refused_by {
            break false;
        }
        thread::sleep(Duration::from_millis(10));
    };
    let running = daemon.is_running();
    let send_outcome = sender.finish();
    let status = daemon.wait_exit(EXIT_LIMIT);
    let mut log = daemon.all_lines(Pipe::Stdout);
    log.extend(daemon.all_lines(Pipe::Stderr));
    let stop = AtpdStop {
        status,
        log,
        inbox_entries: dir_entries(&inbox),
    };

    let mut problems = atpd_finish_problems(&stop, &inbox, &source);
    if finishing.is_none() || !running {
        problems.push("the daemon must wait for the transfer that is running".into());
    }
    if !refused {
        problems.push("a daemon that stops must take no new connection".into());
    }
    if send_outcome != Ok(true) {
        problems.push(format!(
            "the sender must have a committed receipt: {send_outcome:?}"
        ));
    }
    assert!(
        problems.is_empty(),
        "{problems:#?}\nscratch root: {}\nlog: {:#?}",
        root.display(),
        stop.log
    );
}

/// The same for a transfer over QUIC, from the `atp` binary.
///
/// Its `--bwlimit` keeps the 256 KiB in flight for about four seconds. The staging directory and a
/// sender that still runs are witnessed before the signal.
#[cfg(feature = "tls-ring")]
#[test]
fn atpd_sigterm_lets_a_running_quic_transfer_finish() {
    let root = scratch_root("atpd-quic-finish");
    let data = init_atpd(&root);
    let inbox = data.join("inbox");
    let source = write_payload(&root, ENTRY_BYTES / 8);
    let tls = write_tls_files(&root);
    let quic = [
        "--enable-quic".to_string(),
        "--quic-server-cert".to_string(),
        tls.cert.display().to_string(),
        "--quic-server-key".to_string(),
        tls.key.display().to_string(),
    ];
    let mut daemon = start_atpd(&root, &data, &quic);
    atpd_ready(&mut daemon, true);
    let listen = daemon
        .stdout_seen
        .iter()
        .find_map(|line| tracing_bind_addr(line, "ATP QUIC transfer listener bound and accepting"))
        .expect("the QUIC listener reports its address");
    let mut sender = Process::spawn(
        "atp send",
        Command::new(ATP_BIN)
            .arg("send")
            .arg(&source)
            .arg(listen.to_string())
            .args([
                "--transport",
                "quic",
                "--no-delta",
                "--bwlimit",
                QUIC_HOLD_BWLIMIT,
            ])
            .args(["--server-name", "localhost", "--ca"])
            .arg(&tls.ca),
    );
    let staging_before = wait_for_entry(&inbox, QUIC_STAGING_PREFIX, IN_FLIGHT_LIMIT);
    let sending = sender.is_running();
    if staging_before.is_empty() || !sending {
        sender.kill();
        panic!(
            "the QUIC transfer was not in flight (staging {staging_before:?}, sender running \
             {sending}): {:?}\nsender stderr: {:?}",
            dir_entries(&inbox),
            sender.all_lines(Pipe::Stderr)
        );
    }

    let stop = stop_atpd(&mut daemon, Signal::SIGTERM, &inbox);
    let sender_status = sender.wait_exit(SENDER_FINISH_LIMIT);
    let mut problems = atpd_finish_problems(&stop, &inbox, &source);
    if sender_status.and_then(|status| status.code()) != Some(0) {
        problems.push(format!(
            "the sender must end with exit 0; got {}: {:?}",
            describe_status(sender_status),
            sender.all_lines(Pipe::Stderr)
        ));
    }
    assert!(
        problems.is_empty(),
        "{problems:#?}\nscratch root: {}\nlog: {:#?}",
        root.display(),
        stop.log
    );
}

/// Who does not want to wait for the running transfer sends a second signal.
#[test]
fn atpd_second_sigterm_does_not_wait_for_a_running_transfer() {
    let root = scratch_root("atpd-second-signal");
    let data = init_atpd(&root);
    let source = write_payload(&root, ENTRY_BYTES);
    let mut daemon = start_atpd(&root, &data, &[]);
    let listen = atpd_ready(&mut daemon, false);
    let sender = ParkedSender::start(listen, source);
    sender.wait_parked();
    daemon.signal(Signal::SIGTERM);
    let finishing = daemon.wait_for(Pipe::Stdout, READY_LIMIT, |line| {
        line.contains(ATPD_FINISHING).then_some(())
    });
    assert!(finishing.is_some(), "{:#?}", daemon.stdout_seen);

    daemon.signal(Signal::SIGTERM);
    // The transfer could go on for 20 s.
    let status = daemon.wait_exit(Duration::from_secs(10));
    assert_eq!(
        status.and_then(|status| status.signal()),
        Some(Signal::SIGTERM as i32),
        "{}",
        describe_status(status)
    );
    assert_ne!(sender.finish(), Ok(true));
}

/// SIGTERM during a transfer to atpd that does not go on: after the time for running transfers
/// the daemon drains and reports the receive.
///
/// The parked sender and the receive's staging directory are witnessed before
/// the signal.
#[test]
fn atpd_sigterm_mid_transfer_reports_the_aborted_receive() {
    let root = scratch_root("atpd-in-flight");
    let data = init_atpd_with_stop_bound(&root, PARKED_STOP_SECS);
    let inbox = data.join("inbox");
    let source = write_payload(&root, ENTRY_BYTES);
    let mut daemon = start_atpd(&root, &data, &[]);
    let listen = atpd_ready(&mut daemon, false);
    let sender = ParkedSender::start(listen, source);
    let (sent, total) = sender.wait_parked();
    assert!(
        0 < sent && sent < total,
        "the sender must park mid-transfer, at {sent} of {total} bytes"
    );
    let staging_before = wait_for_entry(&inbox, TCP_STAGING_PREFIX, IN_FLIGHT_LIMIT);
    assert!(
        !staging_before.is_empty(),
        "the in-flight receive never put a staging directory into {}: {:?}",
        inbox.display(),
        dir_entries(&inbox)
    );

    let stop = stop_atpd(&mut daemon, Signal::SIGTERM, &inbox);
    let send_outcome = sender.finish();
    let mut problems = atpd_stop_problems(&stop, 1, 1);
    if send_outcome == Ok(true) {
        problems.push("the sender reported a committed receipt for an aborted transfer".into());
    }
    assert!(
        problems.is_empty(),
        "{problems:#?}\nstaging before the signal: {staging_before:?}\nsender outcome: \
         {send_outcome:?}\nscratch root: {}\nlog: {:#?}",
        root.display(),
        stop.log
    );
}

/// A reload with a config atpd cannot apply fails the daemon closed, but only
/// after its listeners drain (br-asupersync-ks43rc).
///
/// SIGHUP arrives while a transfer is parked mid-flight and the config file is
/// garbled. atpd must exit non-zero (it does not keep running on a config it
/// refused), and first drain the receive like any other stop: the receive is
/// reported as failed, its staging directory is removed, and the inbox is
/// empty.
#[test]
fn atpd_failed_reload_mid_transfer_drains_before_failing() {
    let root = scratch_root("atpd-bad-reload");
    let data = init_atpd_with_stop_bound(&root, PARKED_STOP_SECS);
    let inbox = data.join("inbox");
    let source = write_payload(&root, ENTRY_BYTES);
    let mut daemon = start_atpd(&root, &data, &[]);
    let listen = atpd_ready(&mut daemon, false);
    let sender = ParkedSender::start(listen, source);
    let (sent, total) = sender.wait_parked();
    assert!(
        0 < sent && sent < total,
        "the sender must park mid-transfer, at {sent} of {total} bytes"
    );
    let staging_before = wait_for_entry(&inbox, TCP_STAGING_PREFIX, IN_FLIGHT_LIMIT);
    assert!(
        !staging_before.is_empty(),
        "the in-flight receive never put a staging directory into {}: {:?}",
        inbox.display(),
        dir_entries(&inbox)
    );

    write_file(&root.join(ATPD_CONFIG), b"service = [not toml");
    let stop = stop_atpd(&mut daemon, Signal::SIGHUP, &inbox);
    let send_outcome = sender.finish();

    let mut problems = Vec::new();
    match stop.status.and_then(|status| status.code()) {
        Some(code) if code != 0 => {}
        _ => problems.push(format!(
            "a refused reload must stop atpd with a non-zero exit code; got {}",
            describe_status(stop.status)
        )),
    }
    for (needle, wanted) in [
        ("ATP daemon configuration reload failed", 1),
        (ATPD_LISTENER_DRAINED, 1),
        (ATPD_LISTENERS_DRAINED, 1),
        (ATPD_FAILED, 1),
        (ATPD_COMMITTED, 0),
    ] {
        let found = count_containing(&stop.log, needle);
        if found != wanted {
            problems.push(format!(
                "the log must carry `{needle}` {wanted} time(s); found {found}"
            ));
        }
    }
    let staging = with_prefix(&stop.inbox_entries, ".atp-");
    if !staging.is_empty() {
        problems.push(format!(
            "staging directories survived the stop: {staging:?}"
        ));
    }
    if !stop.inbox_entries.is_empty() {
        problems.push(format!(
            "the inbox must stay empty: {:?}",
            stop.inbox_entries
        ));
    }
    if send_outcome == Ok(true) {
        problems.push("the sender reported a committed receipt for an aborted transfer".into());
    }
    assert!(
        problems.is_empty(),
        "{problems:#?}\nstaging before the signal: {staging_before:?}\nsender outcome: \
         {send_outcome:?}\nscratch root: {}\nlog: {:#?}",
        root.display(),
        stop.log
    );
}

/// Hold a later startup step at a real certificate-file read while the TCP
/// listener receives a transfer. Releasing that read fails either QUIC setup
/// or diagnostics binding, both of which used to bypass the listener drain.
fn assert_atpd_startup_failure_drains_receive(fail_diagnostics: bool) {
    use std::os::unix::fs::OpenOptionsExt;

    let label = if fail_diagnostics {
        "atpd-startup-diagnostics"
    } else {
        "atpd-startup-quic"
    };
    let root = scratch_root(label);
    let data = init_atpd_with_stop_bound(&root, PARKED_STOP_SECS);
    let inbox = data.join("inbox");
    let source = write_payload(&root, ENTRY_BYTES);
    let tls = write_tls_files(&root);
    let cert_pipe = root.join("startup-certificate.pipe");
    nix::unistd::mkfifo(&cert_pipe, nix::sys::stat::Mode::from_bits_truncate(0o600))
        .expect("create controlled certificate read");
    let diagnostics =
        std::net::TcpListener::bind("127.0.0.1:0").expect("reserve the diagnostics failure port");
    let diagnostics_addr = if fail_diagnostics {
        diagnostics.local_addr().expect("diagnostics port")
    } else {
        "127.0.0.1:0"
            .parse()
            .expect("ephemeral diagnostics address")
    };
    let mut daemon = Process::spawn(
        "atpd start",
        atpd_command(&root)
            .args(["start", "--bind", "127.0.0.1:0", "--data-dir"])
            .arg(&data)
            .arg("--diagnostics-bind")
            .arg(diagnostics_addr.to_string())
            .args(["--enable-quic", "--quic-server-cert"])
            .arg(&cert_pipe)
            .arg("--quic-server-key")
            .arg(&tls.key),
    );
    let listen = daemon
        .wait_for(Pipe::Stdout, READY_LIMIT, |line| {
            tracing_bind_addr(line, "ATP transfer listener bound and accepting")
        })
        .expect("TCP must accept before the later startup failure");

    // A nonblocking writer opens only when the daemon has reached the FIFO's
    // read. Keeping it open with no bytes holds startup without timing guesses.
    let deadline = Instant::now() + READY_LIMIT;
    let mut cert_writer = loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&cert_pipe)
        {
            Ok(writer) => break writer,
            Err(error)
                if error.raw_os_error() == Some(libc::ENXIO) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("daemon did not reach its controlled certificate read: {error}"),
        }
    };
    let sender = ParkedSender::start(listen, source);
    let (sent, total) = sender.wait_parked();
    assert!(
        0 < sent && sent < total,
        "sender must be parked mid-transfer"
    );
    let staging_before = wait_for_entry(&inbox, TCP_STAGING_PREFIX, IN_FLIGHT_LIMIT);
    assert!(
        !staging_before.is_empty(),
        "a receive must own staging before startup fails"
    );
    assert!(
        daemon.is_running(),
        "the certificate read must hold startup"
    );
    let certificate = if fail_diagnostics {
        LEAF_CERT_PEM.as_bytes()
    } else {
        b"no certificate sections in this file".as_slice()
    };
    cert_writer
        .write_all(certificate)
        .expect("release the later startup step");
    drop(cert_writer);

    let status = daemon.wait_exit(EXIT_LIMIT);
    let mut log = daemon.all_lines(Pipe::Stdout);
    log.extend(daemon.all_lines(Pipe::Stderr));
    let sender_outcome = sender.finish();
    let error_marker = if fail_diagnostics {
        "kind: AddrInUse"
    } else {
        "ATP QUIC transfer listener is enabled but misconfigured"
    };
    assert_eq!(
        status.and_then(|status| status.code()),
        Some(1),
        "startup must preserve its nonzero error: {log:#?}"
    );
    assert!(
        log.iter().any(|line| line.contains(error_marker)),
        "the original startup error must survive cleanup: {log:#?}"
    );
    assert_eq!(count_containing(&log, ATPD_LISTENER_DRAINED), 1, "{log:#?}");
    assert_eq!(
        count_containing(&log, ATPD_LISTENERS_DRAINED),
        1,
        "{log:#?}"
    );
    assert_eq!(count_containing(&log, ATPD_FAILED), 1, "{log:#?}");
    assert_eq!(count_containing(&log, ATPD_COMMITTED), 0, "{log:#?}");
    assert!(
        log.iter().any(|line| {
            line.contains(ATPD_LISTENERS_DRAINED) && line.contains("aborted_receives=1")
        }),
        "the cleanup must report the aborted receive: {log:#?}"
    );
    assert!(dir_entries(&inbox).is_empty(), "{log:#?}");
    assert!(!root.join("atpd.pid").exists(), "PID ownership must retire");
    assert!(
        matches!(&sender_outcome, Err(error) if !error.contains("sender did not finish")),
        "sender must promptly observe the failed transfer: {sender_outcome:?}"
    );
    let rebound = std::net::TcpListener::bind(listen).expect("TCP listener port was released");
    drop(rebound);
}

#[test]
fn atpd_quic_startup_failure_mid_transfer_drains_before_failing() {
    assert_atpd_startup_failure_drains_receive(false);
}

#[cfg(feature = "tls-ring")]
#[test]
fn atpd_diagnostics_startup_failure_mid_transfer_drains_before_failing() {
    assert_atpd_startup_failure_drains_receive(true);
}

/// An idle atpd with its QUIC listener stops on SIGTERM.
///
/// Both listeners return, and the QUIC listener's interrupted idle accept is
/// not reported as a failed transfer.
#[cfg(feature = "tls-ring")]
#[test]
fn atpd_with_quic_sigterm_idle_stops_both_listeners() {
    let root = scratch_root("atpd-quic-idle");
    let data = init_atpd(&root);
    let inbox = data.join("inbox");
    let tls = write_tls_files(&root);
    let quic = [
        "--enable-quic".to_string(),
        "--quic-server-cert".to_string(),
        tls.cert.display().to_string(),
        "--quic-server-key".to_string(),
        tls.key.display().to_string(),
    ];
    let mut daemon = start_atpd(&root, &data, &quic);
    let _listen = atpd_ready(&mut daemon, true);

    let stop = stop_atpd(&mut daemon, Signal::SIGTERM, &inbox);
    let mut problems = atpd_stop_problems(&stop, 0, 0);
    let rebinds = count_containing(&stop.log, "failed to rebind");
    if rebinds != 0 {
        problems.push(format!(
            "the QUIC listener must not try to rebind: {rebinds}"
        ));
    }
    assert!(
        problems.is_empty(),
        "{problems:#?}\nscratch root: {}\nlog: {:#?}",
        root.display(),
        stop.log
    );
}

/// `atpd stop` finds a daemon that `atpd start` started, drains it and exits
/// 0, and the PID file is gone afterwards (asupersync-fas2rq). `atpd start`
/// used to never write its PID file, so `atpd stop` printed "not running"
/// while the daemon kept running.
#[test]
fn atpd_stop_command_finds_a_started_daemon_and_drains_it() {
    let root = scratch_root("atpd-stop-command");
    let data = init_atpd(&root);
    let pid_file = root.join("atpd.pid");
    let mut daemon = start_atpd(&root, &data, &[]);
    atpd_ready(&mut daemon, false);
    let recorded = std::fs::read_to_string(&pid_file).ok();
    let expected = daemon
        .child
        .as_ref()
        .expect("child is owned")
        .id()
        .to_string();

    // The daemon is this test's child: reap it while `atpd stop` waits, or
    // its zombie would look alive to the stop command.
    let mut stopper = Process::spawn("atpd stop", atpd_command(&root).arg("stop"));
    let daemon_status = daemon.wait_exit(EXIT_LIMIT);
    let stop_status = stopper.wait_exit(EXIT_LIMIT);
    let mut log = daemon.all_lines(Pipe::Stdout);
    log.extend(daemon.all_lines(Pipe::Stderr));
    let mut stop_log = stopper.all_lines(Pipe::Stdout);
    stop_log.extend(stopper.all_lines(Pipe::Stderr));

    let mut problems = Vec::new();
    if recorded.as_deref().map(str::trim) != Some(expected.as_str()) {
        problems.push(format!(
            "the running daemon's PID file held {recorded:?}, expected {expected}"
        ));
    }
    if daemon_status.and_then(|status| status.code()) != Some(0) {
        problems.push(format!(
            "`atpd stop` must stop the daemon with exit 0; got {}",
            describe_status(daemon_status)
        ));
    }
    if stop_status.and_then(|status| status.code()) != Some(0)
        || count_containing(&stop_log, "ATP daemon stopped successfully") != 1
    {
        problems.push(format!(
            "`atpd stop` must report a clean stop; got {}",
            describe_status(stop_status)
        ));
    }
    if count_containing(&log, ATPD_LISTENERS_DRAINED) != 1 {
        problems.push("the daemon must drain its listeners".to_string());
    }
    if pid_file.exists() {
        problems.push("the PID file must be removed after the stop".to_string());
    }
    assert!(
        problems.is_empty(),
        "{problems:#?}\nscratch root: {}\ndaemon log: {log:#?}\nstop log: {stop_log:#?}",
        root.display()
    );
}

/// `atpd stop` signals only an ATP daemon (asupersync-fas2rq). A PID file
/// naming another process is stale: that process keeps running and the file
/// is removed. A PID file holding 0 is refused: `kill(0, ..)` would signal the
/// stop command's whole process group. That stop runs in its own process
/// group, so a regression can only signal itself.
#[test]
fn atpd_stop_never_signals_a_process_that_is_not_an_atp_daemon() {
    use std::os::unix::process::CommandExt;

    let root = scratch_root("atpd-stop-identity");
    let pid_file = root.join("atpd.pid");
    let mut bystander = Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn a bystander process");
    write_file(&pid_file, bystander.id().to_string().as_bytes());
    let diagnosed = atpd_command(&root)
        .arg("diagnostics")
        .output()
        .expect("run atpd diagnostics on a stale PID file");
    let stale = atpd_command(&root)
        .arg("stop")
        .output()
        .expect("run atpd stop on a stale PID file");
    let bystander_alive = bystander.try_wait().expect("poll bystander").is_none();
    let _ = bystander.kill();
    let _ = bystander.wait();
    let stale_removed = !pid_file.exists();

    write_file(&pid_file, b"0");
    let zero = atpd_command(&root)
        .arg("stop")
        .process_group(0)
        .output()
        .expect("run atpd stop on PID 0");

    let mut problems = Vec::new();
    if !bystander_alive {
        problems.push("`atpd stop` signalled a process that is not an ATP daemon".to_string());
    }
    let diagnosis = String::from_utf8_lossy(&diagnosed.stdout);
    if diagnosis.contains("RUNNING") || !diagnosis.contains("STOPPED (stale PID file)") {
        problems.push(format!(
            "`atpd diagnostics` took another program for the daemon: {diagnosis:?}"
        ));
    }
    if !stale.status.success()
        || !String::from_utf8_lossy(&stale.stdout).contains("stale PID file")
        || !stale_removed
    {
        problems.push(format!(
            "a stale PID file must be reported and removed; status {}, stdout {:?}, removed {}",
            describe_status(Some(stale.status)),
            String::from_utf8_lossy(&stale.stdout),
            stale_removed
        ));
    }
    if zero.status.code() != Some(1)
        || !String::from_utf8_lossy(&zero.stderr).contains("cannot name an ATP daemon")
    {
        problems.push(format!(
            "a PID file holding 0 must be refused without signalling; status {}, stderr {:?}",
            describe_status(Some(zero.status)),
            String::from_utf8_lossy(&zero.stderr)
        ));
    }
    assert!(
        problems.is_empty(),
        "{problems:#?}\nscratch root: {}",
        root.display()
    );
}

/// An idle diagnostics client does not keep atpd from exiting on SIGTERM
/// (asupersync-fas2rq). The endpoint thread serves one connection at a time
/// and is joined at shutdown; its read used to have no timeout.
///
/// The client connects and then sends nothing. The endpoint accepts within
/// its 100 ms poll, so after the wait below it is parked in that read. If a
/// loaded host delays the accept past the signal, the stop path never accepts
/// the client and this test passes without exercising the read.
#[test]
fn atpd_sigterm_exits_while_a_diagnostics_client_is_idle() {
    let root = scratch_root("atpd-diagnostics-idle");
    let data = init_atpd(&root);
    let inbox = data.join("inbox");
    let mut daemon = start_atpd(&root, &data, &[]);
    atpd_ready(&mut daemon, false);
    let diagnostics = daemon
        .stdout_seen
        .iter()
        .find_map(|line| tracing_bind_addr(line, "ATP daemon diagnostics endpoint started"))
        .expect("atpd logged its diagnostics address");
    let idle = TcpStream::connect(diagnostics).expect("connect an idle diagnostics client");
    thread::sleep(Duration::from_secs(1));

    let stop = stop_atpd(&mut daemon, Signal::SIGTERM, &inbox);
    drop(idle);
    assert_eq!(
        stop.status.and_then(|status| status.code()),
        Some(0),
        "atpd must exit 0 within {EXIT_LIMIT:?} with an idle diagnostics client; got {}\n\
         scratch root: {}\nlog: {:#?}",
        describe_status(stop.status),
        root.display(),
        stop.log
    );
}

// Exercise the public controller against the same real daemon as the signal
// tests. Process startup and listener readiness have separate witnesses.
#[cfg(any(not(feature = "slim-runtime-profile"), feature = "process"))]
mod controller_lifecycle {
    use super::*;
    use asupersync::atp::daemon_control::{
        DaemonControlCapability, DaemonControlResult, DaemonState, SecureDaemonController,
    };
    use asupersync::types::Budget;

    struct ControlledDaemon {
        controller: SecureDaemonController,
        cx: Cx,
        root: PathBuf,
        data: PathBuf,
        diagnostics: SocketAddr,
        runtime: asupersync::runtime::Runtime,
    }

    impl ControlledDaemon {
        fn new(label: &str) -> Self {
            let root = scratch_root(label);
            let data = init_atpd(&root);
            let reservation = std::net::TcpListener::bind("127.0.0.1:0")
                .expect("reserve controller diagnostics address");
            let diagnostics = reservation.local_addr().expect("diagnostics address");
            let config_path = write_atpd_config(&root, &atpd_config(&data, diagnostics));
            let runtime = RuntimeBuilder::new()
                .worker_threads(1)
                .build()
                .expect("controller runtime");
            let cx = runtime.request_cx_with_budget(Budget::INFINITE);
            let controller = SecureDaemonController::new(
                cx.region_id(),
                vec![
                    DaemonControlCapability::Status,
                    DaemonControlCapability::Start,
                    DaemonControlCapability::Stop,
                    DaemonControlCapability::ForceKill,
                ],
                PathBuf::from(ATPD_BIN),
                config_path,
            )
            .expect("create controller for real atpd");
            drop(reservation);
            Self {
                controller,
                cx,
                root,
                data,
                diagnostics,
                runtime,
            }
        }

        fn wait_ready(&mut self) -> Value {
            let deadline = Instant::now() + READY_LIMIT;
            loop {
                assert!(
                    self.controller.status(&self.cx).unwrap().pid.is_some(),
                    "controller child exited before listener readiness; scratch root: {}",
                    self.root.display()
                );
                if let Ok(mut stream) =
                    TcpStream::connect_timeout(&self.diagnostics, Duration::from_millis(100))
                {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    stream
                        .write_all(
                            b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                        )
                        .expect("request daemon health");
                    let mut response = String::new();
                    stream
                        .read_to_string(&mut response)
                        .expect("read daemon health");
                    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
                    let (_, body) = response.split_once("\r\n\r\n").expect("HTTP body");
                    let snapshot: Value = serde_json::from_str(body).expect("daemon health JSON");
                    assert_eq!(snapshot["status"], "running");
                    assert_eq!(snapshot["data_dir"], self.data.to_string_lossy().as_ref());
                    let listener: SocketAddr = snapshot["transfer_listener_addr"]
                        .as_str()
                        .expect("bound transfer listener")
                        .parse()
                        .unwrap();
                    assert!(listener.ip().is_loopback());
                    assert_ne!(listener.port(), 0);
                    return snapshot;
                }
                assert!(
                    Instant::now() < deadline,
                    "controller child did not serve health within {READY_LIMIT:?}; scratch root: {}",
                    self.root.display()
                );
                thread::sleep(Duration::from_millis(25));
            }
        }
    }

    impl Drop for ControlledDaemon {
        fn drop(&mut self) {
            // Keep a failed assertion from leaving a real daemon running. A
            // controller normally lets its child outlive it, so cleanup is
            // explicit here. Status polls reap the owned child after SIGKILL.
            let pid = std::fs::read_to_string(self.root.join("daemon.pid"))
                .ok()
                .and_then(|text| text.trim().parse::<i32>().ok());
            let _ = self.controller.force_kill(&self.cx);
            let deadline = Instant::now() + Duration::from_secs(5);
            while let Some(pid) = pid {
                let _ = self.controller.status(&self.cx);
                if kill(Pid::from_raw(pid), None) == Err(nix::errno::Errno::ESRCH)
                    || Instant::now() >= deadline
                {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    #[test]
    fn public_controller_starts_serves_and_reaps_the_real_daemon() {
        let mut daemon = ControlledDaemon::new("controller-lifecycle");
        assert_eq!(daemon.cx.budget().remaining_cost(), None);
        assert_eq!(daemon.controller.status(&daemon.cx).unwrap().pid, None);

        let started = daemon.controller.start(&daemon.cx).unwrap();
        assert!(
            matches!(
                started,
                DaemonControlResult::Success {
                    previous_state: DaemonState::Stopped,
                    new_state: DaemonState::Running,
                    ..
                }
            ),
            "real atpd startup failed: {started:?}"
        );
        let info = daemon.controller.status(&daemon.cx).unwrap();
        let pid = info.pid.expect("running daemon PID");
        let claim = std::fs::read_to_string(daemon.root.join("daemon.pid")).unwrap();
        assert_eq!(claim.trim().parse::<u32>().unwrap(), pid);
        assert_eq!(info.working_dir, daemon.root);
        daemon.wait_ready();

        let started_again = daemon.controller.start(&daemon.cx).unwrap();
        assert!(matches!(
            started_again,
            DaemonControlResult::Success {
                previous_state: DaemonState::Running,
                new_state: DaemonState::Running,
                ..
            }
        ));
        assert_eq!(daemon.controller.status(&daemon.cx).unwrap().pid, Some(pid));

        let stopped = daemon.controller.stop(&daemon.cx).unwrap();
        assert!(
            matches!(
                stopped,
                DaemonControlResult::Success {
                    previous_state: DaemonState::Running,
                    new_state: DaemonState::Stopped,
                    ..
                }
            ),
            "real atpd shutdown failed: {stopped:?}"
        );
        assert_eq!(daemon.controller.status(&daemon.cx).unwrap().pid, None);
        assert!(!daemon.root.join("daemon.pid").exists());
        assert_eq!(
            kill(Pid::from_raw(i32::try_from(pid).unwrap()), None),
            Err(nix::errno::Errno::ESRCH),
            "stop must reap its child before reporting Stopped"
        );
    }

    #[test]
    fn public_controller_reports_failure_before_any_daemon_pid_claim() {
        let root = scratch_root("controller-start-failure");
        let config_path = root.join("config.toml");
        write_file(&config_path, b"# not read by the failing executable\n");
        let runtime = RuntimeBuilder::new()
            .worker_threads(1)
            .build()
            .expect("controller runtime");
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let mut controller = SecureDaemonController::new(
            cx.region_id(),
            vec![
                DaemonControlCapability::Start,
                DaemonControlCapability::Status,
            ],
            // The Rust test harness rejects atpd's --config argument before
            // running any tests, giving a portable immediate failure fixture.
            std::env::current_exe().unwrap(),
            config_path,
        )
        .unwrap();

        let result = controller.start(&cx).unwrap();
        assert!(
            matches!(
                result,
                DaemonControlResult::Failed {
                    operation: DaemonControlCapability::Start,
                    current_state: DaemonState::Failed,
                    ..
                }
            ),
            "an executable that exits immediately cannot be a successful start: {result:?}"
        );
        assert_eq!(controller.status(&cx).unwrap().pid, None);
        assert!(!root.join("daemon.pid").exists());
    }

    #[test]
    fn restart_capability_alone_composes_the_real_stop_and_start_operations() {
        let mut daemon = ControlledDaemon::new("controller-restart-only");
        let mut restart_only = asupersync::atp::create_atp_daemon_controller_with_executable(
            daemon.cx.region_id(),
            vec![DaemonControlCapability::Restart],
            &daemon.root,
            Path::new(ATPD_BIN),
        )
        .expect("explicit daemon factory");
        assert!(restart_only.start(&daemon.cx).is_err());
        assert!(restart_only.stop(&daemon.cx).is_err());

        let started = restart_only.restart(&daemon.cx).unwrap();
        assert!(
            matches!(
                started,
                DaemonControlResult::Success {
                    previous_state: DaemonState::Stopped,
                    new_state: DaemonState::Running,
                    ..
                }
            ),
            "Restart alone must be sufficient to start a stopped daemon: {started:?}"
        );
        daemon.wait_ready();
        let first_pid = daemon.controller.status(&daemon.cx).unwrap().pid.unwrap();

        let restarted = restart_only.restart(&daemon.cx).unwrap();
        assert!(
            matches!(
                restarted,
                DaemonControlResult::Success {
                    previous_state: DaemonState::Running,
                    new_state: DaemonState::Running,
                    ..
                }
            ),
            "Restart alone must stop and replace the running daemon: {restarted:?}"
        );
        daemon.wait_ready();
        assert_eq!(
            kill(Pid::from_raw(i32::try_from(first_pid).unwrap()), None),
            Err(nix::errno::Errno::ESRCH),
            "the previous child must be reaped before restart succeeds"
        );
        assert!(restart_only.start(&daemon.cx).is_err());
        assert!(restart_only.stop(&daemon.cx).is_err());

        // Dropping a controller transfers its child to the shared reaper;
        // the full-capability fixture can then stop the replacement daemon.
        drop(restart_only);
        let stopped = daemon.controller.stop(&daemon.cx).unwrap();
        assert!(matches!(
            stopped,
            DaemonControlResult::Success {
                new_state: DaemonState::Stopped,
                ..
            }
        ));
        assert!(!daemon.root.join("daemon.pid").exists());
    }

    #[test]
    fn explicit_upgrade_factory_controls_the_selected_daemon_binary() {
        let mut daemon = ControlledDaemon::new("controller-upgrade-explicit");
        let mut upgrade = asupersync::atp::create_upgrade_daemon_controller_with_executable(
            daemon.cx.region_id(),
            &daemon.root,
            Path::new(ATPD_BIN),
        )
        .expect("upgrade controller for atpd, not the integration test executable");
        assert!(
            !daemon
                .runtime
                .block_on(upgrade.try_is_daemon_running(&daemon.cx))
                .unwrap()
        );

        daemon
            .runtime
            .block_on(upgrade.start_daemon(&daemon.cx))
            .expect("start the explicit daemon executable");
        daemon.wait_ready();
        let pid = daemon.controller.status(&daemon.cx).unwrap().pid.unwrap();
        assert!(
            daemon
                .runtime
                .block_on(upgrade.try_is_daemon_running(&daemon.cx))
                .unwrap()
        );
        assert!(
            daemon
                .runtime
                .block_on(upgrade.try_stop_daemon_if_running(&daemon.cx))
                .unwrap()
        );
        assert!(
            !daemon
                .runtime
                .block_on(upgrade.try_is_daemon_running(&daemon.cx))
                .unwrap()
        );
        assert!(
            !daemon
                .runtime
                .block_on(upgrade.try_stop_daemon_if_running(&daemon.cx))
                .unwrap()
        );
        assert_eq!(
            kill(Pid::from_raw(i32::try_from(pid).unwrap()), None),
            Err(nix::errno::Errno::ESRCH)
        );
        assert!(!daemon.root.join("daemon.pid").exists());
    }

    #[test]
    fn owned_child_shutdown_preserves_a_replacement_pid_claim_and_its_process() {
        for (label, force) in [
            ("controller-stop-target", false),
            ("controller-kill-target", true),
        ] {
            let mut daemon = ControlledDaemon::new(label);
            let started = daemon.controller.start(&daemon.cx).unwrap();
            assert!(matches!(
                started,
                DaemonControlResult::Success {
                    new_state: DaemonState::Running,
                    ..
                }
            ));
            daemon.wait_ready();
            let owned_pid = daemon.controller.status(&daemon.cx).unwrap().pid.unwrap();
            let mut bystander =
                Process::spawn("controller bystander", Command::new("sleep").arg("60"));
            let replacement_claim = format!(
                "{}\n",
                bystander.child.as_ref().expect("bystander is owned").id()
            );
            let pid_file = daemon.root.join("daemon.pid");
            write_file(&pid_file, replacement_claim.as_bytes());

            let result = if force {
                daemon.controller.force_kill(&daemon.cx)
            } else {
                daemon.controller.stop(&daemon.cx)
            }
            .unwrap();
            assert!(
                matches!(
                    result,
                    DaemonControlResult::Success {
                        new_state: DaemonState::Stopped,
                        ..
                    }
                ),
                "owned shutdown must not follow a replaced PID file (force={force}): {result:?}"
            );
            assert_eq!(
                kill(Pid::from_raw(i32::try_from(owned_pid).unwrap()), None),
                Err(nix::errno::Errno::ESRCH),
                "shutdown must settle the actual owned child"
            );
            assert!(
                bystander.is_running(),
                "shutdown signalled the replacement PID"
            );
            assert_eq!(
                std::fs::read_to_string(pid_file).unwrap(),
                replacement_claim
            );
            assert_eq!(daemon.controller.status(&daemon.cx).unwrap().pid, None);
        }
    }

    #[test]
    fn external_force_kill_rejects_a_bystander_without_changing_its_pid_claim() {
        let mut daemon = ControlledDaemon::new("controller-external-bystander");
        let mut bystander = Process::spawn(
            "external controller bystander",
            Command::new("sleep").arg("60"),
        );
        let claim = format!(
            "{}\n",
            bystander.child.as_ref().expect("bystander is owned").id()
        );
        let pid_file = daemon.root.join("daemon.pid");
        write_file(&pid_file, claim.as_bytes());

        let result = daemon.controller.force_kill(&daemon.cx).unwrap();

        assert!(
            matches!(
                result,
                DaemonControlResult::Failed {
                    operation: DaemonControlCapability::ForceKill,
                    ..
                }
            ),
            "an unowned PID with a different executable must be rejected: {result:?}"
        );
        assert!(
            bystander.is_running(),
            "external control signalled the bystander"
        );
        assert_eq!(std::fs::read_to_string(pid_file).unwrap(), claim);
        assert_eq!(daemon.controller.status(&daemon.cx).unwrap().pid, None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn restart_reaps_its_exited_child_without_stopping_a_replacement_daemon() {
        let mut original = ControlledDaemon::new("controller-restart-exited-owner");
        let mut replacement = ControlledDaemon::new("controller-restart-replacement");
        for daemon in [&mut original, &mut replacement] {
            let started = daemon.controller.start(&daemon.cx).unwrap();
            assert!(matches!(
                started,
                DaemonControlResult::Success {
                    new_state: DaemonState::Running,
                    ..
                }
            ));
            daemon.wait_ready();
        }
        let original_pid = original
            .controller
            .status(&original.cx)
            .unwrap()
            .pid
            .unwrap();
        let replacement_pid = replacement
            .controller
            .status(&replacement.cx)
            .unwrap()
            .pid
            .unwrap();
        kill(
            Pid::from_raw(i32::try_from(original_pid).unwrap()),
            Signal::SIGKILL,
        )
        .expect("terminate the original child externally");

        // The zombie is an explicit exit-before-reap witness. In particular,
        // do not call original.controller.status here: it would reap the
        // child and bypass the ownership transition this regression covers.
        let mut system = sysinfo::System::new_all().expect("observe the exited child");
        let deadline = Instant::now() + EXIT_LIMIT;
        loop {
            system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
            if system
                .process(sysinfo::Pid::from_u32(original_pid))
                .is_some_and(|process| process.status() == sysinfo::ProcessStatus::Zombie)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the original child did not become an unreaped zombie within {EXIT_LIMIT:?}"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let replacement_claim = format!("{replacement_pid}\n");
        let original_claim_path = original.root.join("daemon.pid");
        write_file(&original_claim_path, replacement_claim.as_bytes());

        let result = original.controller.restart(&original.cx).unwrap();

        assert!(
            matches!(
                result,
                DaemonControlResult::Success {
                    new_state: DaemonState::Running,
                    ..
                }
            ),
            "restart should recognize the replacement without stopping it: {result:?}"
        );
        assert_eq!(
            kill(Pid::from_raw(i32::try_from(original_pid).unwrap()), None),
            Err(nix::errno::Errno::ESRCH),
            "restart must reap its original child"
        );
        assert_eq!(
            replacement.controller.status(&replacement.cx).unwrap().pid,
            Some(replacement_pid),
            "restart followed the substituted claim and stopped another atpd instance"
        );
        replacement.wait_ready();
        assert_eq!(
            std::fs::read_to_string(original_claim_path).unwrap(),
            replacement_claim
        );
    }
}
