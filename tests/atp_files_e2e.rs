//! ATP file transfer as a user meets it: the documented build, real processes,
//! loopback sockets, digests compared at the end.
//!
//! In E2E-ATPFILE-01, the binary under test is not the one Cargo built for this
//! test. The build command is read from AGENTS.md and executed, so a document
//! that names a build without QUIC turns this file red
//! (br-asupersync-bi2462.173). The scenarios with an `atpd` need the features
//! `atpd-daemon` and `tls` and run the binaries that Cargo built.
//!
//! Each scenario prints rows behind `E2E_ROW `, one JSON object per step.
//! Suite: asupersync-bi2462.294.9. Its other scenarios join this file together
//! with the repairs that they prove. E2E-ATPFILE-13 is in
//! `tests/audit116_atp_live_adapters.rs`, next to the peers that it needs.

#![cfg(all(unix, not(target_arch = "wasm32")))]
#![allow(missing_docs)]

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

const STEP_LIMIT: Duration = Duration::from_secs(60);
const TRANSFER_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Prints `row` with what every row has.
fn print_row(mut row: Value, started: Instant) {
    let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    row["schema_version"] = json!(1);
    row["commit"] = json!(commit);
    row["duration_ms"] = json!(u64::try_from(started.elapsed().as_millis()).unwrap());
    println!("E2E_ROW {row}");
}

fn row(step: &str, observed: &Value, started: Instant) {
    let row = json!({
        "bead_id": "asupersync-bi2462.173", "scenario_id": "E2E-ATPFILE-01",
        "step": step, "observed": observed,
    });
    print_row(row, started);
}

struct Scenario {
    id: &'static str,
    bead: &'static str,
}

impl Scenario {
    fn row(&self, step: &str, observed: &Value, started: Instant) {
        let row = json!({
            "bead_id": self.bead, "scenario_id": self.id, "step": step, "observed": observed,
        });
        print_row(row, started);
    }

    fn not_run(&self, step: &str, reason: &str, waits_for: &str) {
        let row = json!({
            "bead_id": self.bead, "scenario_id": self.id, "step": step,
            "observed_outcome": "not_run", "reason": reason, "waits_for": waits_for,
        });
        print_row(row, Instant::now());
    }
}

fn sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Relative path and digest of every file below `root`.
fn digests(root: &Path) -> BTreeMap<PathBuf, String> {
    fn walk(root: &Path, directory: &Path, found: &mut BTreeMap<PathBuf, String>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, found);
            } else {
                let name = path.strip_prefix(root).unwrap().to_path_buf();
                found.insert(name, sha256(&std::fs::read(&path).unwrap()));
            }
        }
    }
    let mut found = BTreeMap::new();
    walk(root, root, &mut found);
    found
}

fn pattern(length: usize, factor: usize) -> Vec<u8> {
    (0..length)
        .map(|at| u8::try_from(at.wrapping_mul(factor) % 251).unwrap())
        .collect()
}

fn write(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// The arguments after `cargo` in the one place that documents this build.
fn documented_build() -> Vec<String> {
    let guide = std::fs::read_to_string(repo().join("AGENTS.md")).unwrap();
    let commands: Vec<&str> = guide
        .lines()
        .filter_map(|line| line.trim().strip_prefix("cargo "))
        .filter(|command| command.starts_with("build ") && command.contains("--bin atp "))
        .collect();
    assert_eq!(
        commands.len(),
        1,
        "AGENTS.md must document exactly one build of `atp`: {commands:?}"
    );
    commands[0].split_whitespace().map(str::to_owned).collect()
}

fn build_as_documented() -> PathBuf {
    let started = Instant::now();
    let arguments = documented_build();
    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("documented-atp");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let build = Command::new(cargo)
        .args(&arguments)
        .current_dir(repo())
        .env("CARGO_TARGET_DIR", &target)
        .output()
        .unwrap();
    row(
        "documented build",
        &json!({"command": format!("cargo {}", arguments.join(" ")), "exit": build.status.code()}),
        started,
    );
    assert!(
        build.status.success(),
        "the documented build failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let profile = if arguments.iter().any(|argument| argument == "--release") {
        "release"
    } else {
        "debug"
    };
    target.join(profile).join("atp")
}

/// The documented build. It is a release build, and Cargo makes it once.
fn documented_atp() -> &'static Path {
    static ATP: OnceLock<PathBuf> = OnceLock::new();
    ATP.get_or_init(build_as_documented)
}

/// What rows with a program of release 0.7.0 wait for if [`released_atp`] fails.
const RELEASE_BUILD: &str = "a worker that can fetch and build the tag v0.7.0";

fn build_release() -> Result<PathBuf, String> {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("atp-0.7.0");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let build = Command::new(cargo)
        .args(["-Zgit=shallow-deps", "install", "asupersync", "--locked"])
        .args(["--git", "https://github.com/Dicklesworthstone/asupersync"])
        .args(["--tag", "v0.7.0", "--features", "atp-cli", "--bin", "atp"])
        .arg("--root")
        .arg(&root)
        .env("CARGO_TARGET_DIR", root.join("target"))
        .current_dir(repo())
        .output()
        .unwrap();
    if !build.status.success() {
        let log = String::from_utf8_lossy(&build.stderr);
        let end: Vec<&str> = log.lines().rev().take(3).collect();
        return Err(format!("{}: {end:?}", build.status));
    }
    Ok(root.join("bin/atp"))
}

/// `atp` of release 0.7.0, built once in a directory of its own. Neither the package on
/// crates.io nor the archives of the release have this program, so it comes from the tag.
fn released_atp() -> Result<&'static Path, &'static str> {
    static ATP: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    let built = ATP.get_or_init(build_release);
    built.as_deref().map_err(String::as_str)
}

/// One `atp` process. Both output streams arrive as lines, and no wait for a
/// line or for the exit lasts longer than `STEP_LIMIT`.
struct Peer {
    name: &'static str,
    child: Child,
    lines: Receiver<String>,
    seen: Vec<String>,
}

impl Peer {
    fn start(name: &'static str, command: &mut Command) -> Self {
        fn forward(stream: impl Read + Send + 'static, lines: mpsc::Sender<String>) {
            thread::spawn(move || {
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    if lines.send(line).is_err() {
                        break;
                    }
                }
            });
        }
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (sender, lines) = mpsc::channel();
        forward(child.stdout.take().unwrap(), sender.clone());
        forward(child.stderr.take().unwrap(), sender);
        Self {
            name,
            child,
            lines,
            seen: Vec::new(),
        }
    }

    /// The first line, old or new, for which `select` returns a value.
    fn wait<T>(&mut self, what: &str, select: impl Fn(&str) -> Option<T>) -> T {
        let deadline = Instant::now() + STEP_LIMIT;
        if let Some(value) = self.seen.iter().find_map(|line| select(line)) {
            return value;
        }
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    let value = select(&line);
                    self.seen.push(line);
                    if let Some(value) = value {
                        return value;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    panic!("{}: no {what} in time; output: {:#?}", self.name, self.seen)
                }
                Err(RecvTimeoutError::Disconnected) => {
                    panic!(
                        "{}: ended without {what}; output: {:#?}",
                        self.name, self.seen
                    )
                }
            }
        }
    }

    fn event(&mut self, event: &str) -> Value {
        self.wait(event, |line| {
            let value: Value = serde_json::from_str(line).ok()?;
            (value["event"] == event).then_some(value)
        })
    }

    fn is_running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    fn finish(self) {
        self.end(0);
    }

    /// Waits for a program that reports a failure, and returns all that it said.
    fn fail(self) -> String {
        self.end(1)
    }

    fn end(mut self, code: i32) -> String {
        let deadline = Instant::now() + STEP_LIMIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                self.seen.extend(self.lines.iter());
                assert_eq!(
                    status.code(),
                    Some(code),
                    "{}: {status}; output: {:#?}",
                    self.name,
                    self.seen
                );
                return self.seen.join("\n");
            }
            assert!(
                Instant::now() < deadline,
                "{}: still running; output: {:#?}",
                self.name,
                self.seen
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Test identities, never production credentials.
struct Identities {
    root: PathBuf,
    client_digest: String,
}

impl Identities {
    fn write_below(root: &Path) -> Self {
        let text = include_str!("fixtures/atp_native_auth_identities.json");
        let fixture: Value = serde_json::from_str(text).unwrap();
        let root = root.join("identities");
        write(
            &root.join("ca.pem"),
            fixture["ca"].as_str().unwrap().as_bytes(),
        );
        for name in ["server", "allowed"] {
            let identity = &fixture["identities"][name];
            let certificate = identity["certificate"].as_str().unwrap();
            write(&root.join(format!("{name}.pem")), certificate.as_bytes());
            let key = root.join(format!("{name}.key"));
            write(&key, identity["key"].as_str().unwrap().as_bytes());
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let client = CertificateDer::from_pem_file(root.join("allowed.pem")).unwrap();
        Self {
            root,
            client_digest: sha256(client.as_ref()),
        }
    }

    fn json(&self, name: &str) -> Value {
        json!({
            "certificate": self.root.join(format!("{name}.pem")),
            "private_key": self.root.join(format!("{name}.key")),
        })
    }
}

/// Sends `source` over QUIC into the new directory `inbox`.
fn send_over_quic(atp: &Path, identities: &Identities, source: &Path, inbox: &Path) {
    std::fs::create_dir(inbox).unwrap();
    let mut receiver = Peer::start(
        "quic receiver",
        Command::new(atp)
            .arg("recv")
            .arg(inbox)
            .args(["--listen", "127.0.0.1:0", "--transport", "quic", "--once"])
            .arg("--server-cert")
            .arg(identities.root.join("server.pem"))
            .arg("--server-key")
            .arg(identities.root.join("server.key"))
            .args(["--rq-auth-key-hex", TRANSFER_KEY]),
    );
    let address: SocketAddr = receiver.wait("listen address", |line| {
        let rest = line.strip_prefix("atp: quic listening on ")?;
        rest.split_once(", dest ")?.0.parse().ok()
    });
    let mut sender = Peer::start(
        "quic sender",
        Command::new(atp)
            .arg("send")
            .arg(source)
            .arg(address.to_string())
            .args(["--transport", "quic", "--server-name", "localhost", "--ca"])
            .arg(identities.root.join("ca.pem"))
            .args(["--rq-auth-key-hex", TRANSFER_KEY]),
    );
    let sent = sender.event("atp_send");
    sender.finish();
    let received = receiver.event("atp_receive");
    receiver.finish();
    for report in [&sent, &received] {
        assert_eq!(report["transport"], "quic", "{report}");
        assert_eq!(report["committed"], true, "{report}");
    }
}

/// One TLS transfer with `atp live serve` and `atp live send`.
fn send_live(atp: &Path, identities: &Identities, root: &Path, payload: &[u8]) -> String {
    let inbox = root.join("live-inbox");
    std::fs::create_dir(&inbox).unwrap();
    std::fs::set_permissions(&inbox, std::fs::Permissions::from_mode(0o700)).unwrap();
    let ca = identities.root.join("ca.pem");
    let serve = root.join("serve.json");
    let settings = json!({
        "schema_version": 1, "bind": "127.0.0.1:0", "identity": identities.json("server"),
        "client_ca": ca,
        "clients": [{
            "certificate_sha256": identities.client_digest, "directory": inbox,
            "max_retained_bytes": 1 << 20, "max_retained_entries": 32,
        }],
        "max_connections": 2, "workers": 2, "epoch_bytes": 1024,
        "max_transfer_bytes": 65536, "operation_timeout_secs": 10, "shutdown_grace_secs": 1,
    });
    write(&serve, settings.to_string().as_bytes());
    let mut server = Peer::start(
        "live server",
        Command::new(atp)
            .args(["live", "serve", "--config"])
            .arg(&serve),
    );
    let ready = server.event("ready");

    let send = root.join("send.json");
    let settings = json!({
        "schema_version": 1, "remote": ready["address"], "server_name": "localhost",
        "server_ca": ca, "identity": identities.json("allowed"), "workers": 2,
        "epoch_bytes": 1024, "max_transfer_bytes": 65536, "operation_timeout_secs": 10,
    });
    write(&send, settings.to_string().as_bytes());
    let source = root.join("live.bin");
    write(&source, payload);
    let mut client = Peer::start(
        "live client",
        Command::new(atp)
            .args(["live", "send", "--config"])
            .arg(&send)
            .arg("--input")
            .arg(&source),
    );
    let sent = client.event("send_result");
    client.finish();
    assert_eq!(sent["transfer"]["status"], "complete", "{sent}");
    let received = server.event("completion");
    assert_eq!(received["publication"]["state"], "durable", "{received}");
    let published = inbox.join(received["publication"]["filename"].as_str().unwrap());

    let server_pid = Pid::from_raw(i32::try_from(server.child.id()).unwrap());
    kill(server_pid, Signal::SIGTERM).unwrap();
    assert_eq!(server.event("stopped")["drained"], true);
    server.finish();
    sha256(&std::fs::read(published).unwrap())
}

#[test]
fn e2e_atpfile_01_documented_build_moves_files_over_quic_and_live() {
    let atp = documented_atp();
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    let identities = Identities::write_below(root);

    let started = Instant::now();
    let source = root.join("payload.bin");
    let payload = pattern(300_000, 17);
    write(&source, &payload);
    let inbox = root.join("file-inbox");
    send_over_quic(atp, &identities, &source, &inbox);
    // The whole inbox is compared, so a staging directory left behind fails too.
    let expected = BTreeMap::from([(PathBuf::from("payload.bin"), sha256(&payload))]);
    assert_eq!(digests(&inbox), expected);
    row(
        "file over quic",
        &json!({"bytes": payload.len(), "sha256": sha256(&payload)}),
        started,
    );

    let started = Instant::now();
    let tree = root.join("tree");
    write(&tree.join("first.txt"), b"first");
    write(&tree.join("empty"), b"");
    write(&tree.join("nested/second file.bin"), &pattern(70_000, 31));
    write(&tree.join("nested/deeper/third.bin"), &pattern(1, 1));
    let inbox = root.join("tree-inbox");
    send_over_quic(atp, &identities, &tree, &inbox);
    let expected: BTreeMap<_, _> = digests(&tree)
        .into_iter()
        .map(|(path, digest)| (Path::new("tree").join(path), digest))
        .collect();
    assert_eq!(expected.len(), 4);
    assert_eq!(digests(&inbox), expected);
    row("tree over quic", &json!({"files": expected}), started);

    let started = Instant::now();
    let payload = pattern(40_000, 7);
    let received = send_live(atp, &identities, root, &payload);
    assert_eq!(received, sha256(&payload));
    row(
        "live serve and live send",
        &json!({"bytes": payload.len(), "sha256": received}),
        started,
    );
}

/// One `atpd` with several clients at a time (asupersync-bi2462.268 and .232).
#[cfg(all(feature = "atpd-daemon", feature = "tls"))]
mod daemon {
    use super::*;
    use asupersync::bytes::BytesMut;
    use asupersync::codec::Decoder;
    use asupersync::net::atp::protocol::{AtpFrameCodec, Frame, FrameType, ProtocolVersion};
    use socket2::{Domain, Socket, Type};
    use std::io::{ErrorKind, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const BUSY: &str = "busy: too many transfers at a time";
    const SOURCE_BUSY: &str = "busy: too many transfers from this source at a time";

    impl Peer {
        /// The process ends with a failure and names `reason`.
        fn ends_refused(mut self, reason: &str) {
            self.wait(reason, |line| line.contains(reason).then_some(()));
            let deadline = Instant::now() + STEP_LIMIT;
            while self.is_running() {
                assert!(Instant::now() < deadline, "{}: still running", self.name);
                thread::sleep(Duration::from_millis(10));
            }
            assert!(!self.child.wait().unwrap().success(), "{:#?}", self.seen);
        }
    }

    struct Daemon {
        process: Peer,
        root: PathBuf,
        identities: Identities,
        tcp: SocketAddr,
        quic: SocketAddr,
        diagnostics: SocketAddr,
    }

    impl Daemon {
        /// Runs in the new directory `root`. Without `max_transfers`, the limit is the one of the
        /// config file, which is 1. The options say where the data is, the file is wrong about it.
        fn start(root: PathBuf, max_transfers: impl Into<Option<usize>>) -> Self {
            let identities = Identities::write_below(&root);
            let (data, wrong) = (root.join("data"), root.join("wrong"));
            let config = json!({
                "identity": {
                    "peer_id": "peer-uninitialized", "device_name": "many-clients",
                    "private_key_path": wrong.join("identity/private.key"), "team_memberships": [],
                },
                "network": {
                    "bind_addr": "127.0.0.1:0", "enable_quic": false, "enable_relay": false,
                    "enable_mailbox": false,
                    "discovery": {
                        "enable_local": false, "enable_relay_discovery": false,
                        "relay_servers": [], "bootstrap_peers": [],
                    },
                },
                "storage": {
                    "data_dir": wrong, "cache_dir": wrong.join("cache"),
                    "max_cache_size": 1 << 20, "cache_retention_secs": 60,
                    "journal": {
                        "enable": true, "journal_path": wrong.join("journal"),
                        "max_journal_size": 1 << 20, "rotation_policy": "daily",
                    },
                },
                "transfers": {
                    "max_concurrent": 1, "default_timeout_secs": 60,
                    "max_transfer_size": 1 << 30, "enable_bandwidth_limit": false,
                },
                "service": {
                    "auto_start": false, "restart_policy": "Never", "shutdown_timeout_secs": 30,
                    "health_check": {
                        "enable": false, "interval_secs": 30, "timeout_secs": 1,
                        "failure_threshold": 1,
                    },
                },
                "diagnostics": {
                    "enable_metrics": true, "enable_debug": false,
                    "logging": { "level": "info", "format": "json" },
                },
            });
            let config_file = root.join("config.toml");
            write(&config_file, toml::to_string(&config).unwrap().as_bytes());
            let atpd = || {
                let mut command = Command::new(env!("CARGO_BIN_EXE_atpd"));
                command.env("NO_COLOR", "1").arg("--config");
                command.arg(&config_file).arg("--pid-file");
                command.arg(root.join("atpd.pid"));
                command
            };
            let init = atpd()
                .args(["init", "--new-identity", "--data-dir"])
                .arg(&data)
                .output()
                .unwrap();
            assert!(init.status.success(), "atpd init: {init:?}");
            let mut start = atpd();
            start
                .args(["--foreground", "start", "--bind", "127.0.0.1:0"])
                .args(["--diagnostics-bind", "127.0.0.1:0", "--data-dir"])
                .arg(&data)
                .args(["--enable-quic", "--quic-server-cert"])
                .arg(identities.root.join("server.pem"))
                .arg("--quic-server-key")
                .arg(identities.root.join("server.key"));
            if let Some(max_transfers) = max_transfers.into() {
                start.args(["--max-transfers", &max_transfers.to_string()]);
            }
            let mut process = Peer::start("atpd", &mut start);
            let mut address = |listener: &str| {
                process.wait(listener, |line| {
                    let line = line.contains(listener).then_some(line)?;
                    let mut words = line.split_whitespace();
                    let address = words.find_map(|word| word.strip_prefix("bind_addr="))?;
                    address.parse().ok()
                })
            };
            let tcp = address("ATP transfer listener bound and accepting");
            let quic = address("ATP QUIC transfer listener bound and accepting");
            let diagnostics = address("ATP daemon diagnostics endpoint started");
            Self {
                process,
                root,
                identities,
                tcp,
                quic,
                diagnostics,
            }
        }

        fn signal(&self, signal: Signal) {
            let process = i32::try_from(self.process.child.id()).unwrap();
            kill(Pid::from_raw(process), signal).unwrap();
        }

        /// Writes another limit into the config file and has atpd read it.
        fn reload(&mut self, max_concurrent: usize) {
            let path = self.root.join("config.toml");
            let config = std::fs::read_to_string(&path).unwrap();
            let mut config: Value = toml::from_str(&config).unwrap();
            config["transfers"]["max_concurrent"] = json!(max_concurrent);
            std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
            self.signal(Signal::SIGHUP);
            let done = "ATP daemon configuration reloaded";
            let is_done = |line: &str| line.contains(done).then_some(());
            self.process.wait(done, is_done);
        }

        fn source(&self, name: &str, length: usize) -> PathBuf {
            let path = self.root.join("source").join(name);
            let factor = 1 + name.bytes().map(usize::from).sum::<usize>();
            write(&path, &pattern(length, factor));
            path
        }

        /// The files that `source` wrote, without those of the silent clients.
        fn sources(&self) -> BTreeMap<PathBuf, String> {
            let mut files = digests(&self.root.join("source"));
            files.retain(|name, _| !name.to_str().unwrap().starts_with("silent-"));
            files
        }

        fn inbox(&self) -> PathBuf {
            self.root.join("data/inbox")
        }

        /// Starts `atp send`.
        fn send(&self, source: &Path, to: SocketAddr, options: &[&str]) -> Peer {
            Peer::start(
                "sender",
                Command::new(env!("CARGO_BIN_EXE_atp"))
                    .arg("send")
                    .arg(source)
                    .arg(to.to_string())
                    .arg("--no-delta")
                    .args(options),
            )
        }

        fn send_over_quic(&self, source: &Path, to: SocketAddr, options: &[&str]) -> Peer {
            let ca = self.identities.root.join("ca.pem");
            let mut all = vec!["--transport", "quic", "--server-name", "localhost", "--ca"];
            all.push(ca.to_str().unwrap());
            all.extend(options);
            self.send(source, to, &all)
        }

        /// The transfers that atpd counts: committed, failed and refused.
        fn transfers(&self) -> [u64; 3] {
            let mut stream = TcpStream::connect(self.diagnostics).unwrap();
            stream.set_read_timeout(Some(STEP_LIMIT)).unwrap();
            stream.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            let (_, report) = response.split_once("\r\n\r\n").unwrap();
            let report: Value = serde_json::from_str(report).unwrap();
            // An atpd that refuses nobody has no count of refusals.
            ["committed", "failed", "refused"].map(|kind| {
                let count = &report["transfers"][format!("transfers_{kind}")];
                count.as_u64().unwrap_or_default()
            })
        }

        /// atpd counts a transfer when it is over for atpd, a little after the sender has ended.
        fn wait_for_transfers(&mut self, what: &str, reached: impl Fn([u64; 3]) -> bool) {
            let deadline = Instant::now() + STEP_LIMIT;
            loop {
                let seen = self.transfers();
                if reached(seen) {
                    return;
                }
                if Instant::now() > deadline {
                    self.process.seen.extend(self.process.lines.try_iter());
                    let log = &self.process.seen;
                    panic!(
                        "expected {what}, but atpd has committed, failed and refused {seen:?} \
                         transfers; its log: {log:#?}"
                    );
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }

    /// Takes the datagrams of one `atp send` to atpd and back.
    struct Relay {
        entrance: SocketAddr,
        handshake_done: Receiver<()>,
        stopped: Arc<AtomicBool>,
        threads: Vec<thread::JoinHandle<()>>,
    }

    impl Relay {
        /// atpd sees the datagrams come from the address `from`. If the relay is `lossy`, it
        /// drops whatever the sender sends after its handshake.
        fn start(from: Ipv4Addr, atpd: SocketAddr, lossy: bool) -> Self {
            let near = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
            let far = Arc::new(UdpSocket::bind((from, 0)).unwrap());
            far.connect(atpd).unwrap();
            for socket in [&near, &far] {
                let tick = Some(Duration::from_millis(20));
                socket.set_read_timeout(tick).unwrap();
            }
            let entrance = near.local_addr().unwrap();
            let stopped = Arc::new(AtomicBool::new(false));
            let sender = Arc::new(OnceLock::new());
            let (done, handshake_done) = mpsc::channel();
            let forth = {
                let (near, far) = (Arc::clone(&near), Arc::clone(&far));
                let (stopped, sender) = (Arc::clone(&stopped), Arc::clone(&sender));
                move || {
                    let mut buffer = vec![0; 65536];
                    while !stopped.load(Ordering::Relaxed) {
                        let Ok((length, address)) = near.recv_from(&mut buffer) else {
                            continue;
                        };
                        let _ = sender.set(address);
                        // Only the packets of the handshake have a long header.
                        let in_handshake = buffer[0] & 0x80 != 0;
                        if !in_handshake {
                            let _ = done.send(());
                        }
                        if in_handshake || !lossy {
                            let _ = far.send(&buffer[..length]);
                        }
                    }
                }
            };
            let back = {
                let stopped = Arc::clone(&stopped);
                move || {
                    let mut buffer = vec![0; 65536];
                    while !stopped.load(Ordering::Relaxed) {
                        if let (Ok(length), Some(sender)) = (far.recv(&mut buffer), sender.get()) {
                            let _ = near.send_to(&buffer[..length], sender);
                        }
                    }
                }
            };
            Self {
                entrance,
                handshake_done,
                stopped,
                threads: vec![thread::spawn(forth), thread::spawn(back)],
            }
        }
    }

    impl Drop for Relay {
        fn drop(&mut self) {
            self.stopped.store(true, Ordering::Relaxed);
            for thread in self.threads.drain(..) {
                let _ = thread.join();
            }
        }
    }

    /// An `atp send` of which atpd hears nothing more after the handshake.
    fn silent_client(daemon: &Daemon, from: Ipv4Addr) -> (Peer, Relay) {
        let relay = Relay::start(from, daemon.quic, true);
        let source = daemon.source(&format!("silent-{}", relay.entrance.port()), 1000);
        let mut sender = daemon.send_over_quic(&source, relay.entrance, &[]);
        if relay.handshake_done.recv_timeout(STEP_LIMIT).is_err() {
            sender.seen.extend(sender.lines.try_iter());
            panic!("no handshake with atpd: {:#?}", sender.seen);
        }
        (sender, relay)
    }

    /// A TCP connection to atpd that goes only as far as a step needs.
    struct RawClient {
        stream: TcpStream,
        codec: AtpFrameCodec,
        received: BytesMut,
    }

    impl RawClient {
        fn connect(from: Ipv4Addr, atpd: SocketAddr) -> Self {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            socket.bind(&SocketAddr::from((from, 0)).into()).unwrap();
            socket.connect(&atpd.into()).unwrap();
            let stream = TcpStream::from(socket);
            stream.set_read_timeout(Some(STEP_LIMIT)).unwrap();
            Self {
                stream,
                codec: AtpFrameCodec::new(),
                received: BytesMut::new(),
            }
        }

        fn send(&mut self, kind: FrameType, payload: &Value) {
            let payload = serde_json::to_vec(payload).unwrap();
            let frame = Frame::new(ProtocolVersion::CURRENT, kind, payload).unwrap();
            // atpd may have ended the connection. The next `receive` tells.
            let _ = self.stream.write_all(&frame.to_wire_bytes().unwrap());
        }

        /// The next frame, or `None` if atpd has ended the connection.
        fn receive(&mut self) -> Option<Frame> {
            loop {
                if let Some(frame) = self.codec.decode(&mut self.received).unwrap() {
                    return Some(frame);
                }
                let mut buffer = [0; 4096];
                match self.stream.read(&mut buffer) {
                    Ok(0) => return None,
                    Ok(length) => self.received.extend_from_slice(&buffer[..length]),
                    Err(error) => {
                        assert_eq!(error.kind(), ErrorKind::ConnectionReset, "{error}");
                        return None;
                    }
                }
            }
        }

        fn say_hello(&mut self) {
            let hello = json!({"protocol": 2, "role": "sender", "peer_id": "raw"});
            self.send(FrameType::Handshake, &hello);
        }

        /// After its Hello: if atpd accepts it, it announces a file of one GiB, and nothing of the
        /// file follows.
        fn is_accepted(&mut self) -> bool {
            let accepted = self.receive().is_some_and(|answer| {
                let answer: Value = serde_json::from_slice(answer.payload()).unwrap();
                answer["accepted"] == true
            });
            if accepted {
                let zeros = "0".repeat(64);
                let manifest = json!({
                    "transfer_id": "raw", "root_name": "raw", "is_directory": false,
                    "total_bytes": 1 << 30, "merkle_root_hex": zeros,
                    "entries": [{
                        "index": 0, "rel_path": "raw", "size": 1 << 30, "sha256_hex": zeros,
                    }],
                });
                self.send(FrameType::ObjectManifest, &manifest);
                let request = self.receive().expect("atpd asks for the file");
                assert_eq!(request.frame_type(), FrameType::ObjectRequest);
            }
            accepted
        }
    }

    /// Opens 64 connections and says Hello on each, then 16 that say nothing. Returns the accepted
    /// ones, and the silent ones.
    fn greedy_clients(from: Ipv4Addr, atpd: SocketAddr) -> [Vec<RawClient>; 2] {
        let connect = |_| RawClient::connect(from, atpd);
        let mut clients: Vec<_> = (0..64).map(connect).collect();
        clients.iter_mut().for_each(RawClient::say_hello);
        clients.retain_mut(RawClient::is_accepted);
        [clients, (0..16).map(connect).collect()]
    }

    fn median(times: &[u64]) -> u64 {
        let mut times = times.to_vec();
        times.sort_unstable();
        let middle = times.len() / 2;
        if times.len() % 2 == 0 {
            times[middle - 1].midpoint(times[middle])
        } else {
            times[middle]
        }
    }

    #[test]
    fn e2e_atpfile_07_a_silent_quic_client_and_many_senders() {
        const SCENARIO: Scenario = Scenario {
            id: "E2E-ATPFILE-07",
            bead: "asupersync-bi2462.268",
        };
        let scratch = tempfile::tempdir().unwrap();
        let idle = Daemon::start(scratch.path().join("idle"), 1);
        let idle_since = Instant::now();
        // Three quarters of twelve places are for one address: the silent client and eight more.
        let mut daemon = Daemon::start(scratch.path().join("busy"), 12);

        let started = Instant::now();
        let mut silent = silent_client(&daemon, Ipv4Addr::LOCALHOST);
        let source = daemon.source("beside", 5 << 20);
        daemon.send_over_quic(&source, daemon.quic, &[]).finish();
        daemon.wait_for_transfers("one committed and none failed", |seen| seen == [1, 0, 0]);
        assert!(silent.0.is_running());
        let observed = json!({"bytes": 5 << 20, "silent_client_connected": true});
        SCENARIO.row("5 MiB beside a silent client", &observed, started);

        let started = Instant::now();
        let sources = ["a", "b", "c", "d", "e", "f", "g", "h"];
        let sources = sources.map(|name| daemon.source(name, 1 << 20));
        let senders = sources.map(|source| daemon.send_over_quic(&source, daemon.quic, &[]));
        senders.into_iter().for_each(Peer::finish);
        daemon.wait_for_transfers("eight more committed, none refused", |seen| {
            seen[0] == 9 && seen[2] == 0
        });
        let observed = json!({"senders": 8, "bytes_each": 1 << 20, "committed": 8, "refused": 0});
        SCENARIO.row("eight senders at once", &observed, started);

        // It has half a minute for its first frame. Then it is the one failure.
        let started = Instant::now();
        daemon.wait_for_transfers("the silent client failed", |seen| seen == [9, 1, 0]);
        drop(silent);
        let step = "the silent client loses its place";
        SCENARIO.row(step, &json!({"failed": 1}), started);

        let started = Instant::now();
        for number in 0..200 {
            let source = daemon.source(&format!("in-a-row-{number:03}"), 1000 + number);
            daemon.send_over_quic(&source, daemon.quic, &[]).finish();
        }
        daemon.wait_for_transfers("200 more committed", |seen| seen == [209, 1, 0]);
        let expected = daemon.sources();
        assert_eq!(expected.len(), 209);
        assert_eq!(digests(&daemon.inbox()), expected);
        let observed = json!({"senders": 200, "refused": 0, "files_whole": 209});
        SCENARIO.row("200 senders in a row", &observed, started);

        // Both trees have the same names, so a mix of the two has a file of each.
        let started = Instant::now();
        let sources = ["one", "two"].map(|source| {
            for number in 0..30 {
                daemon.source(&format!("{source}/shared/{number}"), 20_000);
            }
            daemon.root.join("source").join(source).join("shared")
        });
        let whole = sources.each_ref().map(|tree| digests(tree));
        for round in 0..10 {
            let over_quic = daemon.send_over_quic(&sources[round % 2], daemon.quic, &[]);
            let options = ["--transport", "tcp"];
            let over_tcp = daemon.send(&sources[1 - round % 2], daemon.tcp, &options);
            over_quic.finish();
            over_tcp.finish();
            let received = digests(&daemon.inbox().join("shared"));
            assert!(whole.contains(&received), "round {round}: {received:#?}");
        }
        let observed = json!({"rounds": 10, "files": 30, "mixed": 0});
        let step = "two trees of one name, over QUIC and TCP at once";
        SCENARIO.row(step, &observed, started);

        // An atpd that gives up its wait for a client after a minute, and calls that a failed
        // transfer, has done so by now.
        thread::sleep(Duration::from_secs(65).saturating_sub(idle_since.elapsed()));
        assert_eq!(idle.transfers(), [0, 0, 0]);
        let observed = json!({"idle_seconds": idle_since.elapsed().as_secs(), "failed": 0});
        SCENARIO.row("an idle atpd", &observed, idle_since);
    }

    /// Measures only. Compare two commits on one machine, with the release profile.
    #[test]
    fn e2e_atpfile_07_the_time_of_one_transfer_alone() {
        const SCENARIO: Scenario = Scenario {
            id: "E2E-ATPFILE-07",
            bead: "asupersync-bi2462.268",
        };
        // An unoptimized build only shows that the measurement works.
        const BYTES: usize = (if cfg!(debug_assertions) { 4 } else { 64 }) << 20;
        let scratch = tempfile::tempdir().unwrap();
        let mut daemon = Daemon::start(scratch.path().join("alone"), 1);
        let started = Instant::now();
        let mut times = [0; 7].map(|_: u8| {
            let source = daemon.source("alone", BYTES);
            let started = Instant::now();
            daemon.send_over_quic(&source, daemon.quic, &[]).finish();
            started.elapsed().as_millis()
        });
        daemon.wait_for_transfers("seven committed", |seen| seen == [7, 0, 0]);
        assert_eq!(digests(&daemon.inbox()), daemon.sources());
        times.sort_unstable();
        let times = times.map(|time| u64::try_from(time).unwrap());
        let observed = json!({
            "bytes": BYTES, "sorted_ms": times, "median_ms": times[3],
            "release": !cfg!(debug_assertions),
        });
        let step = "a measurement: one transfer alone";
        SCENARIO.row(step, &observed, started);
    }

    #[test]
    fn e2e_atpfile_08_the_limit_of_transfers_holds_over_quic() {
        const SCENARIO: Scenario = Scenario {
            id: "E2E-ATPFILE-08",
            bead: "asupersync-bi2462.268",
        };
        let scratch = tempfile::tempdir().unwrap();

        let started = Instant::now();
        let mut daemon = Daemon::start(scratch.path().join("two"), 2);
        let _silent = [(); 2].map(|()| silent_client(&daemon, Ipv4Addr::LOCALHOST));
        let source = daemon.source("third", 1 << 20);
        let third = daemon.send_over_quic(&source, daemon.quic, &[]);
        third.ends_refused(BUSY);
        daemon.wait_for_transfers("one refused", |seen| seen == [0, 0, 1]);
        assert_eq!(digests(&daemon.inbox()), BTreeMap::new());
        let step = "limit 2: the third QUIC client is refused";
        SCENARIO.row(step, &json!({"reason": BUSY}), started);

        let started = Instant::now();
        let mut daemon = Daemon::start(scratch.path().join("three"), 3);
        let _silent = [(); 2].map(|()| silent_client(&daemon, Ipv4Addr::LOCALHOST));
        let source = daemon.source("third", 1 << 20);
        daemon.send_over_quic(&source, daemon.quic, &[]).finish();
        daemon.wait_for_transfers("one committed", |seen| seen == [1, 0, 0]);
        let step = "limit 3: the third QUIC client is served";
        SCENARIO.row(step, &json!({"committed": 1}), started);

        let started = Instant::now();
        let mut daemon = Daemon::start(scratch.path().join("reload"), None);
        let _silent = silent_client(&daemon, Ipv4Addr::LOCALHOST);
        let source = daemon.source("second", 1 << 20);
        let second = daemon.send_over_quic(&source, daemon.quic, &[]);
        second.ends_refused(BUSY);
        daemon.reload(2);
        daemon.send_over_quic(&source, daemon.quic, &[]).finish();
        daemon.wait_for_transfers("one of each", |seen| seen == [1, 0, 1]);
        assert_eq!(digests(&daemon.inbox()), daemon.sources());
        let step = "a reload raises the limit of the config file from 1 to 2";
        let observed = json!({"before": BUSY, "after": "committed"});
        SCENARIO.row(step, &observed, started);

        let step = "a greedy source leaves a place for others";
        if cfg!(target_os = "linux") {
            let started = Instant::now();
            let greedy = Ipv4Addr::new(127, 0, 0, 2);
            let mut daemon = Daemon::start(scratch.path().join("four"), 4);
            let _silent = [(); 3].map(|()| silent_client(&daemon, greedy));
            let relay = Relay::start(greedy, daemon.quic, false);
            let source = daemon.source("greedy", 1000);
            let fourth = daemon.send_over_quic(&source, relay.entrance, &[]);
            fourth.ends_refused(SOURCE_BUSY);
            let source = daemon.source("honest", 1 << 20);
            daemon.send_over_quic(&source, daemon.quic, &[]).finish();
            daemon.wait_for_transfers("one of each", |seen| seen == [1, 0, 1]);
            let mut expected = daemon.sources();
            expected.remove(Path::new("greedy"));
            assert_eq!(digests(&daemon.inbox()), expected);
            let observed = json!({"greedy": SOURCE_BUSY, "honest": "committed"});
            SCENARIO.row(step, &observed, started);
        } else {
            let reason = "this system has no address 127.0.0.2 until somebody adds it";
            SCENARIO.not_run(step, reason, "a Linux machine");
        }
    }

    #[test]
    fn e2e_atpfile_08_the_limit_of_transfers_holds_over_tcp() {
        const SCENARIO: Scenario = Scenario {
            id: "E2E-ATPFILE-08",
            bead: "asupersync-bi2462.232",
        };
        const TCP: [&str; 2] = ["--transport", "tcp"];
        // The times mean something with the release profile.
        const BYTES: usize = (if cfg!(debug_assertions) { 8 } else { 128 }) << 20;
        let scratch = tempfile::tempdir().unwrap();
        // Two transfers that do not end: one over each transport.
        let two_clients = |daemon: &Daemon| {
            let over_quic = silent_client(daemon, Ipv4Addr::LOCALHOST);
            let mut over_tcp = RawClient::connect(Ipv4Addr::LOCALHOST, daemon.tcp);
            over_tcp.say_hello();
            assert!(over_tcp.is_accepted());
            (over_quic, over_tcp)
        };

        let started = Instant::now();
        let mut daemon = Daemon::start(scratch.path().join("tcp-two"), 2);
        let _clients = two_clients(&daemon);
        let source = daemon.source("third", 1 << 20);
        let over_tcp = daemon.send(&source, daemon.tcp, &TCP);
        over_tcp.ends_refused(BUSY);
        let over_quic = daemon.send_over_quic(&source, daemon.quic, &[]);
        over_quic.ends_refused(BUSY);
        daemon.wait_for_transfers("two refused", |seen| seen == [0, 0, 2]);
        assert!(!daemon.inbox().join("third").exists());
        let step = "limit 2: beside a TCP and a QUIC client, a third of either kind is refused";
        SCENARIO.row(step, &json!({"limit": 2, "reason": BUSY}), started);

        let started = Instant::now();
        let mut daemon = Daemon::start(scratch.path().join("tcp-three"), 3);
        let _clients = two_clients(&daemon);
        let source = daemon.source("third", 1 << 20);
        daemon.send(&source, daemon.tcp, &TCP).finish();
        daemon.wait_for_transfers("one committed", |seen| seen == [1, 0, 0]);
        let received = std::fs::read(daemon.inbox().join("third")).unwrap();
        assert!(received == std::fs::read(&source).unwrap());
        let step = "limit 3: beside a TCP and a QUIC client, a TCP client is served";
        SCENARIO.row(step, &json!({"limit": 3, "committed": 1}), started);

        let started = Instant::now();
        let mut daemon = Daemon::start(scratch.path().join("tcp-silent"), 1);
        let silent = [(); 3].map(|()| RawClient::connect(Ipv4Addr::LOCALHOST, daemon.tcp));
        let source = daemon.source("beside", 1 << 20);
        daemon.send(&source, daemon.tcp, &TCP).finish();
        for mut client in silent {
            assert!(client.receive().is_none());
        }
        let connected = started.elapsed();
        assert!(connected < Duration::from_secs(30), "{connected:?}");
        daemon.wait_for_transfers("three failed", |seen| seen == [1, 3, 0]);
        assert_eq!(digests(&daemon.inbox()), daemon.sources());
        let step = "limit 1: three TCP clients without a Hello hold up nobody and are disconnected";
        let observed = json!({"limit": 1, "committed": 1, "seconds": connected.as_secs()});
        SCENARIO.row(step, &observed, started);

        let served = "a greedy TCP client leaves places for others";
        let as_fast = "an honest TCP client is as fast beside a greedy one";
        if !cfg!(target_os = "linux") {
            let reason = "this system has no address 127.0.0.2 until somebody adds it";
            SCENARIO.not_run(served, reason, "a Linux machine");
            SCENARIO.not_run(as_fast, reason, "a Linux machine");
            return;
        }
        let started = Instant::now();
        let mut daemon = Daemon::start(scratch.path().join("tcp-eight"), 8);
        let source = daemon.source("honest", BYTES);
        let honest = |daemon: &Daemon| {
            let started = Instant::now();
            let mut sender = daemon.send(&source, daemon.tcp, &TCP);
            sender.child.wait().unwrap();
            let time = started.elapsed();
            sender.finish();
            u64::try_from(time.as_micros()).unwrap()
        };
        let (mut alone, mut beside) = (Vec::new(), Vec::new());
        for turn in 1..=10 {
            alone.push(honest(&daemon));
            let [accepted, silent] = greedy_clients(Ipv4Addr::new(127, 0, 0, 2), daemon.tcp);
            // Two of the eight places are not for one address alone.
            assert_eq!(accepted.len(), 6);
            beside.push(honest(&daemon));
            drop((accepted, silent));
            // Each of the 80 connections ends as a failure or as a refusal.
            daemon.wait_for_transfers("the greedy clients gone", |seen| {
                seen[0] == 2 * turn && seen[1] + seen[2] == 80 * turn
            });
        }
        assert_eq!(digests(&daemon.inbox()), daemon.sources());
        let observed = json!({
            "limit": 8, "greedy_connections": 80, "greedy_accepted": 6, "honest_committed": 20,
        });
        SCENARIO.row(served, &observed, started);

        let turns = [0, 1].map(|first| alone.iter().skip(first).step_by(2).copied().collect());
        let turns = turns.map(|times: Vec<u64>| median(&times));
        let medians = [median(&alone), median(&beside)];
        let observed = json!({
            "bytes": BYTES, "release": !cfg!(debug_assertions),
            "alone_us": alone, "beside_us": beside, "median_us": medians,
        });
        if turns[0].abs_diff(turns[1]) * 10 >= turns[0].min(turns[1]) {
            let reason = format!("not measured: alone, {turns:?} differ by a tenth; {observed}");
            SCENARIO.not_run(as_fast, &reason, "a quieter machine");
            return;
        }
        assert!(medians[1] * 10 < medians[0] * 11, "{observed}");
        SCENARIO.row(as_fast, &observed, started);
    }

    #[test]
    fn e2e_atpfile_14_a_stop_keeps_the_finished_files_and_nothing_else() {
        const SCENARIO: Scenario = Scenario {
            id: "E2E-ATPFILE-14",
            bead: "asupersync-bi2462.268",
        };
        let started = Instant::now();
        let scratch = tempfile::tempdir().unwrap();
        let mut daemon = Daemon::start(scratch.path().join("stopped"), 8);

        // 64 KiB a second, so this one is far from done when it is killed.
        let source = daemon.source("killed", 8 << 20);
        let mut killed = daemon.send_over_quic(&source, daemon.quic, &["--bwlimit", "65536"]);
        let deadline = Instant::now() + STEP_LIMIT;
        while std::fs::read_dir(daemon.inbox()).map_or(0, Iterator::count) == 0 {
            assert!(Instant::now() < deadline, "nothing of the slow file came");
            thread::sleep(Duration::from_millis(10));
        }
        assert!(killed.is_running());
        killed.child.kill().unwrap();
        killed.child.wait().unwrap();

        let _silent = silent_client(&daemon, Ipv4Addr::LOCALHOST);
        let source = daemon.source("over-quic", 1 << 20);
        daemon.send_over_quic(&source, daemon.quic, &[]).finish();
        let source = daemon.source("over-tcp", 1 << 20);
        let sender = daemon.send(&source, daemon.tcp, &["--transport", "tcp"]);
        sender.finish();
        daemon.wait_for_transfers("two committed", |seen| seen == [2, 0, 0]);

        daemon.signal(Signal::SIGTERM);
        // atpd was still waiting for more from the killed client and from the silent one.
        let summary = "aborted_receives=2";
        let is_summary = |line: &str| line.contains(summary).then_some(());
        daemon.process.wait(summary, is_summary);
        let (tcp, quic, inbox) = (daemon.tcp, daemon.quic, daemon.inbox());
        let mut expected = daemon.sources();
        daemon.process.finish();
        expected.remove(Path::new("killed"));
        assert_eq!(expected.len(), 2);
        assert_eq!(digests(&inbox), expected);
        drop(UdpSocket::bind(quic).expect("the QUIC port is free"));
        drop(TcpListener::bind(tcp).expect("the TCP port is free"));
        let observed = json!({"exit": 0, "aborted": 2, "files_whole": 2, "ports_free": true});
        let step = "TCP, QUIC, a silent and a killed client, then SIGTERM";
        SCENARIO.row(step, &observed, started);
    }
}

/// Changed chunks between this tree and release 0.7.0, and a donor that is killed
/// (asupersync-bi2462.296).
mod changed_chunks_and_donors {
    use super::*;
    use asupersync::bytes::BytesMut;
    use asupersync::codec::Decoder;
    use asupersync::net::atp::protocol::{AtpFrameCodec, FrameType};
    use std::io::Write;
    use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    const SCENARIO: Scenario = Scenario {
        id: "E2E-ATPFILE-15",
        bead: "asupersync-bi2462.296",
    };

    /// How long the recorder keeps every datagram of the receiver, if the credit matters.
    pub(super) const DELAY: Duration = Duration::from_millis(100);

    /// Takes the datagrams of one sender to a receiver at once, and the answers back after a
    /// delay. Whatever the sender sends within `DELAY`, it sends without a word about it from
    /// the receiver, so the recorded times show the credit that it takes for granted.
    pub(super) struct Recorder {
        pub(super) entrance: SocketAddr,
        arrivals: Arc<Mutex<Vec<(Instant, usize)>>>,
        stopped: Arc<AtomicBool>,
        threads: Vec<thread::JoinHandle<()>>,
    }

    impl Recorder {
        pub(super) fn start(receiver: SocketAddr, delay: Duration) -> Self {
            let [near, far] = [(), ()].map(|()| {
                let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                // The system may grant less. What does not fit is lost, and the sender repeats it.
                let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(8 << 20);
                let tick = Some(Duration::from_millis(20));
                socket.set_read_timeout(tick).unwrap();
                Arc::new(socket)
            });
            far.connect(receiver).unwrap();
            let entrance = near.local_addr().unwrap();
            let arrivals = Arc::new(Mutex::new(Vec::new()));
            let stopped = Arc::new(AtomicBool::new(false));
            let sender = Arc::new(OnceLock::new());
            let (answers, due) = mpsc::channel::<(Instant, Vec<u8>)>();
            let forth = {
                let (near, far) = (Arc::clone(&near), Arc::clone(&far));
                let (arrivals, sender) = (Arc::clone(&arrivals), Arc::clone(&sender));
                let stopped = Arc::clone(&stopped);
                move || {
                    let mut buffer = vec![0; 65536];
                    while !stopped.load(Ordering::Relaxed) {
                        if let Ok((length, address)) = near.recv_from(&mut buffer) {
                            let _ = sender.set(address);
                            arrivals.lock().unwrap().push((Instant::now(), length));
                            let _ = far.send(&buffer[..length]);
                        }
                    }
                }
            };
            let hold = {
                let stopped = Arc::clone(&stopped);
                move || {
                    let mut buffer = vec![0; 65536];
                    while !stopped.load(Ordering::Relaxed) {
                        if let Ok(length) = far.recv(&mut buffer) {
                            let answer = (Instant::now() + delay, buffer[..length].to_vec());
                            let _ = answers.send(answer);
                        }
                    }
                }
            };
            let back = move || {
                for (at, answer) in due {
                    thread::sleep(at.saturating_duration_since(Instant::now()));
                    if let Some(sender) = sender.get() {
                        let _ = near.send_to(&answer, sender);
                    }
                }
            };
            Self {
                entrance,
                arrivals,
                stopped,
                threads: vec![
                    thread::spawn(forth),
                    thread::spawn(hold),
                    thread::spawn(back),
                ],
            }
        }

        /// The bytes of the sender that came after `start`.
        pub(super) fn since(&self, start: Instant) -> usize {
            let arrivals = self.arrivals.lock().unwrap();
            let late = arrivals.iter().filter(|&&(at, _)| at > start);
            late.map(|&(_, length)| length).sum()
        }

        /// All bytes of the sender, and the most of them that came within `DELAY`.
        pub(super) fn finish(mut self) -> (usize, usize) {
            self.stopped.store(true, Ordering::Relaxed);
            for thread in self.threads.drain(..) {
                thread.join().unwrap();
            }
            let arrivals = self.arrivals.lock().unwrap();
            let (mut oldest, mut within, mut most) = (0, 0, 0);
            for &(at, length) in arrivals.iter() {
                within += length;
                while at - arrivals[oldest].0 >= DELAY {
                    within -= arrivals[oldest].1;
                    oldest += 1;
                }
                most = most.max(within);
            }
            (arrivals.iter().map(|&(_, length)| length).sum(), most)
        }
    }

    /// Sends 16 MiB over QUIC to a receiver that has all of it but 4 MiB in the middle.
    fn send_changed_chunks(
        sender: &Path,
        receiver: &Path,
        identities: &Identities,
        root: &Path,
    ) -> Value {
        const CHANGED: std::ops::Range<usize> = 4 << 20..8 << 20;
        let old = pattern(16 << 20, 17);
        let mut new = old.clone();
        new[CHANGED].copy_from_slice(&pattern(CHANGED.len(), 31));
        let source = root.join("source/payload.bin");
        write(&source, &new);
        let inbox = root.join("inbox");
        write(&inbox.join("payload.bin"), &old);

        let options = ["--quic-delta-chunks", "--rq-auth-key-hex", TRANSFER_KEY];
        let mut receiving = Peer::start(
            "receiver of changed chunks",
            Command::new(receiver)
                .arg("recv")
                .arg(&inbox)
                .args(["--listen", "127.0.0.1:0", "--transport", "quic", "--once"])
                .arg("--server-cert")
                .arg(identities.root.join("server.pem"))
                .arg("--server-key")
                .arg(identities.root.join("server.key"))
                .args(options),
        );
        let address = receiving.wait("listen address", |line| {
            let rest = line.strip_prefix("atp: quic listening on ")?;
            rest.split_once(", dest ")?.0.parse().ok()
        });
        let recorder = Recorder::start(address, DELAY);
        let mut sending = Peer::start(
            "sender of changed chunks",
            Command::new(sender)
                .arg("send")
                .arg(&source)
                .arg(recorder.entrance.to_string())
                .args(["--transport", "quic", "--server-name", "localhost", "--ca"])
                .arg(identities.root.join("ca.pem"))
                .args(options),
        );
        let sent = sending.event("atp_send");
        sending.finish();
        let received = receiving.event("atp_receive");
        receiving.finish();
        let (bytes, most) = recorder.finish();
        for report in [&sent, &received] {
            assert_eq!(report["committed"], true, "{report}");
        }
        // The whole inbox is compared, so a staging directory left behind fails too.
        let expected = BTreeMap::from([(PathBuf::from("payload.bin"), sha256(&new))]);
        assert_eq!(digests(&inbox), expected);
        assert!(
            (CHANGED.len()..CHANGED.len() * 3 / 2).contains(&bytes),
            "{bytes} bytes for {} that changed",
            CHANGED.len()
        );
        let limiter = &sent["limiter"];
        json!({
            "transfer_id": sent["transfer_id"], "sha256": sha256(&new), "changed": CHANGED.len(),
            "bytes_of_the_sender": bytes, "most_within_100_ms": most,
            "peak_not_acknowledged": limiter["peak_stream_unacked_bytes"],
            "peak_window": limiter["peak_stream_send_window_bytes"],
            "lost_packets": limiter["lost_packets"],
        })
    }

    #[test]
    fn e2e_atpfile_15_changed_chunks_keep_to_the_window_of_the_receiver() {
        const TO_THE_RELEASE: &str = "changed chunks to a receiver of 0.7.0";
        const FROM_THE_RELEASE: &str = "changed chunks from a sender of 0.7.0";
        let this = documented_atp();
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        let identities = Identities::write_below(root);

        let started = Instant::now();
        let observed = send_changed_chunks(this, this, &identities, &root.join("this"));
        // This receiver grants 2 MiB.
        let most = observed["most_within_100_ms"].as_u64().unwrap();
        assert!(most > 3 << 19, "{observed}");
        SCENARIO.row(
            "changed chunks to a receiver of this tree",
            &observed,
            started,
        );

        let released = match released_atp() {
            Ok(released) => released,
            Err(reason) => {
                for step in [TO_THE_RELEASE, FROM_THE_RELEASE] {
                    SCENARIO.not_run(step, reason, RELEASE_BUILD);
                }
                return;
            }
        };
        let started = Instant::now();
        let observed = send_changed_chunks(this, released, &identities, &root.join("to"));
        // Release 0.7.0 grants 256 KiB. The rest is for headers and repeated packets.
        let most = observed["most_within_100_ms"].as_u64().unwrap();
        assert!(most <= 300 << 10, "{observed}");
        SCENARIO.row(TO_THE_RELEASE, &observed, started);

        let started = Instant::now();
        let observed = send_changed_chunks(released, this, &identities, &root.join("from"));
        SCENARIO.row(FROM_THE_RELEASE, &observed, started);
    }

    /// The control connection of a donor that sends its symbols over it.
    struct Carrier {
        entrance: SocketAddr,
        /// Says that the symbols have passed. From then on nothing passes.
        passed: Receiver<()>,
        /// Ends the connection.
        cut: mpsc::Sender<()>,
    }

    impl Carrier {
        fn start(receiver: SocketAddr, symbols: usize) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let entrance = listener.local_addr().unwrap();
            let (has_passed, passed) = mpsc::channel();
            let (cut, is_cut) = mpsc::channel();
            thread::spawn(move || {
                let (mut donor, _) = listener.accept().unwrap();
                let mut receiver = TcpStream::connect(receiver).unwrap();
                let mut answers = (receiver.try_clone().unwrap(), donor.try_clone().unwrap());
                thread::spawn(move || std::io::copy(&mut answers.0, &mut answers.1));
                let (mut codec, mut left) = (AtpFrameCodec::new(), symbols);
                let (mut waiting, mut undecoded) = (Vec::new(), BytesMut::new());
                let mut buffer = [0; 16384];
                while left > 0 {
                    let length = donor.read(&mut buffer).unwrap();
                    assert!(length > 0, "the donor left before {left} more symbols");
                    waiting.extend_from_slice(&buffer[..length]);
                    undecoded.extend_from_slice(&buffer[..length]);
                    while left > 0
                        && let Some(frame) = codec.decode(&mut undecoded).unwrap()
                    {
                        let whole = waiting.len() - undecoded.len();
                        receiver.write_all(&waiting[..whole]).unwrap();
                        waiting.drain(..whole);
                        let kind = frame.frame_type();
                        assert_ne!(kind, FrameType::ObjectComplete, "{left} symbols too early");
                        left -= usize::from(kind == FrameType::ObjectData);
                    }
                }
                has_passed.send(()).unwrap();
                let _ = is_cut.recv();
                for stream in [donor, receiver] {
                    let _ = stream.shutdown(Shutdown::Both);
                }
            });
            Self {
                entrance,
                passed,
                cut,
            }
        }
    }

    #[test]
    fn e2e_atpfile_15_two_donors_finish_what_a_killed_one_left() {
        const SYMBOLS: usize = 200;
        const SYMBOL_BYTES: usize = 1400;
        let started = Instant::now();
        let atp = documented_atp();
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        let source = root.join("source/object.bin");
        let payload = pattern(4 << 20, 29);
        write(&source, &payload);
        let inbox = root.join("inbox");
        let key = ["--rq-auth-key-hex", TRANSFER_KEY];

        let mut receiver = Peer::start(
            "bonded receiver",
            Command::new(atp)
                .arg("bond-recv")
                .args([&inbox, &source])
                .args(["--listen", "127.0.0.1:0", "--expect-donors", "3"])
                .args(key),
        );
        let address = receiver.wait("listen address", |line| {
            let rest = line.strip_prefix("atp: bonded control listening on ")?;
            rest.split_once(" (udp on ")?.0.parse().ok()
        });
        let donor = |name, to: SocketAddr, options: &[&str]| {
            Peer::start(
                name,
                Command::new(atp)
                    .arg("bond-donate")
                    .arg(&source)
                    .args(["--to", &to.to_string()])
                    .args(key)
                    .args(options),
            )
        };
        // At this rate its third of the file takes the donor more than a second.
        let carrier = Carrier::start(address, SYMBOLS);
        let slowly = ["--symbols-over-control", "--bwlimit", "1048576"];
        let mut killed = donor("donor that is killed", carrier.entrance, &slowly);
        let others = ["second donor", "third donor"].map(|name| donor(name, address, &[]));
        if carrier.passed.recv_timeout(STEP_LIMIT).is_err() {
            killed.seen.extend(killed.lines.try_iter());
            panic!("{SYMBOLS} symbols have not passed: {:#?}", killed.seen);
        }
        assert!(killed.is_running(), "{:#?}", killed.seen);
        killed.child.kill().unwrap();
        killed.child.wait().unwrap();
        carrier.cut.send(()).unwrap();

        let (mut first, mut later) = (0, 0);
        for mut donor in others {
            let report = donor.event("atp_bond_donate");
            donor.finish();
            assert_eq!(report["committed"], true, "{report}");
            assert_eq!(report["donor_count"], 3, "{report}");
            let round0 = report["round0_symbols_sent"].as_u64().unwrap();
            first += round0;
            later += report["symbols_sent"].as_u64().unwrap() - round0;
        }
        let report = receiver.event("atp_bond_receive");
        receiver.finish();
        assert_eq!(report["committed"], true, "{report}");
        assert_eq!(report["enrolled_donors"], 3, "{report}");
        let expected = BTreeMap::from([(PathBuf::from("object.bin"), sha256(&payload))]);
        assert_eq!(digests(&inbox), expected);
        let observed = json!({
            "bytes": payload.len(), "sha256": sha256(&payload),
            "symbols_of_the_killed_donor": SYMBOLS,
            "first_symbols_of_the_others": first, "later_symbols_of_the_others": later,
            "feedback_rounds": report["feedback_rounds"],
            "reallocated_repair_windows": report["reallocated_repair_windows"],
            "donor_ingress": report["donor_ingress"],
        });
        // Without the later ones the file could not be put together.
        let needed = u64::try_from(payload.len().div_ceil(SYMBOL_BYTES) - SYMBOLS).unwrap();
        assert!(first < needed && later >= needed - first, "{observed}");
        let step = "three donors, one killed after a counted number of its symbols";
        SCENARIO.row(step, &observed, started);
    }
}

/// Senders that decide what a receiver deletes (asupersync-bi2462.284).
mod mirrors {
    use super::changed_chunks_and_donors::Recorder;
    use super::*;
    use std::collections::BTreeSet;
    use std::io::Write;
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::unix::fs::symlink;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const SCENARIO: Scenario = Scenario {
        id: "E2E-ATPFILE-11",
        bead: "asupersync-bi2462.284",
    };
    const TRANSPORTS: [&str; 3] = ["tcp", "quic", "rq"];
    /// The one large file of the source.
    const PAYLOAD: usize = 1 << 20;
    /// Enough for every handshake, and far too little for that file.
    const HANDSHAKE: usize = 32 << 10;
    /// What the destination has and the source does not: 5 of 20 entries.
    const EXTRAS: [&str; 5] = [
        "link",
        "many/old.bin",
        "stale.txt",
        "stray",
        "stray/deep.bin",
    ];

    /// Every file, link and directory below `root`, with what it holds.
    pub(super) fn contents(root: &Path) -> BTreeMap<String, String> {
        fn walk(root: &Path, directory: &Path, found: &mut BTreeMap<String, String>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
                let content = if kind.is_symlink() {
                    format!("-> {}", std::fs::read_link(&path).unwrap().display())
                } else if kind.is_dir() {
                    walk(root, &path, found);
                    "directory".to_owned()
                } else {
                    sha256(&std::fs::read(&path).unwrap())
                };
                let name = path.strip_prefix(root).unwrap().to_str().unwrap();
                found.insert(name.to_owned(), content);
            }
        }
        let mut found = BTreeMap::new();
        walk(root, root, &mut found);
        found
    }

    /// A source with 15 entries, and an inbox with an older copy of it that has `EXTRAS`.
    fn plant(root: &Path) -> (PathBuf, PathBuf) {
        let (source, inbox) = (root.join("source/tree"), root.join("inbox"));
        write(&source.join("large.bin"), &pattern(PAYLOAD, 17));
        write(&source.join("kept.txt"), b"in both");
        std::fs::create_dir(source.join("empty")).unwrap();
        for number in 0..11 {
            let name = format!("many/{number}");
            write(&source.join(&name), name.as_bytes());
        }
        plant_extras(&inbox);
        (source, inbox)
    }

    fn plant_extras(inbox: &Path) {
        let tree = inbox.join("tree");
        write(&tree.join("large.bin"), b"an older version");
        write(&tree.join("kept.txt"), b"in both");
        for name in ["many/old.bin", "stale.txt", "stray/deep.bin"] {
            write(&tree.join(name), name.as_bytes());
        }
        symlink("kept.txt", tree.join("link")).unwrap();
        // Beside the directory of the sender, which reaches only below it.
        write(&inbox.join("neighbour.txt"), b"of somebody else");
    }

    /// What `inbox` has to hold after the files of `source` have arrived.
    fn expected(source: &Path, inbox: &Path, with_extras: bool) -> BTreeMap<String, String> {
        let before = contents(inbox);
        let mut expected = BTreeMap::from([
            ("tree".to_owned(), "directory".to_owned()),
            ("neighbour.txt".to_owned(), sha256(b"of somebody else")),
        ]);
        for (name, content) in contents(source) {
            expected.insert(format!("tree/{name}"), content);
        }
        for name in EXTRAS.iter().filter(|_| with_extras) {
            let name = format!("tree/{name}");
            expected.insert(name.clone(), before[&name].clone());
        }
        expected
    }

    /// Passes the connection of one sender on to a receiver, and counts what the sender sends.
    pub(super) enum Relay {
        Datagrams(Recorder),
        Stream {
            entrance: SocketAddr,
            stopped: Arc<AtomicBool>,
            thread: thread::JoinHandle<usize>,
        },
    }

    impl Relay {
        pub(super) fn start(transport: &str, receiver: SocketAddr) -> Self {
            if transport == "quic" {
                return Self::Datagrams(Recorder::start(receiver, Duration::ZERO));
            }
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let entrance = listener.local_addr().unwrap();
            let stopped = Arc::new(AtomicBool::new(false));
            let told = Arc::clone(&stopped);
            let thread = thread::spawn(move || {
                let mut sender = loop {
                    match listener.accept() {
                        Ok((sender, _)) => break sender,
                        Err(_) if told.load(Ordering::Relaxed) => return 0,
                        Err(_) => thread::sleep(Duration::from_millis(5)),
                    }
                };
                sender.set_nonblocking(false).unwrap();
                let mut receiver = TcpStream::connect(receiver).unwrap();
                let mut answers = receiver.try_clone().unwrap();
                let mut back = sender.try_clone().unwrap();
                let answers = thread::spawn(move || {
                    let _ = std::io::copy(&mut answers, &mut back);
                    let _ = back.shutdown(Shutdown::Write);
                });
                let (mut sent, mut buffer) = (0, [0; 16384]);
                while let Ok(length @ 1..) = sender.read(&mut buffer) {
                    sent += length;
                    if receiver.write_all(&buffer[..length]).is_err() {
                        break;
                    }
                }
                let _ = receiver.shutdown(Shutdown::Write);
                answers.join().unwrap();
                sent
            });
            Self::Stream {
                entrance,
                stopped,
                thread,
            }
        }

        pub(super) fn entrance(&self) -> SocketAddr {
            match self {
                Self::Datagrams(recorder) => recorder.entrance,
                Self::Stream { entrance, .. } => *entrance,
            }
        }

        pub(super) fn finish(self) -> usize {
            match self {
                Self::Datagrams(recorder) => recorder.finish().0,
                Self::Stream {
                    stopped, thread, ..
                } => {
                    stopped.store(true, Ordering::Relaxed);
                    thread.join().unwrap()
                }
            }
        }
    }

    pub(super) struct Pair<'a> {
        pub(super) transport: &'static str,
        pub(super) sender: &'a Path,
        pub(super) receiver: &'a Path,
        pub(super) identities: &'a Identities,
    }

    impl Pair<'_> {
        /// A receiver for one transfer.
        pub(super) fn receive(&self, inbox: &Path, options: &[&str]) -> (Peer, SocketAddr) {
            self.listen(inbox, &["--listen", "127.0.0.1:0", "--once"], options)
        }

        pub(super) fn listen(
            &self,
            inbox: &Path,
            place: &[&str],
            options: &[&str],
        ) -> (Peer, SocketAddr) {
            let mut command = Command::new(self.receiver);
            command
                .arg("recv")
                .arg(inbox)
                .args(place)
                .args(["--transport", self.transport])
                .args(options);
            if self.transport == "quic" {
                let identity = self.identities.root.join("server");
                command.arg("--server-cert");
                command.arg(identity.with_extension("pem"));
                command.arg("--server-key");
                command.arg(identity.with_extension("key"));
            }
            if self.transport != "tcp" {
                command.args(["--rq-auth-key-hex", TRANSFER_KEY]);
            }
            let mut receiver = Peer::start("receiver", &mut command);
            let address = receiver.wait("listen address", |line| {
                let (_, rest) = line.split_once(" listening on ")?;
                rest.split([',', ' ']).next()?.parse().ok()
            });
            (receiver, address)
        }

        /// `wrapper` is the command that starts the program, if the test does not do it itself.
        pub(super) fn send(
            &self,
            wrapper: &[&str],
            source: &Path,
            to: SocketAddr,
            options: &[&str],
        ) -> Peer {
            let mut words: Vec<&std::ffi::OsStr> = wrapper.iter().map(AsRef::as_ref).collect();
            words.push(self.sender.as_os_str());
            let mut command = Command::new(words[0]);
            command
                .args(&words[1..])
                .arg("send")
                .arg(source)
                .arg(to.to_string())
                .args(["--transport", self.transport])
                .args(options);
            if self.transport == "quic" {
                command.args(["--server-name", "localhost", "--ca"]);
                command.arg(self.identities.root.join("ca.pem"));
            }
            if self.transport != "tcp" {
                command.args(["--rq-auth-key-hex", TRANSFER_KEY]);
            }
            Peer::start("sender", &mut command)
        }

        /// A transfer whose files arrive. The report of the sender, and what its command said if
        /// it failed nevertheless.
        fn arrives(
            &self,
            source: &Path,
            inbox: &Path,
            receive: &[&str],
            send: &[&str],
        ) -> (Value, Option<String>) {
            let (mut receiver, address) = self.receive(inbox, receive);
            let mut sender = self.send(&[], source, address, send);
            let sent = sender.event("atp_send");
            let failed = if sent["error"].is_string() {
                Some(sender.fail())
            } else {
                sender.finish();
                None
            };
            let received = receiver.event("atp_receive");
            receiver.finish();
            for report in [&sent, &received] {
                assert_eq!(report["transport"], self.transport, "{report}");
                assert_eq!(report["committed"], true, "{report}");
            }
            assert_eq!(sent["mirror"], received["mirror"], "told by both");
            (sent, failed)
        }

        /// A transfer that has to fail and to leave `inbox` as it is.
        fn fails(
            &self,
            wrapper: &[&str],
            source: &Path,
            inbox: &Path,
            consent: &[&str],
        ) -> (String, usize) {
            let before = contents(inbox);
            let (mut receiver, address) = self.receive(inbox, consent);
            let relay = Relay::start(self.transport, address);
            let options = ["--mirror", "--delete"];
            let sender = self.send(wrapper, source, relay.entrance(), &options);
            let said = sender.fail();
            let bytes = relay.finish();
            if bytes == 0 {
                // Nobody has asked this receiver for anything.
                assert!(receiver.is_running(), "{:#?}", receiver.seen);
                drop(receiver);
            } else {
                receiver.fail();
            }
            assert_eq!(contents(inbox), before, "after: {said}");
            (said, bytes)
        }
    }

    fn listed(report: &Value) -> BTreeSet<&str> {
        let listed = report["mirror"]["listed"].as_array().unwrap();
        listed
            .iter()
            .map(|entry| entry["path"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn e2e_atpfile_11_exactly_the_listed_files_go() {
        let atp = documented_atp();
        for transport in TRANSPORTS {
            let scratch = tempfile::tempdir().unwrap();
            let identities = Identities::write_below(scratch.path());
            let (source, inbox) = plant(scratch.path());
            let pair = Pair {
                transport,
                sender: atp,
                receiver: atp,
                identities: &identities,
            };

            let started = Instant::now();
            let kept = expected(&source, &inbox, true);
            let consent = ["--allow-mirror"];
            let (preview, failed) = pair.arrives(&source, &inbox, &consent, &["--mirror"]);
            assert_eq!(failed, None);
            let mirror = &preview["mirror"];
            assert_eq!(mirror["dry_run"], true, "{mirror}");
            assert_eq!(mirror["dest_entries"], 20, "{mirror}");
            assert_eq!(mirror["planned"], 5, "{mirror}");
            assert_eq!(mirror["deleted"], 0, "{mirror}");
            assert_eq!(listed(&preview), BTreeSet::from(EXTRAS));
            assert_eq!(contents(&inbox), kept);
            SCENARIO.row(&format!("{transport}: the preview"), mirror, started);

            // 5 of 20 entries are more than 10 %.
            let started = Instant::now();
            let options = ["--mirror", "--delete"];
            let (refused, failed) = pair.arrives(&source, &inbox, &["--allow-mirror=10"], &options);
            let failed = failed.expect("a deletion over the limit fails the command");
            assert!(failed.contains("limit of 10 %"), "{failed}");
            let mirror = &refused["mirror"];
            assert_eq!(mirror["dry_run"], false, "{mirror}");
            assert_eq!(mirror["deleted"], 0, "{mirror}");
            assert_eq!(contents(&inbox), kept);
            let step = format!("{transport}: a deletion over the limit of the receiver");
            SCENARIO.row(&step, mirror, started);

            let started = Instant::now();
            let without = expected(&source, &inbox, false);
            let (deleted, failed) = pair.arrives(&source, &inbox, &consent, &options);
            assert_eq!(failed, None);
            let mirror = &deleted["mirror"];
            assert_eq!(mirror["deleted"], 5, "{mirror}");
            assert_eq!(mirror["listed"], preview["mirror"]["listed"]);
            assert_eq!(contents(&inbox), without);
            SCENARIO.row(&format!("{transport}: the deletion"), mirror, started);
        }
    }

    #[test]
    fn e2e_atpfile_11_without_consent_nothing_goes() {
        let atp = documented_atp();
        let released = released_atp();
        for transport in TRANSPORTS {
            let scratch = tempfile::tempdir().unwrap();
            let identities = Identities::write_below(scratch.path());
            let (source, inbox) = plant(scratch.path());
            let mut pair = Pair {
                transport,
                sender: atp,
                receiver: atp,
                identities: &identities,
            };

            let started = Instant::now();
            let (said, bytes) = pair.fails(&[], &source, &inbox, &[]);
            assert!(said.contains("--allow-mirror"), "{said}");
            assert!((1..HANDSHAKE).contains(&bytes), "{bytes} bytes: {said}");
            let step = format!("{transport}: a receiver that does not agree");
            let observed = json!({"bytes_wire": bytes, "bytes_file": PAYLOAD});
            SCENARIO.row(&step, &observed, started);

            let step = format!("{transport}: a receiver of 0.7.0");
            match released {
                Err(reason) => SCENARIO.not_run(&step, reason, RELEASE_BUILD),
                Ok(released) => {
                    let started = Instant::now();
                    pair.receiver = released;
                    let (said, bytes) = pair.fails(&[], &source, &inbox, &[]);
                    assert!(said.contains("its atp is too old"), "{said}");
                    assert!((1..HANDSHAKE).contains(&bytes), "{bytes} bytes: {said}");
                    let observed = json!({
                        "bytes_wire": bytes, "bytes_file": PAYLOAD, "peer_version": "0.7.0",
                    });
                    SCENARIO.row(&step, &observed, started);
                }
            }
        }
    }

    /// The command to start a program with, so that it cannot read `directory`. Root reads whatever
    /// the mode forbids, so there the program has to give up its capabilities first.
    fn without_privileges(directory: &Path) -> Option<&'static [&'static str]> {
        const NOTHING: &[&str] = &[];
        const DROP_ALL: &[&str] = &["setpriv", "--bounding-set=-all", "--inh-caps=-all"];
        [NOTHING, DROP_ALL].into_iter().find(|wrapper| {
            let words = [*wrapper, &["ls"]].concat();
            let list = |directory: &Path| {
                let mut command = Command::new(words[0]);
                command.args(&words[1..]).arg(directory).output()
            };
            // Without a `setpriv` that works, not even the directory above can be listed.
            let readable = |directory| list(directory).is_ok_and(|output| output.status.success());
            readable(directory.parent().unwrap()) && !readable(directory)
        })
    }

    #[test]
    fn e2e_atpfile_11_an_unreadable_source_deletes_nothing() {
        let atp = documented_atp();
        for transport in TRANSPORTS {
            let scratch = tempfile::tempdir().unwrap();
            let identities = Identities::write_below(scratch.path());
            let (source, inbox) = plant(scratch.path());
            let pair = Pair {
                transport,
                sender: atp,
                receiver: atp,
                identities: &identities,
            };
            let step = format!("{transport}: a source directory that cannot be read");
            let started = Instant::now();
            // Its files would look like files that the source has lost.
            let closed = source.join("many");
            let mode = |mode| std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&closed, mode(0o000)).unwrap();
            if let Some(wrapper) = without_privileges(&closed) {
                let (said, bytes) = pair.fails(wrapper, &source, &inbox, &["--allow-mirror"]);
                assert_eq!(bytes, 0, "{said}");
                let observed = json!({"bytes_wire": bytes, "wrapper": wrapper, "said": said});
                SCENARIO.row(&step, &observed, started);
            } else {
                let reason = "every directory here can be read, whatever its mode";
                SCENARIO.not_run(&step, reason, "a worker without root, or with setpriv");
            }
            std::fs::set_permissions(&closed, mode(0o700)).unwrap();
        }
    }

    /// The receiver is started by the sender. `ssh` is a stand-in that runs the command here.
    #[test]
    fn e2e_atpfile_11_a_receiver_started_over_ssh_agrees() {
        let atp = documented_atp();
        let scratch = tempfile::tempdir().unwrap();
        let (source, inbox) = plant(scratch.path());
        let ssh = scratch.path().join("bin/ssh");
        write(
            &ssh,
            b"#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done\nexec /bin/sh -c \"$3\"\n",
        );
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut path = vec![ssh.parent().unwrap().to_owned()];
        path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
        let path = std::env::join_paths(path).unwrap();
        let send = |remote_atp: &Path, options: &[&str]| {
            Peer::start(
                "sender over ssh",
                Command::new(atp)
                    .env("PATH", &path)
                    .args(["send", "--remote-shell", "posix", "--remote-atp"])
                    .arg(remote_atp)
                    .args(options)
                    .arg(&source)
                    .arg(format!("user@fixture:{}", inbox.display())),
            )
        };

        let step = "ssh: the program of the other side is 0.7.0";
        match released_atp() {
            Err(reason) => {
                SCENARIO.not_run(step, reason, RELEASE_BUILD);
            }
            Ok(released) => {
                let started = Instant::now();
                let before = contents(&inbox);
                let listen = ["--remote-listen", "127.0.0.1:0", "--data-host", "127.0.0.1"];
                let options = [&["--mirror", "--delete"][..], &listen].concat();
                let said = send(released, &options).fail();
                assert!(said.contains("exited before readiness"), "{said}");
                assert!(said.contains("--allow-mirror"), "{said}");
                assert_eq!(contents(&inbox), before);
                SCENARIO.row(step, &json!({"peer_version": "0.7.0"}), started);
            }
        }

        let kept = expected(&source, &inbox, true);
        let without = expected(&source, &inbox, false);
        let mut lists = Vec::new();
        for (step, options, after) in [
            ("ssh: the preview", &["--ssh-stdio", "--mirror"][..], kept),
            (
                "ssh: the deletion",
                &["--ssh-stdio", "--mirror", "--delete"],
                without,
            ),
        ] {
            let started = Instant::now();
            let mut sender = send(atp, options);
            let sent = sender.event("atp_send");
            sender.finish();
            assert_eq!(sent["path"], "ssh-stdio", "{sent}");
            assert_eq!(listed(&sent), BTreeSet::from(EXTRAS));
            assert_eq!(contents(&inbox), after);
            SCENARIO.row(step, &sent["mirror"], started);
            lists.push(sent["mirror"]["listed"].clone());
        }
        assert_eq!(lists[0], lists[1]);
    }
}

/// Transfers that are repeated, changed or interrupted (asupersync-bi2462.284). The table in the
/// README says the same of each transport.
mod repeats {
    use super::changed_chunks_and_donors::{DELAY, Recorder};
    use super::mirrors::{Pair, Relay, contents};
    use super::*;
    use std::net::UdpSocket;

    const AGAIN: Scenario = Scenario {
        id: "E2E-ATPFILE-09",
        bead: "asupersync-bi2462.284",
    };
    const INTERRUPTED: Scenario = Scenario {
        id: "E2E-ATPFILE-10",
        bead: "asupersync-bi2462.284",
    };

    /// Bytes that repeat nothing, so that only an older copy of them can stand in for them.
    fn noise(length: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        let mut bytes = Vec::with_capacity(length + 8);
        while bytes.len() < length {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut word = state;
            word = (word ^ (word >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            word = (word ^ (word >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            bytes.extend_from_slice(&(word ^ (word >> 31)).to_le_bytes());
        }
        bytes.truncate(length);
        bytes
    }

    /// What an inbox holds that has received `source` and nothing else.
    fn copy_of(source: &Path) -> BTreeMap<String, String> {
        let name = source.file_name().unwrap().to_str().unwrap();
        if source.is_file() {
            return BTreeMap::from([(name.to_owned(), sha256(&std::fs::read(source).unwrap()))]);
        }
        let mut copy = BTreeMap::from([(name.to_owned(), "directory".to_owned())]);
        for (below, content) in contents(source) {
            copy.insert(format!("{name}/{below}"), content);
        }
        copy
    }

    /// One digest of everything that `copy` lists.
    fn digest(copy: &BTreeMap<String, String>) -> String {
        sha256(json!(copy).to_string().as_bytes())
    }

    struct Transfer<'a> {
        pair: Pair<'a>,
        peer_version: &'static str,
        source: PathBuf,
        inbox: PathBuf,
        /// Of the files in `source`.
        size: usize,
    }

    impl Transfer<'_> {
        /// Sends the source with these options, and returns how many bytes the sender sent.
        fn run(&self, what: &str, options: &[&str]) -> usize {
            let started = Instant::now();
            let (mut receiver, address) = self.pair.receive(&self.inbox, &[]);
            let relay = Relay::start(self.pair.transport, address);
            let mut sender = self.pair.send(&[], &self.source, relay.entrance(), options);
            let sent = sender.event("atp_send");
            sender.finish();
            let received = receiver.event("atp_receive");
            receiver.finish();
            let bytes = relay.finish();
            for report in [&sent, &received] {
                assert_eq!(report["committed"], true, "{what}: {report}");
            }
            if self.pair.transport == "rq" {
                // Symbols would go past the relay.
                assert_eq!(sent["symbols_sent"], 0, "{what}: {sent}");
            }
            let copy = copy_of(&self.source);
            assert_eq!(contents(&self.inbox), copy, "{what}");
            let observed = json!({
                "transport": self.pair.transport, "peer_version": self.peer_version,
                "transfer_id": sent["transfer_id"], "digest": digest(&copy),
                "bytes_file": self.size, "bytes_wire": bytes, "payload_sent": sent["bytes_sent"],
            });
            let transport = self.pair.transport;
            let version = self.peer_version;
            AGAIN.row(
                &format!("{transport}, receiver {version}: {what}"),
                &observed,
                started,
            );
            bytes
        }
    }

    const NEW: &str = "a new file";
    const SAME: &str = "the same file again";
    const CHANGED: &str = "the file after one range of 1 % was overwritten";

    fn change_a_file(transport: &'static str) {
        const SIZE: usize = 64 << 20;
        let atp = documented_atp();
        let old = noise(SIZE, 9);
        let mut new = old.clone();
        new[SIZE / 5 * 2..][..SIZE / 100].copy_from_slice(&noise(SIZE / 100, 10));
        for (peer_version, receiver) in [("this tree", Ok(atp)), ("0.7.0", released_atp())] {
            let receiver = match receiver {
                Ok(receiver) => receiver,
                Err(reason) => {
                    for what in [NEW, SAME, CHANGED] {
                        let step = format!("{transport}, receiver {peer_version}: {what}");
                        AGAIN.not_run(&step, reason, RELEASE_BUILD);
                    }
                    continue;
                }
            };
            let scratch = tempfile::tempdir().unwrap();
            let identities = Identities::write_below(scratch.path());
            let transfer = Transfer {
                pair: Pair {
                    transport,
                    sender: atp,
                    receiver,
                    identities: &identities,
                },
                peer_version,
                source: scratch.path().join("source/payload.bin"),
                inbox: scratch.path().join("inbox"),
                size: SIZE,
            };
            write(&transfer.source, &old);
            // This also shows that the relay counts whatever is sent.
            let bytes = transfer.run(NEW, &[]);
            assert!(bytes >= SIZE, "{transport}: {bytes}");
            let same = transfer.run(SAME, &[]);
            write(&transfer.source, &new);
            let changed = transfer.run(CHANGED, &[]);
            if peer_version == "0.7.0" {
                // It may take everything. That it ends without an error is what counts.
                continue;
            }
            assert!(same < SIZE / 50, "{transport}: {same}");
            assert!(
                (SIZE / 100..SIZE / 10).contains(&changed),
                "{transport}: {changed}"
            );
            let bytes = transfer.run("everything with --delta off", &["--delta", "off"]);
            assert!(bytes >= SIZE, "{transport}: {bytes}");
        }
    }

    #[test]
    fn e2e_atpfile_09_a_changed_file_costs_what_changed_over_tcp() {
        change_a_file("tcp");
    }

    #[test]
    fn e2e_atpfile_09_a_changed_file_costs_what_changed_over_quic() {
        change_a_file("quic");
    }

    #[test]
    fn e2e_atpfile_09_a_changed_file_costs_what_changed_over_rq() {
        change_a_file("rq");
    }

    fn change_a_directory(transport: &'static str) {
        const EACH: usize = 256 << 10;
        const SIZE: usize = 32 * EACH;
        let atp = documented_atp();
        let scratch = tempfile::tempdir().unwrap();
        let identities = Identities::write_below(scratch.path());
        let transfer = Transfer {
            pair: Pair {
                transport,
                sender: atp,
                receiver: atp,
                identities: &identities,
            },
            peer_version: "this tree",
            source: scratch.path().join("source/tree"),
            inbox: scratch.path().join("inbox"),
            size: SIZE,
        };
        let file = |number: u64| transfer.source.join(format!("{}/{number}", number % 4));
        for number in 0..32 {
            write(&file(number), &noise(EACH, number));
        }
        let bytes = transfer.run("a new directory", &[]);
        assert!(bytes >= SIZE, "{transport}: {bytes}");
        let bytes = transfer.run("the same directory again", &[]);
        assert!(bytes < SIZE / 50, "{transport}: {bytes}");
        write(&file(17), &noise(EACH, 1017));
        let bytes = transfer.run("the directory after one of 32 files changed", &[]);
        if transport == "rq" {
            assert!(bytes >= SIZE, "{transport}: {bytes}");
        } else {
            assert!((EACH..SIZE / 10).contains(&bytes), "{transport}: {bytes}");
        }
    }

    #[test]
    fn e2e_atpfile_09_a_directory_costs_what_changed_over_tcp() {
        change_a_directory("tcp");
    }

    #[test]
    fn e2e_atpfile_09_a_directory_costs_what_changed_over_quic() {
        change_a_directory("quic");
    }

    #[test]
    fn e2e_atpfile_09_a_directory_costs_what_changed_over_rq() {
        change_a_directory("rq");
    }

    /// Enough that half of it takes the recorder's delay several times.
    const PART: usize = 16 << 20;

    /// The size of each file, if the source is a directory.
    const ENTRY: usize = 1 << 20;

    /// What a repeated command sent.
    #[derive(Debug)]
    struct Again {
        /// The part of the source that the receiver asked for.
        source: usize,
        /// All bytes on the wire, with those that were sent more than once.
        wire: usize,
    }

    /// A transfer over QUIC with `--resume` on both sides, that is interrupted.
    struct Interrupted<'a> {
        pair: Pair<'a>,
        source: PathBuf,
        inbox: PathBuf,
        /// The receiver saves the source in chunks of this size, one after the other.
        chunk: usize,
    }

    impl<'a> Interrupted<'a> {
        fn plant(root: &Path, identities: &'a Identities, directory: bool) -> Self {
            let source = root.join("source/payload");
            let bytes = noise(PART, 21);
            if directory {
                for (number, bytes) in bytes.chunks(ENTRY).enumerate() {
                    write(&source.join(format!("{number:02}")), bytes);
                }
            } else {
                write(&source, &bytes);
            }
            let atp = documented_atp();
            Self {
                pair: Pair {
                    transport: "quic",
                    sender: atp,
                    receiver: atp,
                    identities,
                },
                source,
                inbox: root.join("inbox"),
                // Of a directory it saves whole files.
                chunk: if directory { ENTRY } else { 256 << 10 },
            }
        }

        fn receive(&self) -> (Peer, SocketAddr) {
            self.pair.receive(&self.inbox, &["--resume"])
        }

        fn send(&self, to: SocketAddr) -> (Peer, Recorder) {
            let recorder = Recorder::start(to, DELAY);
            let sender = self
                .pair
                .send(&[], &self.source, recorder.entrance, &["--resume"]);
            (sender, recorder)
        }

        /// How much of the source the receiver has in the file from which it goes on. The last
        /// chunk of it may still lack its entry in the journal, and then it does not count.
        fn saved(&self) -> usize {
            let Ok(entries) = std::fs::read_dir(&self.inbox) else {
                return 0;
            };
            entries
                .map(|entry| entry.unwrap())
                .filter(|entry| {
                    let name = entry.file_name();
                    name.to_string_lossy().starts_with(".atp-quic-resume-")
                })
                .filter_map(|entry| std::fs::metadata(entry.path().join("payload")).ok())
                .map(|payload| usize::try_from(payload.len()).unwrap())
                .sum()
        }

        /// A sender when the receiver has saved half of the source. How much has left the sender
        /// says little: with a slow disk it sends some of it more than once.
        fn half_way(&self, to: SocketAddr) -> (Peer, Recorder) {
            let (mut sender, recorder) = self.send(to);
            let started = Instant::now();
            while self.saved() < PART / 2 {
                let running = started.elapsed() < STEP_LIMIT && sender.is_running();
                if !running {
                    sender.seen.extend(sender.lines.try_iter());
                    panic!("{} bytes: {:#?}", self.saved(), sender.seen);
                }
                thread::sleep(Duration::from_millis(2));
            }
            assert!(sender.is_running(), "the transfer is over");
            (sender, recorder)
        }

        /// The same command again. Afterwards the inbox has the source, and of each receiver that
        /// was killed the directory where it put the files together.
        fn completes(&self, receiver: &mut Peer, to: SocketAddr, killed: usize) -> Again {
            let (mut sender, recorder) = self.send(to);
            let sent = sender.event("atp_send");
            sender.finish();
            let received = receiver.event("atp_receive");
            for report in [&sent, &received] {
                assert_eq!(report["committed"], true, "{report}");
            }
            let (left, arrived): (BTreeMap<_, _>, BTreeMap<_, _>) = contents(&self.inbox)
                .into_iter()
                .partition(|(name, _)| name.starts_with(".atp-quic-staging-"));
            let left = left.keys().filter(|name| !name.contains('/')).count();
            assert_eq!(left, killed);
            assert_eq!(arrived, copy_of(&self.source));
            Again {
                source: usize::try_from(sent["bytes_sent"].as_u64().unwrap()).unwrap(),
                wire: recorder.finish().0,
            }
        }

        /// What was under way when a process was killed is sent again, and what had been saved is
        /// not.
        fn assert_only_the_rest(&self, again: &Again, saved: usize) {
            let most = PART - saved + self.chunk;
            assert!(again.source <= most, "{again:?}, {saved} saved");
            // The report of the sender is not enough: the wire carries what it says, and not
            // everything.
            let wire = again.source..PART;
            assert!(wire.contains(&again.wire), "{again:?}, {saved} saved");
        }

        fn row(&self, step: &str, first: usize, saved: usize, again: &Again, started: Instant) {
            let observed = json!({
                "transport": "quic", "digest": digest(&copy_of(&self.source)),
                "bytes_file": PART, "bytes_wire_before": first, "bytes_saved": saved,
                "bytes_sent": again.source, "bytes_wire": again.wire,
            });
            INTERRUPTED.row(step, &observed, started);
        }
    }

    fn end(peer: &mut Peer) {
        peer.child.kill().unwrap();
        peer.child.wait().unwrap();
    }

    /// The receiver is a service, and only the command of the sender is repeated.
    fn kill_the_sender(what: &str, directory: bool) {
        let started = Instant::now();
        let scratch = tempfile::tempdir().unwrap();
        let identities = Identities::write_below(scratch.path());
        let transfer = Interrupted::plant(scratch.path(), &identities, directory);
        let free = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().to_string();
        drop(free);
        let (mut service, address) =
            transfer
                .pair
                .listen(&transfer.inbox, &["--listen", &port], &["--resume"]);
        let (mut sender, recorder) = transfer.half_way(address);
        // The receiver may still save what is on its way.
        let saved = transfer.saved();
        end(&mut sender);
        let first = recorder.finish().0;
        let again = transfer.completes(&mut service, address, 0);
        assert!(service.is_running(), "{:#?}", service.seen);
        transfer.assert_only_the_rest(&again, saved);
        assert!(first + again.source >= PART, "{first} and {again:?}");
        let step = format!("{what}: the sender is killed, and the service goes on");
        transfer.row(&step, first, saved, &again, started);
    }

    #[test]
    fn e2e_atpfile_10_a_killed_sender_goes_on_where_it_was() {
        kill_the_sender("a file", false);
    }

    #[test]
    fn e2e_atpfile_10_a_killed_sender_goes_on_where_it_was_with_a_directory() {
        kill_the_sender("a directory", true);
    }

    fn kill_the_receiver(what: &str, directory: bool) {
        let started = Instant::now();
        let scratch = tempfile::tempdir().unwrap();
        let identities = Identities::write_below(scratch.path());
        let transfer = Interrupted::plant(scratch.path(), &identities, directory);
        let (mut receiver, address) = transfer.receive();
        let (sender, recorder) = transfer.half_way(address);
        end(&mut receiver);
        let killed = Instant::now();
        let saved = transfer.saved();
        // The sender finds out by itself, and not only after minutes.
        sender.fail();
        let to_nobody = recorder.since(killed);
        let first = recorder.finish().0;
        // Until then it asks whether somebody is there, and does not repeat the window without
        // end (br-asupersync-bi2462.319). Before the kill it may have had to: an answer that
        // waits for a slow disk looks like a lost one.
        assert!(to_nobody < PART, "{to_nobody} of {first} bytes to nobody");
        let observed = json!({"transport": "quic", "bytes_to_nobody": to_nobody});
        INTERRUPTED.row(
            &format!("{what}: the sender without a receiver"),
            &observed,
            started,
        );
        let (mut receiver, address) = transfer.receive();
        let again = transfer.completes(&mut receiver, address, 1);
        receiver.finish();
        transfer.assert_only_the_rest(&again, saved);
        // Nobody saved anything between the two receivers.
        assert!(again.source >= PART - saved, "{again:?}, {saved} saved");
        let step = format!("{what}: the receiver is killed");
        transfer.row(&step, first, saved, &again, started);
    }

    #[test]
    fn e2e_atpfile_10_a_killed_receiver_goes_on_where_it_was() {
        kill_the_receiver("a file", false);
    }

    #[test]
    fn e2e_atpfile_10_a_killed_receiver_goes_on_where_it_was_with_a_directory() {
        kill_the_receiver("a directory", true);
    }

    /// Over SSH each attempt has a receiver of its own, and the one before may still wait.
    #[test]
    fn e2e_atpfile_10_a_new_receiver_takes_over_from_one_that_still_waits() {
        let started = Instant::now();
        let scratch = tempfile::tempdir().unwrap();
        let identities = Identities::write_below(scratch.path());
        let transfer = Interrupted::plant(scratch.path(), &identities, false);
        let (mut abandoned, address) = transfer.receive();
        let (mut sender, recorder) = transfer.half_way(address);
        let saved = transfer.saved();
        end(&mut sender);
        let first = recorder.finish().0;
        let (mut receiver, address) = transfer.receive();
        assert!(abandoned.is_running(), "{:#?}", abandoned.seen);
        let again = transfer.completes(&mut receiver, address, 0);
        receiver.finish();
        abandoned.fail();
        transfer.assert_only_the_rest(&again, saved);
        assert!(first + again.source >= PART, "{first} and {again:?}");
        let step = "a file: the sender is killed, and its receiver still waits";
        transfer.row(step, first, saved, &again, started);
    }

    /// The control: it is the saved state that saves the bytes.
    #[test]
    fn e2e_atpfile_10_without_the_saved_state_everything_is_sent() {
        let started = Instant::now();
        let scratch = tempfile::tempdir().unwrap();
        let identities = Identities::write_below(scratch.path());
        let transfer = Interrupted::plant(scratch.path(), &identities, false);
        let (mut receiver, address) = transfer.receive();
        let (mut sender, recorder) = transfer.half_way(address);
        end(&mut receiver);
        end(&mut sender);
        let first = recorder.finish().0;
        let saved = transfer.saved();
        // Outside of the inbox nobody looks for it.
        let entries: Vec<PathBuf> = std::fs::read_dir(&transfer.inbox)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        let state = |path: &&PathBuf| path.to_string_lossy().contains("/.atp-quic-resume-");
        assert_eq!(entries.iter().filter(state).count(), 1, "{entries:?}");
        for (number, entry) in entries.iter().enumerate() {
            let away = scratch.path().join(format!("away-{number}"));
            std::fs::rename(entry, away).unwrap();
        }
        let (mut receiver, address) = transfer.receive();
        let again = transfer.completes(&mut receiver, address, 0);
        receiver.finish();
        assert_eq!(again.source, PART, "{again:?}");
        assert!(again.wire >= PART, "{again:?}");
        let step = "a file: the receiver is killed, and its saved state is gone";
        transfer.row(step, first, saved, &again, started);
    }
}

/// Directories with more files than a process may have open
/// (asupersync-atp-dataplane-redesign-317hxr.26).
mod many_files {
    use super::mirrors::{Pair, contents};
    use super::*;

    const SCENARIO: Scenario = Scenario {
        id: "E2E-ATPFILE-16",
        bead: "asupersync-atp-dataplane-redesign-317hxr.26",
    };
    /// Of each of the two programs.
    const DESCRIPTORS: usize = 256;

    /// `atp` with a limit that it cannot raise. It raises only the soft one, and `ulimit` sets
    /// both.
    fn limited(atp: &Path, root: &Path) -> PathBuf {
        let program = root.join("limited-atp");
        let script = format!(
            "#!/bin/sh\nulimit -n {DESCRIPTORS} && exec '{}' \"$@\"",
            atp.display()
        );
        // A child writes the file: a program that this process still has open for writing, in
        // itself or in a child of another test, cannot be started.
        let written = Command::new("/bin/sh")
            .args(["-c", "printf '%s\\n' \"$1\" > \"$0\" && chmod 700 \"$0\""])
            .arg(&program)
            .arg(script)
            .status()
            .unwrap();
        assert!(written.success(), "{written}");
        program
    }

    /// The limit that the kernel holds against a program.
    #[cfg(target_os = "linux")]
    fn assert_limited(peer: &Peer) {
        let limits = std::fs::read_to_string(format!("/proc/{}/limits", peer.child.id())).unwrap();
        let line = limits
            .lines()
            .find_map(|line| line.strip_prefix("Max open files"))
            .unwrap();
        // The soft one and the hard one.
        let of_both: Vec<&str> = line.split_whitespace().take(2).collect();
        let limit = DESCRIPTORS.to_string();
        assert_eq!(of_both, [&limit, &limit], "{limits}");
    }

    #[cfg(not(target_os = "linux"))]
    fn assert_limited(_: &Peer) {}

    /// `files` small files, some of them empty, in directories of very different size.
    fn plant(source: &Path, files: usize) -> usize {
        let mut size = 0;
        for number in 0..files {
            let below = match number % 10 {
                0 => format!("{}/{}", number % 7, number % 61),
                1..=3 => format!("a/deep/{}/directory", number % 5),
                _ => "flat".to_owned(),
            };
            let bytes = pattern(number % 700, number + 1);
            size += bytes.len();
            write(&source.join(below).join(number.to_string()), &bytes);
        }
        size
    }

    fn arrive_over(transport: &'static str, trees: &[usize]) {
        let atp = documented_atp();
        for &files in trees {
            let scratch = tempfile::tempdir().unwrap();
            let identities = Identities::write_below(scratch.path());
            let atp = limited(atp, scratch.path());
            let pair = Pair {
                transport,
                sender: &atp,
                receiver: &atp,
                identities: &identities,
            };
            let source = scratch.path().join("source/tree");
            let inbox = scratch.path().join("inbox");
            let size = plant(&source, files);
            let started = Instant::now();
            let mut observed = arrive(&pair, &source, &inbox, assert_limited);
            observed["files"] = json!(files);
            observed["bytes"] = json!(size);
            observed["descriptors"] = json!(DESCRIPTORS);
            let step = format!("{transport}: {files} files, {DESCRIPTORS} open at most");
            SCENARIO.row(&step, &observed, started);
        }
    }

    /// One transfer that has to succeed. `look` sees the receiver while it waits.
    fn arrive(pair: &Pair, source: &Path, inbox: &Path, look: fn(&Peer)) -> Value {
        let started = Instant::now();
        let (mut receiver, address) = pair.receive(inbox, &[]);
        look(&receiver);
        let mut sender = pair.send(&[], source, address, &[]);
        let sent = sender.event("atp_send");
        sender.finish();
        let received = receiver.event("atp_receive");
        receiver.finish();
        for report in [&sent, &received] {
            assert_eq!(report["committed"], true, "{report}");
        }
        let took = started.elapsed();
        let arrived = contents(&inbox.join("tree"));
        assert!(arrived == contents(source), "not the same files");
        assert_eq!(std::fs::read_dir(inbox).unwrap().count(), 1);
        json!({
            "transport": pair.transport, "digest": sha256(json!(arrived).to_string().as_bytes()),
            "transfer_ms": u64::try_from(took.as_millis()).unwrap(),
        })
    }

    #[test]
    fn e2e_atpfile_16_more_files_than_descriptors_arrive_over_tcp() {
        arrive_over("tcp", &[2_000, 20_000]);
    }

    // The list of 5,000 files is longer than one frame of 1 MiB, which has room for about 4,000.
    // 20,000 files arrive as well, but a slow worker needs more than `STEP_LIMIT` for them. They
    // come in here with br-asupersync-bi2462.355.

    #[test]
    fn e2e_atpfile_16_more_files_than_descriptors_arrive_over_quic() {
        arrive_over("quic", &[2_000, 5_000]);
    }

    #[test]
    fn e2e_atpfile_16_more_files_than_descriptors_arrive_over_rq() {
        arrive_over("rq", &[2_000, 5_000]);
    }

    /// Lists of files that are too long for one frame (asupersync-bi2462.354).
    const LISTS: Scenario = Scenario {
        id: "E2E-ATPFILE-17",
        bead: "asupersync-bi2462.354",
    };

    /// A transfer that has to fail on both sides, and must not leave a file. What both said.
    fn refuse(pair: &Pair, source: &Path, inbox: &Path) -> [String; 2] {
        std::fs::create_dir_all(inbox).unwrap();
        let (receiver, address) = pair.receive(inbox, &[]);
        let sender = pair.send(&[], source, address, &[]);
        let said = [sender.fail(), receiver.fail()];
        assert_eq!(contents(inbox), BTreeMap::new(), "after: {said:#?}");
        said
    }

    /// Where a new program meets one of 0.7.0, which takes a list only in one frame.
    fn peers_of_0_7_0(transport: &'static str) {
        let atp = documented_atp();
        let scratch = tempfile::tempdir().unwrap();
        let identities = Identities::write_below(scratch.path());
        let steps = [
            "0.7.0 sends 2,000 files",
            "2,000 files for 0.7.0",
            "20,000 files for 0.7.0",
            "0.7.0 sends 2,000 files into a long path",
        ];
        let steps = steps.map(|step| format!("{transport}: {step}"));
        let released = match released_atp() {
            Ok(released) => released,
            Err(reason) => {
                for step in &steps {
                    LISTS.not_run(step, reason, RELEASE_BUILD);
                }
                return;
            }
        };
        let few = scratch.path().join("few/tree");
        let many = scratch.path().join("many/tree");
        plant(&few, 2_000);
        plant(&many, 20_000);
        let pair = |sender, receiver| Pair {
            transport,
            sender,
            receiver,
            identities: &identities,
        };
        let inbox = |number: usize| scratch.path().join(format!("inbox-{number}"));

        for (number, [from, to]) in [[released, atp], [atp, released]].into_iter().enumerate() {
            let started = Instant::now();
            let observed = arrive(&pair(from, to), &few, &inbox(number), |_| {});
            LISTS.row(&steps[number], &observed, started);
        }

        // Its sender knows this before it sends a file, and its receiver does not wait on.
        let started = Instant::now();
        let [sender, _] = refuse(&pair(atp, released), &many, &inbox(2));
        assert!(sender.contains("did not negotiate"), "{sender}");
        LISTS.row(&steps[2], &json!({"said": sender}), started);

        // The list of these files fits into one frame, and that of their new places does not.
        let started = Instant::now();
        let [_, receiver] = refuse(&pair(released, atp), &few, &long(&inbox(3)));
        assert!(receiver.contains("did not negotiate"), "{receiver}");
        LISTS.row(&steps[3], &json!({"said": receiver}), started);
    }

    /// A directory whose path has a thousand letters more.
    fn long(directory: &Path) -> PathBuf {
        (0..5).fold(directory.to_owned(), |path, _| path.join("d".repeat(200)))
    }

    /// Sends 2,000 files over every transport. `place` gets the directory to send and the inbox, and
    /// says below which one the files lie and where they go.
    fn send_2_000(step: &str, place: fn(&Path, &Path) -> [PathBuf; 2]) {
        let atp = documented_atp();
        for transport in ["tcp", "quic", "rq"] {
            let scratch = tempfile::tempdir().unwrap();
            let identities = Identities::write_below(scratch.path());
            let pair = Pair {
                transport,
                sender: atp,
                receiver: atp,
                identities: &identities,
            };
            let source = scratch.path().join("source/tree");
            let [files, inbox] = place(&source, &scratch.path().join("inbox"));
            plant(&files, 2_000);
            let started = Instant::now();
            let observed = arrive(&pair, &source, &inbox, |_| {});
            LISTS.row(&format!("{transport}: {step}"), &observed, started);
        }
    }

    #[test]
    fn e2e_atpfile_17_a_receipt_of_long_paths_arrives() {
        send_2_000("2,000 files into a long path", |source, inbox| {
            [source.to_owned(), long(inbox)]
        });
    }

    /// Names this long fill more than one frame in each message that lists the files: the first one
    /// of the sender, the one with which RQ ends its data, and the receipt.
    #[test]
    fn e2e_atpfile_17_lists_of_long_names_arrive() {
        send_2_000("2,000 files with long names", |source, inbox| {
            [long(source), inbox.to_owned()]
        });
    }

    #[test]
    fn e2e_atpfile_17_lists_with_a_peer_of_0_7_0_over_tcp() {
        peers_of_0_7_0("tcp");
    }

    #[test]
    fn e2e_atpfile_17_lists_with_a_peer_of_0_7_0_over_quic() {
        peers_of_0_7_0("quic");
    }

    #[test]
    fn e2e_atpfile_17_lists_with_a_peer_of_0_7_0_over_rq() {
        peers_of_0_7_0("rq");
    }
}
