//! ATP file transfer as a user meets it: the documented build, real processes,
//! loopback sockets, digests compared at the end.
//!
//! The binary under test is not the one Cargo built for this test. The build
//! command is read from AGENTS.md and executed, so a document that names a
//! build without QUIC turns this file red (br-asupersync-bi2462.173).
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
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

const STEP_LIMIT: Duration = Duration::from_secs(60);
const TRANSFER_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn row(step: &str, observed: &Value, started: Instant) {
    let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap();
    let row = json!({
        "schema_version": 1, "bead_id": "asupersync-bi2462.173",
        "scenario_id": "E2E-ATPFILE-01", "step": step, "commit": commit,
        "observed": observed, "duration_ms": duration_ms,
    });
    println!("E2E_ROW {row}");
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

    fn finish(mut self) {
        let deadline = Instant::now() + STEP_LIMIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                self.seen.extend(self.lines.iter());
                assert!(
                    status.success(),
                    "{}: {status}; output: {:#?}",
                    self.name,
                    self.seen
                );
                return;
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
    let atp = build_as_documented();
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    let identities = Identities::write_below(root);

    let started = Instant::now();
    let source = root.join("payload.bin");
    let payload = pattern(300_000, 17);
    write(&source, &payload);
    let inbox = root.join("file-inbox");
    send_over_quic(&atp, &identities, &source, &inbox);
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
    send_over_quic(&atp, &identities, &tree, &inbox);
    let expected: BTreeMap<_, _> = digests(&tree)
        .into_iter()
        .map(|(path, digest)| (Path::new("tree").join(path), digest))
        .collect();
    assert_eq!(expected.len(), 4);
    assert_eq!(digests(&inbox), expected);
    row("tree over quic", &json!({"files": expected}), started);

    let started = Instant::now();
    let payload = pattern(40_000, 7);
    let received = send_live(&atp, &identities, root, &payload);
    assert_eq!(received, sha256(&payload));
    row(
        "live serve and live send",
        &json!({"bytes": payload.len(), "sha256": received}),
        started,
    );
}
