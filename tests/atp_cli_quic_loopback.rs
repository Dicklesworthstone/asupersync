//! Binary-level loopback contract for `atp send/recv --transport quic`.
//!
//! This is the F1 gate for `asupersync-arq-quic-epic-b0k8qo.6.1`: the actual
//! standalone `atp` binary must drive the real ATP-over-QUIC transport rather
//! than only exposing the lower-level `transport_quic` API.

#![cfg(all(feature = "atp-cli", feature = "tls"))]
#![allow(missing_docs)]

#[cfg(feature = "atpd-daemon")]
use std::io::Write;
use std::io::{BufRead, BufReader, Read};
use std::net::SocketAddr;
#[cfg(feature = "atpd-daemon")]
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
#[cfg(feature = "atpd-daemon")]
use std::process::{ChildStderr, ChildStdout};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(any(windows, target_os = "linux"))]
use sha2::{Digest, Sha256};

const VALID_KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

#[cfg(unix)]
mod checkpoint_cli {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Fixture {
        root: PathBuf,
        source: PathBuf,
        spool: PathBuf,
        ca: PathBuf,
        payload: Vec<u8>,
    }

    fn fixture(label: &str) -> Fixture {
        let root = unique_tmp(label);
        let source = root.join("source/payload.bin");
        let spool = root.join("private-spool");
        let ca = root.join("tls/ca.pem");
        let payload: Vec<_> = (0u8..=250).cycle().take(32 * 1024 + 19).collect();
        write_file(&source, &payload);
        write_file(&ca, CA_CERT_PEM.as_bytes());
        std::fs::create_dir(&spool).unwrap();
        std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o700)).unwrap();
        Fixture { root, source, spool, ca, payload }
    }

    fn command(operation: &str, path: &Path, remote: SocketAddr, ca: &Path, timeout: u64) -> Command {
        let mut command = bound_command(operation, remote, ca, timeout);
        command.arg(path);
        command
    }

    fn bound_command(operation: &str, remote: SocketAddr, ca: &Path, timeout: u64) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_atp"));
        command.args(["checkpoint", operation]).args([
            "--remote", &remote.to_string(),
            "--server-name", "localhost",
            "--peer-id", "checkpoint-cli-test",
            "--ca", ca.to_str().unwrap(),
            "--max-bytes", "1048576",
            "--timeout-secs", &timeout.to_string(),
            "--workers", "1",
        ]);
        command.env_remove("ATP_RQ_AUTH_KEY_HEX");
        command
    }

    fn invoke(mut command: Command, label: &str, success: bool) -> serde_json::Value {
        let child = command.stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().unwrap_or_else(|error| panic!("spawn {label}: {error}"));
        let output = wait_with_timeout(child, label);
        let value = parse_cli_json(&output, label);
        assert_eq!(output.status.success(), success, "{label}: {value}; stderr: {}",
            String::from_utf8_lossy(&output.stderr));
        assert_eq!(value["ok"], success, "{label}: {value}");
        assert_eq!(value["schema"], "asupersync.atp.checkpoint.v1");
        value
    }

    fn prepare(fixture: &Fixture, remote: SocketAddr) -> PathBuf {
        let mut command = command("prepare", &fixture.source, remote, &fixture.ca, 10);
        command.arg("--spool-dir").arg(&fixture.spool);
        let prepared = invoke(command, "prepare checkpoint in a separate process", true);
        assert_eq!(prepared["checkpoint"]["state"], "prepared");
        assert_eq!(prepared["checkpoint"]["attempt"], 0);
        assert_eq!(prepared["checkpoint"]["source_bytes"], fixture.payload.len());
        assert_eq!(prepared["delivery_uncertain"], false);
        PathBuf::from(prepared["checkpoint"]["directory"].as_str().unwrap())
    }

    #[test]
    fn durable_checkpoint_accepts_finite_pipes_and_rejects_oversize_input() {
        use std::io::Write as _;

        let fixture = fixture("checkpoint_stdin");
        let remote = "127.0.0.1:1".parse().unwrap();
        // This subprocess has no source pathname or listening receiver.
        let run_pipe = |bytes: &[u8], name: &str| {
            let mut child = bound_command("prepare", remote, &fixture.ca, 10)
                .args(["--stdin", "--name", name, "--spool-dir"])
                .arg(&fixture.spool)
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
                .spawn().unwrap();
            let mut pipe = child.stdin.take().unwrap();
            let bytes = bytes.to_vec();
            let writer = std::thread::spawn(move || pipe.write_all(&bytes));
            let output = wait_with_timeout(child, "prepare piped checkpoint");
            let write = writer.join().unwrap();
            if output.status.success() { write.unwrap(); }
            output
        };
        for (name, bytes) in [("empty.bin", &[][..]), ("backup.bin", fixture.payload.as_slice())] {
            let output = run_pipe(bytes, name);
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            let report = parse_cli_json(&output, "prepared pipe");
            let directory = PathBuf::from(report["checkpoint"]["directory"].as_str().unwrap());
            let status = invoke(command("status", &directory, remote, &fixture.ca, 10), "reopen piped checkpoint", true);
            assert_eq!(status["checkpoint"], report["checkpoint"]);
            assert_eq!(status["checkpoint"]["source_bytes"], bytes.len());
            assert_eq!(std::fs::read(directory.join("payload").join(name)).unwrap(), bytes);
        }
        let before = std::fs::read_dir(&fixture.spool).unwrap().count();
        let output = run_pipe(&vec![1u8; 1048577], "too-large.bin");
        assert!(!output.status.success());
        assert_eq!(parse_cli_json(&output, "refused pipe")["ok"], false);
        assert_eq!(std::fs::read_dir(&fixture.spool).unwrap().count(), before);

        // Leave the writer open while waiting for the idle timeout and report.
        let mut child = bound_command("prepare", remote, &fixture.ca, 1)
            .args(["--stdin", "--name", "stalled.bin", "--spool-dir"]).arg(&fixture.spool)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().unwrap();
        let mut producer = child.stdin.take().unwrap();
        producer.write_all(b"partial source").unwrap();
        let output = wait_with_timeout(child, "idle producer that holds the pipe open");
        drop(producer);
        assert!(!output.status.success());
        let refused = parse_cli_json(&output, "idle pipe");
        assert_eq!(refused["error"]["code"], "source_timeout");
        assert!(refused.get("shutdown_error").is_none());
        assert_eq!(std::fs::read_dir(&fixture.spool).unwrap().count(), before);
    }

    #[test]
    fn durable_checkpoint_sends_retained_bytes_after_restart_and_reuses_receipt() {
        let fixture = fixture("checkpoint_delivery");
        let cert = fixture.root.join("tls/leaf.pem");
        let key = fixture.root.join("tls/leaf.key");
        let destination = fixture.root.join("destination");
        write_file(&cert, LEAF_CERT_PEM.as_bytes());
        write_file(&key, LEAF_KEY_PEM.as_bytes());
        std::fs::create_dir(&destination).unwrap();
        let mut receiver = ChildKillGuard::new(Command::new(env!("CARGO_BIN_EXE_atp"))
            .arg("recv").arg(&destination).args([
                "--listen", "127.0.0.1:0", "--transport", "quic", "--once",
                "--server-cert", cert.to_str().unwrap(),
                "--server-key", key.to_str().unwrap(),
            ])
            .env_remove("ATP_RQ_AUTH_KEY_HEX")
            .stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().expect("real QUIC checkpoint receiver"));
        let stderr = spawn_stderr_reader(receiver.child_mut());
        let remote = wait_for_quic_listen_addr(&stderr);
        let directory = prepare(&fixture, remote);
        // The producer has exited and its original input changes. Delivery must
        // use the durable prepared bytes, not reopen this source pathname.
        std::fs::write(&fixture.source, b"producer changed after preparation").unwrap();
        let status = invoke(command("status", &directory, remote, &fixture.ca, 10),
            "inspect prepared checkpoint after process restart", true);
        assert_eq!(status["checkpoint"]["state"], "prepared");
        let sent = invoke(command("send", &directory, remote, &fixture.ca, 10),
            "send prepared checkpoint", true);
        assert_eq!(sent["checkpoint"]["state"], "acknowledged");
        assert_eq!(sent["checkpoint"]["attempt"], 1);
        assert_eq!(sent["cached_receipt"], false);
        assert_eq!(sent["receipt"]["receipt"]["committed"], true);
        assert_eq!(sent["receipt"]["receipt"]["sha_ok"], true);
        assert_eq!(sent["receipt"]["receipt"]["merkle_ok"], true);
        let received = wait_with_timeout(receiver.into_inner(), "checkpoint receiver");
        assert!(received.status.success(), "receiver: {}", String::from_utf8_lossy(&received.stderr));
        assert_eq!(std::fs::read(destination.join("payload.bin")).unwrap(), fixture.payload);
        // The one-shot receiver is gone. A second send must return the saved
        // receipt without another publication or even needing a listening peer.
        let cached = invoke(command("send", &directory, remote, &fixture.ca, 2),
            "reuse saved receipt without a receiver", true);
        assert_eq!(cached["cached_receipt"], true);
        assert_eq!(cached["receipt"], sent["receipt"]);
        assert_eq!(cached["checkpoint"], sent["checkpoint"]);
        let terminal = invoke(command("cancel", &directory, remote, &fixture.ca, 2),
            "acknowledgement wins over later cancellation", true);
        assert_eq!(terminal["cancelled"], false);
        assert_eq!(terminal["receipt"], sent["receipt"]);
        // Use the same destination and trust, but a different explicit local
        // binding, by constructing this command independently.
        let mut foreign = Command::new(env!("CARGO_BIN_EXE_atp"));
        foreign.args(["checkpoint", "status"]).arg(&directory).args([
            "--remote", &remote.to_string(), "--server-name", "localhost",
            "--peer-id", "different-owner", "--ca", fixture.ca.to_str().unwrap(),
        ]);
        let refused = invoke(foreign, "refuse foreign checkpoint binding", false);
        assert_eq!(refused["error"]["code"], "binding_mismatch");
    }

    #[test]
    fn uncertain_checkpoint_requires_exact_retry_and_cancellation_survives_restart() {
        let fixture = fixture("checkpoint_uncertain");
        // A live but silent UDP peer makes the failed attempt actual network
        // I/O, and keeps an ICMP refusal from substituting for the timeout.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = silent.local_addr().unwrap();
        let directory = prepare(&fixture, remote);
        let first = invoke(command("send", &directory, remote, &fixture.ca, 1),
            "retain uncertain attempt after a silent peer", false);
        assert_eq!(first["checkpoint"]["state"], "sending");
        assert_eq!(first["checkpoint"]["attempt"], 1);
        assert_eq!(first["delivery_uncertain"], true);
        silent.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut packet = [0; 2048];
        let (length, caller) = silent.recv_from(&mut packet)
            .expect("uncertain attempt actually reached the selected UDP peer");
        assert!(length > 0);
        assert!(caller.ip().is_loopback());
        let refused = invoke(command("send", &directory, remote, &fixture.ca, 1),
            "do not implicitly retry uncertain delivery", false);
        assert_eq!(refused["error"]["code"], "uncertain_delivery");
        assert_eq!(refused["error"]["details"]["attempt"], 1);
        let mut stale = command("send", &directory, remote, &fixture.ca, 1);
        stale.args(["--acknowledge-uncertain-attempt", "2"]);
        let refused = invoke(stale, "reject stale retry decision", false);
        assert_eq!(refused["error"]["code"], "stale_attempt");
        let mut retry = command("send", &directory, remote, &fixture.ca, 1);
        retry.args(["--acknowledge-uncertain-attempt", "1"]);
        let retried = invoke(retry, "admit exactly the acknowledged retry", false);
        assert_eq!(retried["checkpoint"]["attempt"], 2);
        let cancelled = invoke(command("cancel", &directory, remote, &fixture.ca, 1),
            "durably revoke the uncertain checkpoint", true);
        assert_eq!(cancelled["cancelled"], true);
        assert_eq!(cancelled["delivery_uncertain"], true);
        assert_eq!(cancelled["checkpoint"]["attempt"], 2);
        let again = invoke(command("cancel", &directory, remote, &fixture.ca, 1),
            "repeat durable cancellation in a fresh process", true);
        assert_eq!(again["checkpoint"], cancelled["checkpoint"]);
        assert_eq!(again["cancelled"], true);
        let mut resurrect = command("send", &directory, remote, &fixture.ca, 1);
        resurrect.args(["--acknowledge-uncertain-attempt", "2"]);
        let refused = invoke(resurrect, "cancellation forbids resurrection", false);
        assert_eq!(refused["error"]["code"], "cancelled");
        let status = invoke(command("status", &directory, remote, &fixture.ca, 1),
            "inspect durable cancellation after restart", true);
        assert_eq!(status["cancelled"], true);
        assert_eq!(status["delivery_uncertain"], true);
        assert!(directory.is_dir(), "durable evidence is retained");
    }
}

// Canonical CA + leaf chain shared with the real UDP QUIC transport e2e. The
// leaf has SAN DNS:localhost / IP:127.0.0.1, so the binary path exercises real
// WebPKI verification with no insecure skip-verify branch.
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

// P-256 self-signed certificate with IP SAN 127.0.0.1, serverAuth EKU, and
// CA:TRUE. Even an exact pin must not override WebPKI's end-entity role
// rejection. Keep this certificate as the negative sibling of the CA:FALSE
// self-signed server certificate below; both use the same test-only key.
const SELF_SIGNED_CA_TRUE_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBwzCCAWigAwIBAgIUUipbHRMHoXz+egbfzEh5Q4NuOZ4wCgYIKoZIzj0EAwIw\n\
FDESMBAGA1UEAwwJMTI3LjAuMC4xMCAXDTI2MDYyMTE4Mjg1MloYDzIxMjYwNTI4\n\
MTgyODUyWjAUMRIwEAYDVQQDDAkxMjcuMC4wLjEwWTATBgcqhkjOPQIBBggqhkjO\n\
PQMBBwNCAAQSPQ5U0Ubuk7y1Ov22oGgWg1jRDQFdLaXeVDisROTsFq6TRJPQBUbC\n\
iF/mpdfpOoU7rznm+EKLwi7QvhHJ8hHZo4GVMIGSMB0GA1UdDgQWBBQMm+XYIbOs\n\
3uarxHpVbY+tEJPDqjAfBgNVHSMEGDAWgBQMm+XYIbOs3uarxHpVbY+tEJPDqjAa\n\
BgNVHREEEzARhwR/AAABgglsb2NhbGhvc3QwDwYDVR0TAQH/BAUwAwEB/zAOBgNV\n\
HQ8BAf8EBAMCAoQwEwYDVR0lBAwwCgYIKwYBBQUHAwEwCgYIKoZIzj0EAwIDSQAw\n\
RgIhANPjfmIIhuKQcQ63E0X0f+O/SW3pR3HHsslbOSj7CdVpAiEA1uk8WzcQOkJ1\n\
/5t6MH+uipuxBmQliyJymsXyLxfFtS8=\n\
-----END CERTIFICATE-----\n";

const SELF_SIGNED_CA_TRUE_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg4i+BN3DhwfMiy4pT\n\
834gbW6xj5Lewo5bjmdOQTuGm8qhRANCAAQSPQ5U0Ubuk7y1Ov22oGgWg1jRDQFd\n\
LaXeVDisROTsFq6TRJPQBUbCiF/mpdfpOoU7rznm+EKLwi7QvhHJ8hHZ\n\
-----END PRIVATE KEY-----\n";

// Self-signed P-256 server leaf, valid 2026-09-08 through 2126-08-15, with
// CA:FALSE, digitalSignature, serverAuth, and localhost/127.0.0.1 SANs.
const SELF_SIGNED_LEAF_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBvjCCAWWgAwIBAgIUBllJbwDA61qqW05hBeUS9jkh9pkwCgYIKoZIzj0EAwIw\n\
FDESMBAGA1UEAwwJMTI3LjAuMC4xMCAXDTI2MDkwODAwMDQxNFoYDzIxMjYwODE1\n\
MDAwNDE0WjAUMRIwEAYDVQQDDAkxMjcuMC4wLjEwWTATBgcqhkjOPQIBBggqhkjO\n\
PQMBBwNCAAQSPQ5U0Ubuk7y1Ov22oGgWg1jRDQFdLaXeVDisROTsFq6TRJPQBUbC\n\
iF/mpdfpOoU7rznm+EKLwi7QvhHJ8hHZo4GSMIGPMB0GA1UdDgQWBBQMm+XYIbOs\n\
3uarxHpVbY+tEJPDqjAfBgNVHSMEGDAWgBQMm+XYIbOs3uarxHpVbY+tEJPDqjAa\n\
BgNVHREEEzARhwR/AAABgglsb2NhbGhvc3QwDAYDVR0TAQH/BAIwADAOBgNVHQ8B\n\
Af8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwCgYIKoZIzj0EAwIDRwAwRAIg\n\
FHbkrmR3bCunFqLDPier7bG1urwYVd0VH1q5/d2pm6QCIBhI1o89O5N2NX1C4VcV\n\
UQ/gnh4OFIMruDITkKwCvJvs\n\
-----END CERTIFICATE-----\n";

fn unique_tmp(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "atp_cli_quic_{label}_{}_{}",
        std::process::id(),
        nanos
    ))
}

fn write_file(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(path, contents).expect("write file");
}

fn spawn_stderr_reader(child: &mut Child) -> mpsc::Receiver<String> {
    let stderr = child.stderr.take().expect("receiver stderr is piped");
    let (tx, rx) = mpsc::channel();
    spawn_line_reader(stderr, tx);
    rx
}

fn spawn_line_reader<R>(stream: R, tx: mpsc::Sender<String>)
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
}

/// A config with atpd's own default limits. The options of `start` replace its addresses and directories.
#[cfg(feature = "atpd-daemon")]
const ATPD_CONFIG: &str = r#"
[identity]
peer_id = "peer-uninitialized"
private_key_path = "identity/private.key"
device_name = "loopback-test"
team_memberships = []

[network]
bind_addr = "127.0.0.1:0"
enable_quic = false
enable_relay = false
enable_mailbox = false

[network.discovery]
enable_local = false
enable_relay_discovery = false
relay_servers = []
bootstrap_peers = []

[storage]
data_dir = "daemon"
cache_dir = "daemon/cache"
max_cache_size = 10_737_418_240
cache_retention_secs = 2_592_000

[storage.journal]
enable = true
journal_path = "daemon/journal"
max_journal_size = 1_073_741_824
rotation_policy = "daily"

[transfers]
max_concurrent = 16
default_timeout_secs = 3600
max_transfer_size = 107_374_182_400
enable_bandwidth_limit = false

[service]
auto_start = false
restart_policy = "OnFailure"
shutdown_timeout_secs = 30

[service.health_check]
enable = true
interval_secs = 30
timeout_secs = 5
failure_threshold = 3

[diagnostics]
enable_metrics = true
enable_debug = false

[diagnostics.logging]
level = "info"
format = "json"
"#;

/// Writes [`ATPD_CONFIG`] below `root`. atpd refuses a `--config` path that does not exist, and without
/// the option it reads the config of this machine.
#[cfg(feature = "atpd-daemon")]
fn write_atpd_config(root: &Path) -> PathBuf {
    let path = root.join("config.toml");
    write_file(&path, ATPD_CONFIG.as_bytes());
    path
}

#[cfg(feature = "atpd-daemon")]
fn spawn_atpd_output_reader(child: &mut Child) -> mpsc::Receiver<String> {
    let stdout: ChildStdout = child.stdout.take().expect("daemon stdout is piped");
    let stderr: ChildStderr = child.stderr.take().expect("daemon stderr is piped");
    let (tx, rx) = mpsc::channel();
    spawn_line_reader(stdout, tx.clone());
    spawn_line_reader(stderr, tx);
    rx
}

fn parse_quic_listen_line(line: &str) -> Option<SocketAddr> {
    let rest = line.strip_prefix("atp: quic listening on ")?;
    let (addr, _) = rest.split_once(", dest ")?;
    addr.parse().ok()
}

fn parse_tcp_listen_line(line: &str) -> Option<SocketAddr> {
    let rest = line.strip_prefix("atp: tcp listening on ")?;
    let (addr, _) = rest.split_once(", dest ")?;
    addr.parse().ok()
}

fn parse_rq_listen_line(line: &str) -> Option<SocketAddr> {
    let rest = line.strip_prefix("atp: rq control listening on ")?;
    let (addr, _) = rest.split_once(" (udp on ")?;
    addr.parse().ok()
}

#[cfg(target_os = "linux")]
fn parse_bonded_listen_line(line: &str) -> Option<SocketAddr> {
    let rest = line.strip_prefix("atp: bonded control listening on ")?;
    let (addr, _) = rest.split_once(" (udp on ")?;
    addr.parse().ok()
}

/// atpd's tracing output carries ANSI color escapes even on a pipe, so a
/// field arrives as `ESC[3mbind_addr ESC[0m ESC[2m= ESC[0m127.0.0.1:…` (without
/// the spaces). Strip CSI sequences before looking for `bind_addr=`.
#[cfg(feature = "atpd-daemon")]
fn parse_tracing_bind_addr(line: &str, marker: &str) -> Option<SocketAddr> {
    let plain = strip_ansi_escapes(line);
    if !plain.contains(marker) {
        return None;
    }
    plain.split_whitespace().find_map(|part| {
        let value = part.strip_prefix("bind_addr=")?;
        value.trim_end_matches(',').parse().ok()
    })
}

#[cfg(feature = "atpd-daemon")]
fn strip_ansi_escapes(line: &str) -> String {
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

fn wait_for_quic_listen_addr(rx: &mpsc::Receiver<String>) -> SocketAddr {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut seen = Vec::new();
    loop {
        let now = Instant::now();
        assert!(
            now < deadline,
            "receiver did not print QUIC readiness; stderr lines: {seen:?}"
        );
        let wait = (deadline - now).min(Duration::from_millis(250));
        match rx.recv_timeout(wait) {
            Ok(line) => {
                if let Some(addr) = parse_quic_listen_line(&line) {
                    return addr;
                }
                seen.push(line);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("receiver exited before QUIC readiness; stderr lines: {seen:?}");
            }
        }
    }
}

fn wait_for_tcp_listen_addr(rx: &mpsc::Receiver<String>) -> SocketAddr {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = Vec::new();
    loop {
        let now = Instant::now();
        assert!(
            now < deadline,
            "receiver did not print TCP readiness; stderr lines: {seen:?}"
        );
        let wait = (deadline - now).min(Duration::from_millis(250));
        match rx.recv_timeout(wait) {
            Ok(line) => {
                if let Some(addr) = parse_tcp_listen_line(&line) {
                    return addr;
                }
                seen.push(line);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("receiver exited before TCP readiness; stderr lines: {seen:?}");
            }
        }
    }
}

fn wait_for_rq_listen_addr(rx: &mpsc::Receiver<String>) -> SocketAddr {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = Vec::new();
    loop {
        let now = Instant::now();
        assert!(
            now < deadline,
            "receiver did not print RQ readiness; stderr lines: {seen:?}"
        );
        let wait = (deadline - now).min(Duration::from_millis(250));
        match rx.recv_timeout(wait) {
            Ok(line) => {
                if let Some(addr) = parse_rq_listen_line(&line) {
                    return addr;
                }
                seen.push(line);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("receiver exited before RQ readiness; stderr lines: {seen:?}");
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn wait_for_bonded_listen_addr(rx: &mpsc::Receiver<String>) -> (SocketAddr, Vec<String>) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut seen = Vec::new();
    loop {
        let now = Instant::now();
        assert!(
            now < deadline,
            "receiver did not print bonded readiness; stderr lines: {seen:?}"
        );
        let wait = (deadline - now).min(Duration::from_millis(250));
        match rx.recv_timeout(wait) {
            Ok(line) => {
                if let Some(addr) = parse_bonded_listen_line(&line) {
                    seen.push(line);
                    return (addr, seen);
                }
                seen.push(line);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("receiver exited before bonded readiness; stderr lines: {seen:?}");
            }
        }
    }
}

#[cfg(feature = "atpd-daemon")]
fn wait_for_atpd_quic_and_diagnostics_addrs(
    rx: &mpsc::Receiver<String>,
) -> (SocketAddr, SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = Vec::new();
    let mut quic_addr = None;
    let mut diagnostics_addr = None;
    loop {
        if let (Some(quic), Some(diagnostics)) = (quic_addr, diagnostics_addr) {
            return (quic, diagnostics);
        }
        let now = Instant::now();
        assert!(
            now < deadline,
            "atpd did not report QUIC and diagnostics readiness; output lines: {seen:?}"
        );
        let wait = (deadline - now).min(Duration::from_millis(250));
        match rx.recv_timeout(wait) {
            Ok(line) => {
                // stdout is a pipe here, so atpd must not color its log
                // (br-asupersync-prcxmw).
                assert!(
                    !line.contains('\u{1b}'),
                    "atpd wrote ANSI escapes to a pipe: {line:?}"
                );
                if quic_addr.is_none() {
                    quic_addr = parse_tracing_bind_addr(
                        &line,
                        "ATP QUIC transfer listener bound and accepting",
                    );
                }
                if diagnostics_addr.is_none() {
                    diagnostics_addr =
                        parse_tracing_bind_addr(&line, "ATP daemon diagnostics endpoint started");
                }
                seen.push(line);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("atpd exited before readiness; output lines: {seen:?}");
            }
        }
    }
}

fn wait_with_deadline(mut child: Child, label: &str, deadline: Instant) -> Output {
    loop {
        match child.try_wait().expect("poll child status") {
            Some(_) => return child.wait_with_output().expect("collect child output"),
            None if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            None => {
                let _ = child.kill();
                let output = child
                    .wait_with_output()
                    .expect("collect killed child output");
                panic!(
                    "{label} did not exit within timeout; stdout: {}; stderr: {}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}

fn wait_with_timeout(child: Child, label: &str) -> Output {
    wait_with_deadline(child, label, Instant::now() + Duration::from_secs(20))
}

fn wait_for_file(path: &Path, label: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if path.is_file() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("{label} did not appear at {}", path.display());
}

struct ChildKillGuard {
    child: Option<Child>,
}

impl ChildKillGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child guard has child")
    }

    fn into_inner(mut self) -> Child {
        self.child.take().expect("child guard has child")
    }

    fn kill_and_wait(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.child = None;
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

#[cfg(windows)]
fn windows_payload(len: usize, multiplier: u32) -> Vec<u8> {
    (0..len)
        .map(|index| {
            (u32::try_from(index)
                .unwrap_or(u32::MAX)
                .wrapping_mul(multiplier)
                % 251) as u8
        })
        .collect()
}

fn parse_cli_json(output: &Output, label: &str) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{label} stdout was not one JSON report: {error}; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn staging_dirs(dest: &Path) -> Vec<PathBuf> {
    if !dest.is_dir() {
        return Vec::new();
    }
    std::fs::read_dir(dest)
        .unwrap_or_else(|error| panic!("read destination {}: {error}", dest.display()))
        .map(|entry| entry.expect("read destination entry"))
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with(".atp-staging-")
                || name.starts_with(".atp-rq-staging-")
                || name.starts_with(".atp-quic-staging-")
        })
        .map(|entry| entry.path())
        .collect()
}

#[cfg(target_os = "linux")]
fn run_linux_command(program: &str, args: &[&str], label: &str) -> Output {
    let output = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run {label}: {error}"));
    assert!(
        output.status.success(),
        "{label} failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[cfg(target_os = "linux")]
struct LinuxNetnsGuard {
    namespace: String,
    host_veth: String,
}

#[cfg(target_os = "linux")]
impl Drop for LinuxNetnsGuard {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "delete", &self.host_veth])
            .output();
        let _ = Command::new("ip")
            .args(["netns", "delete", &self.namespace])
            .output();
    }
}

#[cfg(target_os = "linux")]
fn linux_interface_counter(interface: &str, counter: &str) -> u64 {
    let path = format!("/sys/class/net/{interface}/statistics/{counter}");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {path}: {error}"))
        .trim()
        .parse()
        .unwrap_or_else(|error| panic!("parse {path}: {error}"))
}

#[cfg(target_os = "linux")]
fn linux_tc_dropped_packets(namespace: &str, interface: &str) -> u64 {
    let output = run_linux_command(
        "ip",
        &[
            "netns", "exec", namespace, "tc", "-s", "qdisc", "show", "dev", interface,
        ],
        "read netem counters",
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .split("dropped ")
        .skip(1)
        .filter_map(|suffix| {
            suffix
                .split(|character: char| !character.is_ascii_digit())
                .next()
                .and_then(|count| count.parse::<u64>().ok())
        })
        .sum()
}

#[cfg(windows)]
fn wait_for_staging_dir(dest: &Path, label: &str) -> PathBuf {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(path) = staging_dirs(dest).into_iter().next() {
            return path;
        }
        thread::sleep(Duration::from_millis(5));
    }
    panic!(
        "{label} did not create a staging directory under {}",
        dest.display()
    );
}

#[cfg(windows)]
fn create_windows_junction(target: &Path, junction: &Path) {
    use std::os::windows::fs::MetadataExt;

    let output = Command::new("cmd.exe")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(junction)
        .arg(target)
        .output()
        .expect("run cmd.exe mklink /J");
    assert!(
        output.status.success(),
        "mklink /J failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let metadata = std::fs::symlink_metadata(junction).unwrap_or_else(|error| {
        panic!(
            "junction was not created at {}: {error}",
            junction.display()
        )
    });
    assert_ne!(
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT,
        0,
        "mklink reported success but {} is not a reparse point",
        junction.display()
    );
}

#[cfg(windows)]
struct WindowsTestRoot {
    path: PathBuf,
}

#[cfg(windows)]
impl WindowsTestRoot {
    fn new(label: &str) -> Self {
        Self {
            path: unique_tmp(label),
        }
    }
}

#[cfg(windows)]
impl std::ops::Deref for WindowsTestRoot {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

#[cfg(windows)]
impl Drop for WindowsTestRoot {
    fn drop(&mut self) {
        if let Err(error) = remove_windows_test_tree(&self.path) {
            if std::thread::panicking() {
                eprintln!(
                    "could not remove Windows test root {} while unwinding: {error}",
                    self.path.display()
                );
            } else {
                panic!(
                    "could not remove Windows test root {}: {error}",
                    self.path.display()
                );
            }
        }
    }
}

#[cfg(windows)]
fn remove_windows_test_tree(path: &Path) -> std::io::Result<()> {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let attributes = metadata.file_attributes();
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            std::fs::remove_dir(path)
        } else {
            std::fs::remove_file(path)
        };
    }

    let mut permissions = metadata.permissions();
    if permissions.readonly() {
        permissions.set_readonly(false);
        std::fs::set_permissions(path, permissions)?;
    }
    if metadata.is_dir() {
        for entry in std::fs::read_dir(path)? {
            remove_windows_test_tree(&entry?.path())?;
        }
        std::fs::remove_dir(path)
    } else {
        std::fs::remove_file(path)
    }
}

#[cfg(windows)]
const WINDOWS_TEST_MTIME_SECS: u64 = 1_700_000_123;

#[cfg(windows)]
struct WindowsMetadataFixture {
    metadata_payload: Vec<u8>,
    packed_readonly_payload: Vec<u8>,
    packed_peer_payload: Vec<u8>,
    hardlink_payload: Vec<u8>,
    file_target_payload: Vec<u8>,
    directory_target_payload: Vec<u8>,
    file_link_target: PathBuf,
    directory_link_target: PathBuf,
}

#[cfg(windows)]
fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(windows)]
fn assert_file_bytes_and_hash(path: &Path, expected: &[u8], label: &str) {
    let actual = std::fs::read(path)
        .unwrap_or_else(|error| panic!("read {label} {}: {error}", path.display()));
    let actual_sha256 = sha256_hex(&actual);
    let expected_sha256 = sha256_hex(expected);
    assert_eq!(
        actual.len(),
        expected.len(),
        "{label} length at {}; actual SHA-256 {actual_sha256}, expected {expected_sha256}",
        path.display()
    );
    let first_mismatch = actual
        .iter()
        .zip(expected)
        .position(|(actual, expected)| actual != expected);
    assert!(
        first_mismatch.is_none(),
        "{label} bytes differ at offset {first_mismatch:?} for {}; actual SHA-256 {actual_sha256}, expected {expected_sha256}",
        path.display()
    );
    assert_eq!(
        actual_sha256,
        expected_sha256,
        "{label} SHA-256 at {}",
        path.display()
    );
}

#[cfg(windows)]
fn set_windows_readonly_hidden_and_mtime(path: &Path) {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
    };

    let modified = std::time::UNIX_EPOCH + Duration::from_secs(WINDOWS_TEST_MTIME_SECS);
    let mut options = std::fs::OpenOptions::new();
    let file = options
        .access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap_or_else(|error| panic!("open metadata fixture {}: {error}", path.display()));
    file.set_times(std::fs::FileTimes::new().set_modified(modified))
        .unwrap_or_else(|error| panic!("set metadata fixture mtime {}: {error}", path.display()));
    drop(file);

    let output = Command::new("attrib.exe")
        .args(["+R", "+H"])
        .arg(path)
        .output()
        .expect("run attrib.exe for Windows metadata fixture");
    assert!(
        output.status.success(),
        "attrib +R +H failed for {}; stdout: {}; stderr: {}",
        path.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_windows_readonly_hidden_and_mtime(path);
}

#[cfg(windows)]
fn clear_windows_readonly(path: &Path) {
    let output = Command::new("attrib.exe")
        .arg("-R")
        .arg(path)
        .output()
        .expect("run attrib.exe to clear Windows readonly attribute");
    assert!(
        output.status.success(),
        "attrib -R failed for {}; stdout: {}; stderr: {}",
        path.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(windows)]
fn assert_windows_readonly_hidden_and_mtime(path: &Path) {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;

    let metadata = std::fs::metadata(path)
        .unwrap_or_else(|error| panic!("stat Windows metadata {}: {error}", path.display()));
    let attributes = metadata.file_attributes();
    assert_ne!(
        attributes & FILE_ATTRIBUTE_READONLY,
        0,
        "readonly attribute missing from {} (attributes {attributes:#010x})",
        path.display()
    );
    assert_ne!(
        attributes & FILE_ATTRIBUTE_HIDDEN,
        0,
        "hidden attribute missing from {} (attributes {attributes:#010x})",
        path.display()
    );
    let modified = metadata
        .modified()
        .expect("read Windows modified time")
        .duration_since(std::time::UNIX_EPOCH)
        .expect("Windows modified time after Unix epoch");
    assert_eq!(
        modified,
        Duration::from_secs(WINDOWS_TEST_MTIME_SECS),
        "mtime was not preserved for {}",
        path.display()
    );
}

#[cfg(windows)]
fn create_windows_metadata_fixture(source: &Path) -> WindowsMetadataFixture {
    use std::os::windows::fs::{symlink_dir, symlink_file};

    let mut fixture = WindowsMetadataFixture {
        metadata_payload: windows_payload(96 * 1024 + 13, 65_521),
        packed_readonly_payload: windows_payload(1021, 257),
        packed_peer_payload: windows_payload(2039, 509),
        hardlink_payload: windows_payload(64 * 1024 + 29, 32_771),
        file_target_payload: b"typed Windows file symlink target".to_vec(),
        directory_target_payload: b"typed Windows directory symlink target".to_vec(),
        file_link_target: PathBuf::new(),
        directory_link_target: PathBuf::new(),
    };

    let metadata_path = source.join("metadata/readonly-hidden.bin");
    write_file(&metadata_path, &fixture.metadata_payload);
    set_windows_readonly_hidden_and_mtime(&metadata_path);

    let packed_readonly = source.join("packed/readonly-small.bin");
    write_file(&packed_readonly, &fixture.packed_readonly_payload);
    set_windows_readonly_hidden_and_mtime(&packed_readonly);
    write_file(
        &source.join("packed/peer-small.bin"),
        &fixture.packed_peer_payload,
    );

    let hardlink_primary = source.join("links/hard-primary.bin");
    let hardlink_secondary = source.join("links/hard-secondary.bin");
    write_file(&hardlink_primary, &fixture.hardlink_payload);
    std::fs::hard_link(&hardlink_primary, &hardlink_secondary)
        .expect("create Windows source hardlink");
    set_windows_readonly_hidden_and_mtime(&hardlink_primary);

    write_file(
        &source.join("targets/file-target.txt"),
        &fixture.file_target_payload,
    );
    write_file(
        &source.join("targets/dir-target/inside.txt"),
        &fixture.directory_target_payload,
    );
    symlink_file(
        Path::new("targets/file-target.txt"),
        source.join("file-link"),
    )
    .expect("create typed Windows file symlink");
    symlink_dir(Path::new("targets/dir-target"), source.join("dir-link"))
        .expect("create typed Windows directory symlink");
    fixture.file_link_target =
        std::fs::read_link(source.join("file-link")).expect("read source file symlink target");
    fixture.directory_link_target =
        std::fs::read_link(source.join("dir-link")).expect("read source directory symlink target");
    // Apply directory metadata only after populating descendants. Receivers
    // must likewise replay it root-last so readonly/mtime fidelity cannot
    // interfere with child creation.
    set_windows_readonly_hidden_and_mtime(&source.join("metadata"));
    set_windows_readonly_hidden_and_mtime(source);
    fixture
}

#[cfg(windows)]
fn assert_windows_metadata_fixture(dest_root: &Path, fixture: &WindowsMetadataFixture) {
    use std::os::windows::fs::FileTypeExt;

    assert_windows_readonly_hidden_and_mtime(dest_root);
    assert_windows_readonly_hidden_and_mtime(&dest_root.join("metadata"));

    let metadata_path = dest_root.join("metadata/readonly-hidden.bin");
    assert_file_bytes_and_hash(
        &metadata_path,
        &fixture.metadata_payload,
        "Windows metadata payload",
    );
    assert_windows_readonly_hidden_and_mtime(&metadata_path);

    let packed_readonly = dest_root.join("packed/readonly-small.bin");
    assert_file_bytes_and_hash(
        &packed_readonly,
        &fixture.packed_readonly_payload,
        "received packed readonly member",
    );
    assert_windows_readonly_hidden_and_mtime(&packed_readonly);
    assert_file_bytes_and_hash(
        &dest_root.join("packed/peer-small.bin"),
        &fixture.packed_peer_payload,
        "received packed peer member",
    );

    let file_link = dest_root.join("file-link");
    let file_link_type = std::fs::symlink_metadata(&file_link)
        .expect("stat received file symlink")
        .file_type();
    assert!(
        file_link_type.is_symlink_file(),
        "{} was not recreated as a typed file symlink",
        file_link.display()
    );
    assert_eq!(
        std::fs::read_link(&file_link).expect("read received file symlink"),
        fixture.file_link_target.as_path()
    );
    assert_file_bytes_and_hash(
        &file_link,
        &fixture.file_target_payload,
        "received file symlink target",
    );

    let dir_link = dest_root.join("dir-link");
    let dir_link_type = std::fs::symlink_metadata(&dir_link)
        .expect("stat received directory symlink")
        .file_type();
    assert!(
        dir_link_type.is_symlink_dir(),
        "{} was not recreated as a typed directory symlink",
        dir_link.display()
    );
    assert_eq!(
        std::fs::read_link(&dir_link).expect("read received directory symlink"),
        fixture.directory_link_target.as_path()
    );
    assert_file_bytes_and_hash(
        &dir_link.join("inside.txt"),
        &fixture.directory_target_payload,
        "received directory symlink target",
    );

    let hardlink_primary = dest_root.join("links/hard-primary.bin");
    let hardlink_secondary = dest_root.join("links/hard-secondary.bin");
    assert_file_bytes_and_hash(
        &hardlink_primary,
        &fixture.hardlink_payload,
        "received hardlink primary",
    );
    assert_file_bytes_and_hash(
        &hardlink_secondary,
        &fixture.hardlink_payload,
        "received hardlink secondary",
    );
    assert_windows_readonly_hidden_and_mtime(&hardlink_primary);
    assert_windows_readonly_hidden_and_mtime(&hardlink_secondary);
    let replacement = b"mutation through received Windows hardlink";
    clear_windows_readonly(&hardlink_primary);
    std::fs::write(&hardlink_primary, replacement).expect("mutate received hardlink primary");
    assert_file_bytes_and_hash(
        &hardlink_secondary,
        replacement,
        "received hardlink identity",
    );
    set_windows_readonly_hidden_and_mtime(&hardlink_primary);
    assert_windows_readonly_hidden_and_mtime(&hardlink_secondary);
}

#[cfg(windows)]
fn run_windows_tcp_transfer(source: &Path, dest: &Path, no_delta: bool) -> (Output, Output) {
    std::fs::create_dir_all(dest).expect("create Windows TCP destination");
    let mut receiver_command = Command::new(env!("CARGO_BIN_EXE_atp"));
    receiver_command.arg("recv").arg(dest).args([
        "--listen",
        "127.0.0.1:0",
        "--transport",
        "tcp",
        "--once",
    ]);
    if no_delta {
        receiver_command.arg("--no-delta");
    }
    let receiver = receiver_command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows TCP receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let listen_addr = wait_for_tcp_listen_addr(&receiver_stderr);

    let mut sender_command = Command::new(env!("CARGO_BIN_EXE_atp"));
    sender_command
        .arg("send")
        .arg(source)
        .arg(listen_addr.to_string())
        .args(["--transport", "tcp"]);
    if no_delta {
        sender_command.arg("--no-delta");
    }
    let sender = sender_command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows TCP sender");
    let sender = wait_with_timeout(sender, "Windows TCP sender");
    if !sender.status.success() {
        receiver.kill_and_wait();
        panic!(
            "Windows TCP sender failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&sender.stdout),
            String::from_utf8_lossy(&sender.stderr)
        );
    }
    let receiver = wait_with_timeout(receiver.into_inner(), "Windows TCP receiver");
    assert!(
        receiver.status.success(),
        "Windows TCP receiver failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&receiver.stdout),
        String::from_utf8_lossy(&receiver.stderr)
    );
    (sender, receiver)
}

#[cfg(windows)]
fn run_windows_quic_transfer(
    source: &Path,
    dest: &Path,
    cert: &Path,
    key: &Path,
    ca: &Path,
) -> (Output, Output) {
    std::fs::create_dir_all(dest).expect("create Windows QUIC destination");
    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("recv")
        .arg(dest)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "quic",
            "--once",
            "--no-delta",
            "--server-cert",
        ])
        .arg(cert)
        .arg("--server-key")
        .arg(key)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows QUIC receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let listen_addr = wait_for_quic_listen_addr(&receiver_stderr);

    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("send")
        .arg(source)
        .arg(listen_addr.to_string())
        .args(["--transport", "quic", "--no-delta", "--ca"])
        .arg(ca)
        .args(["--server-name", "localhost"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows QUIC sender");
    let sender = wait_with_timeout(sender, "Windows QUIC sender");
    if !sender.status.success() {
        receiver.kill_and_wait();
        panic!(
            "Windows QUIC sender failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&sender.stdout),
            String::from_utf8_lossy(&sender.stderr)
        );
    }
    let receiver = wait_with_timeout(receiver.into_inner(), "Windows QUIC receiver");
    assert!(
        receiver.status.success(),
        "Windows QUIC receiver failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&receiver.stdout),
        String::from_utf8_lossy(&receiver.stderr)
    );
    (sender, receiver)
}

#[cfg(windows)]
fn run_windows_rq_metadata_transfer(source: &Path, dest: &Path) -> (Output, Output) {
    std::fs::create_dir_all(dest).expect("create Windows RQ metadata destination");
    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("recv")
        .arg(dest)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "rq",
            "--once",
            "--no-delta",
            "--repair-overhead",
            "1.05",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows RQ metadata receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let listen_addr = wait_for_rq_listen_addr(&receiver_stderr);

    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("send")
        .arg(source)
        .arg(listen_addr.to_string())
        .args([
            "--transport",
            "rq",
            "--no-delta",
            "--streams",
            "1",
            "--repair-overhead",
            "1.05",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows RQ metadata sender");
    let sender = wait_with_timeout(sender, "Windows RQ metadata sender");
    if !sender.status.success() {
        receiver.kill_and_wait();
        panic!(
            "Windows RQ metadata sender failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&sender.stdout),
            String::from_utf8_lossy(&sender.stderr)
        );
    }

    let receiver = wait_with_timeout(receiver.into_inner(), "Windows RQ metadata receiver");
    assert!(
        receiver.status.success(),
        "Windows RQ metadata receiver failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&receiver.stdout),
        String::from_utf8_lossy(&receiver.stderr)
    );
    (sender, receiver)
}

#[cfg(feature = "atpd-daemon")]
fn fetch_diagnostics_json(addr: SocketAddr) -> serde_json::Value {
    let mut stream = TcpStream::connect(addr).expect("connect diagnostics endpoint");
    stream
        .write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        .expect("write diagnostics request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .expect("read diagnostics response");
    let (_, body) = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|idx| response.split_at(idx + 4))
        .expect("diagnostics response has headers");
    serde_json::from_slice(body).expect("diagnostics body is json")
}

#[test]
fn atp_tcp_and_rq_send_resolve_localhost_against_ipv4_listener() {
    for transport in ["tcp", "rq"] {
        let root = unique_tmp(&format!("localhost-{transport}"));
        let source = root.join("source/payload.bin");
        let dest = root.join("dest");
        let payload = (0..128 * 1024u32)
            .map(|index| (index.wrapping_mul(31) % 251) as u8)
            .collect::<Vec<_>>();
        write_file(&source, &payload);
        std::fs::create_dir_all(&dest).expect("create localhost destination");

        let mut receiver_command = Command::new(env!("CARGO_BIN_EXE_atp"));
        receiver_command.arg("recv").arg(&dest).args([
            "--listen",
            "127.0.0.1:0",
            "--transport",
            transport,
            "--once",
            "--no-delta",
        ]);
        if transport == "rq" {
            receiver_command.args(["--rq-auth-key-hex", VALID_KEY_HEX]);
        }
        let receiver = receiver_command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("spawn {transport} receiver: {error}"));
        let mut receiver = ChildKillGuard::new(receiver);
        let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
        let listen_addr = if transport == "tcp" {
            wait_for_tcp_listen_addr(&receiver_stderr)
        } else {
            wait_for_rq_listen_addr(&receiver_stderr)
        };

        let mut sender_command = Command::new(env!("CARGO_BIN_EXE_atp"));
        sender_command
            .arg("send")
            .arg(&source)
            .arg(format!("localhost:{}", listen_addr.port()))
            .args(["--transport", transport, "--no-delta"]);
        if transport == "rq" {
            sender_command.args(["--streams", "1", "--rq-auth-key-hex", VALID_KEY_HEX]);
        }
        let sender = wait_with_timeout(
            sender_command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|error| panic!("spawn {transport} sender: {error}")),
            &format!("{transport} localhost sender"),
        );
        if !sender.status.success() {
            receiver.kill_and_wait();
            panic!(
                "{transport} localhost sender failed; stdout: {}; stderr: {}",
                String::from_utf8_lossy(&sender.stdout),
                String::from_utf8_lossy(&sender.stderr)
            );
        }
        let receiver = wait_with_timeout(
            receiver.into_inner(),
            &format!("{transport} localhost receiver"),
        );
        assert!(
            receiver.status.success(),
            "{transport} localhost receiver failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&receiver.stdout),
            String::from_utf8_lossy(&receiver.stderr)
        );
        let sender_report = parse_cli_json(&sender, &format!("{transport} localhost sender"));
        assert_eq!(sender_report["transport"], serde_json::json!(transport));
        assert_eq!(sender_report["committed"], serde_json::json!(true));
        assert_eq!(
            std::fs::read(dest.join("payload.bin")).expect("read localhost payload"),
            payload
        );
        assert!(staging_dirs(&dest).is_empty());
    }
}

#[cfg(unix)]
#[test]
fn ssh_quic_resume_requires_a_stable_key_before_starting_ssh() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = unique_tmp("ssh-resume-key");
    let source = root.join("payload");
    let ssh = root.join("ssh");
    let marker = root.join("started");
    write_file(&source, b"source bytes");
    write_file(
        &ssh,
        b"#!/bin/sh\nprintf started > \"$ATP_TEST_SSH_MARKER\"\nexit 255\n",
    );
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
    let invoke = |key: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_atp"));
        cmd.arg("send")
            .arg(&source)
            .args([
                "fixture-host:/inbox",
                "--transport=quic",
                "--quic-resume",
                "--server-cert=/remote/cert",
                "--server-key=/remote/key",
                "--remote-shell=posix",
                "--no-tailscale",
                "--data-host=127.0.0.1",
            ])
            .env("PATH", &root)
            .env("ATP_TEST_SSH_MARKER", &marker)
            .env_remove("ATP_RQ_AUTH_KEY_HEX");
        if let Some(key) = key {
            cmd.env("ATP_RQ_AUTH_KEY_HEX", key);
        }
        cmd.output().unwrap()
    };
    let missing = invoke(None);
    assert!(!missing.status.success());
    let error = String::from_utf8_lossy(&missing.stderr);
    assert!(
        error.contains("--quic-resume over SSH requires the same shared key"),
        "{error}"
    );
    assert!(
        !marker.exists(),
        "missing key must fail before any SSH command"
    );
    let invalid = invoke(Some("invalid-secret"));
    assert!(!invalid.status.success());
    assert!(!String::from_utf8_lossy(&invalid.stderr).contains("invalid-secret"));
    assert!(!marker.exists());
    // With a provisioned key the normal SSH startup is reachable. The fixture
    // refuses the connection and never receives a filesystem credential.
    let valid = invoke(Some(VALID_KEY_HEX));
    assert!(!valid.status.success());
    assert!(marker.exists());
}

#[cfg(unix)]
#[test]
fn ssh_auto_uses_quic_or_a_confirmed_explicit_fallback() {
    use std::os::unix::fs::PermissionsExt;

    let root = unique_tmp("ssh-auto");
    let bin = root.join("bin");
    let shim = bin.join("ssh");
    let source = root.join("source/payload.bin");
    let cert = root.join("server.pem");
    let key = root.join("server.key");
    let ca = root.join("ca.pem");
    let payload = b"one transfer selected by SSH auto";
    write_file(&source, payload);
    write_file(&cert, LEAF_CERT_PEM.as_bytes());
    write_file(&key, LEAF_KEY_PEM.as_bytes());
    write_file(&ca, CA_CERT_PEM.as_bytes());
    // Drop UDP deterministically while keeping the port bound. Successful
    // legs use the real receiver, command-line arguments, TLS and wire data.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    write_file(
        &shim,
        br#"#!/bin/sh
set -eu
while [ "$#" -gt 2 ]; do shift; done
[ "$#" = 2 ] && [ "$1" = fixture-host ] || exit 2
case "$2" in
  *"'--transport' 'quic'"*)
    echo quic >> "$ATP_TEST_LAUNCHES"
    if [ "$ATP_TEST_SCENARIO" = late-exit ]; then
      /bin/sh -c "$2" || exit $?
      exit 24
    fi
    if [ "$ATP_TEST_SCENARIO" != healthy ]; then
      echo "atp: quic listening on $ATP_TEST_SILENT" >&2
      case "$ATP_TEST_SCENARIO" in
        ambiguous) echo "atp failed: receipt delivery failed" >&2 ;;
        ssh-loss) exit 255 ;;
        *) echo "atp failed: [ASUP-E804] transport timeout during quic server accept handshake after 1s" >&2 ;;
      esac
      exit 1
    fi ;;
  *"'--transport' 'tcp'"*)
    echo tcp >> "$ATP_TEST_LAUNCHES"
    case "$2" in *"'--allow-plaintext'"*) ;; *) exit 2 ;; esac
    case "$2" in *"'--rq-auth-key-stdin'"*) exit 2 ;; esac ;;
  *) exit 2 ;;
esac
exec /bin/sh -c "$2"
"#,
    );
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut paths = vec![bin];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let path = std::env::join_paths(paths).unwrap();

    // The offline plan uses the same caller grants and does not launch SSH or
    // consume a supplied stdin credential.
    let planning = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("send")
        .arg(&source)
        .arg("fixture-host:/uncontacted")
        .args([
            "--transport",
            "auto",
            "--dry-run",
            "--allow-plaintext-fallback",
            "--rq-auth-key-stdin",
        ])
        .env("PATH", &path)
        .env_remove("ATP_RQ_AUTH_KEY_HEX")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        planning.status.success(),
        "{}",
        String::from_utf8_lossy(&planning.stderr)
    );
    let planned = parse_cli_json(&planning, "offline SSH auto plan");
    assert_eq!(
        planned["permitted_transports"],
        serde_json::json!(["quic", "rq", "tcp"])
    );
    assert!(planned.get("selected_transport").is_none());

    for (scenario, fallback, expected) in [
        ("healthy", false, Some("quic")),
        ("late-exit", true, Some("quic")),
        ("blocked", false, None),
        ("fallback", true, Some("tcp")),
        ("ambiguous", true, None),
        ("ssh-loss", true, None),
    ] {
        let dest = root.join(scenario);
        let launches = root.join(format!("{scenario}.log"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_atp"));
        command
            .arg("send")
            .arg(&source)
            .arg(format!("fixture-host:{}", dest.display()))
            .args([
                "--transport",
                "auto",
                "--no-delta",
                "--remote-shell",
                "posix",
                "--remote-atp",
                env!("CARGO_BIN_EXE_atp"),
                "--remote-listen",
                "127.0.0.1:0",
                "--data-host",
                "127.0.0.1",
                "--server-name",
                "localhost",
                "--workers",
                "1",
                "--quic-handshake-timeout-ms",
                if matches!(scenario, "healthy" | "late-exit") {
                    "5000"
                } else {
                    "150"
                },
            ])
            .arg("--server-cert")
            .arg(&cert)
            .arg("--server-key")
            .arg(&key)
            .arg("--ca")
            .arg(&ca)
            .env("PATH", &path)
            .env_remove("ATP_RQ_AUTH_KEY_HEX")
            .env("ATP_TEST_SCENARIO", scenario)
            .env("ATP_TEST_LAUNCHES", &launches)
            .env("ATP_TEST_SILENT", silent.local_addr().unwrap().to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if fallback {
            command.arg("--allow-plaintext-fallback");
        }
        let output = wait_with_timeout(command.spawn().unwrap(), scenario);
        assert_eq!(
            output.status.success(),
            expected.is_some() && scenario != "late-exit",
            "{scenario}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let actual_legs = std::fs::read_to_string(launches).unwrap();
        assert_eq!(
            actual_legs,
            if expected == Some("tcp") {
                "quic\ntcp\n"
            } else {
                "quic\n"
            }
        );
        if let Some(selected) = expected {
            let report = parse_cli_json(&output, scenario);
            if scenario == "late-exit" {
                assert_eq!(report["error"], report["ssh_receiver_error"]);
                assert_eq!(report["committed"], true);
                assert_eq!(report["merkle_ok"], true);
                assert!(
                    report["ssh_receiver_error"]
                        .as_str()
                        .unwrap()
                        .contains("after local send completion")
                );
            }
            assert_eq!(report["requested_transport"], "auto");
            assert_eq!(report["selected_transport"], selected);
            let attempts = report["transport_attempts"].as_array().unwrap();
            assert_eq!(attempts.len(), actual_legs.lines().count());
            assert_eq!(attempts.last().unwrap()["status"], "selected");
            assert_eq!(std::fs::read(dest.join("payload.bin")).unwrap(), payload);
        } else {
            assert!(output.stdout.is_empty() && !dest.join("payload.bin").exists());
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn atp_ssh_push_dials_the_remote_ephemeral_port() {
    use std::os::unix::fs::PermissionsExt;

    let root = unique_tmp("ssh-ephemeral-listener");
    let source = root.join("source/payload.bin");
    let dest = root.join("inbox");
    let bin = root.join("bin");
    let payload = b"ATP over the receiver-selected port";
    write_file(&source, payload);
    std::fs::create_dir(&dest).unwrap();
    let shim = bin.join("ssh");
    // Only replace SSH. Execute the receiver command produced by the actual
    // sender, including --listen 127.0.0.1:0. A sidecar log is not readiness.
    write_file(
        &shim,
        br#"#!/bin/sh
set -eu
while [ "$#" -gt 2 ]; do shift; done
[ "$#" = 2 ] && [ "$1" = fixture-host ] || exit 2
echo 'atp: delta state sidecar listening on 127.0.0.1:1' >&2
exec /bin/sh -c "$2"
"#,
    );
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut paths = vec![bin];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("send")
        .arg(&source)
        .arg(format!("fixture-host:{}", dest.display()))
        .args([
            "--transport",
            "tcp",
            "--no-delta",
            "--remote-shell",
            "posix",
            "--remote-atp",
            env!("CARGO_BIN_EXE_atp"),
            "--remote-listen",
            "127.0.0.1:0",
            "--data-host",
            "127.0.0.1",
            "--workers",
            "1",
        ])
        .env("PATH", std::env::join_paths(paths).unwrap())
        .env_remove("ATP_RQ_AUTH_KEY_HEX")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let output = wait_with_timeout(sender, "SSH push to ephemeral TCP listener");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_cli_json(&output, "ephemeral-port sender");
    assert_eq!(report["committed"], true);
    assert_eq!(report["transport"], "tcp");
    assert_eq!(std::fs::read(dest.join("payload.bin")).unwrap(), payload);
}

/// asupersync-bi2462.126: the real binary refuses plaintext `--transport tcp`
/// toward a non-loopback peer, and on the receiver's default 0.0.0.0 listen,
/// before any network I/O. The loopback tests above need no flag.
#[test]
fn atp_plaintext_tcp_is_refused_off_loopback_before_network_io() {
    let root = unique_tmp("plaintext-refusal");
    let source = root.join("source/payload.bin");
    write_file(&source, b"plaintext refusal payload");
    let dest = root.join("dest");
    std::fs::create_dir_all(&dest).expect("create refusal destination");

    // TEST-NET-1 (RFC 5737) is unroutable, so a send that got past the refusal
    // would block in connect well beyond this deadline.
    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("send")
        .arg(&source)
        .arg("192.0.2.1:9")
        .args(["--transport", "tcp", "--no-delta"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn refused sender");
    let sender = wait_with_deadline(
        sender,
        "refused plaintext sender",
        Instant::now() + Duration::from_secs(10),
    );
    let stderr = String::from_utf8_lossy(&sender.stderr);
    assert!(!sender.status.success(), "sender must fail: {stderr}");
    assert!(
        stderr.contains("refusing plaintext")
            && stderr.contains("192.0.2.1:9")
            && stderr.contains("--allow-plaintext"),
        "{stderr}"
    );

    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("recv")
        .arg(&dest)
        .args(["--transport", "tcp", "--once", "--no-delta"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn refused receiver");
    let receiver = wait_with_timeout(receiver, "refused plaintext receiver");
    let stderr = String::from_utf8_lossy(&receiver.stderr);
    assert!(!receiver.status.success(), "receiver must fail: {stderr}");
    assert!(
        stderr.contains("refusing plaintext") && stderr.contains("listening on 0.0.0.0"),
        "{stderr}"
    );
    assert!(staging_dirs(&dest).is_empty());
}

#[test]
fn atp_quic_persistent_serve_rejects_port_zero_before_side_effects() {
    let root = unique_tmp("persistent-port-zero");
    let cert = root.join("tls/leaf.pem");
    let key = root.join("tls/leaf.key");
    let dest = root.join("dest-must-not-exist");
    write_file(&cert, LEAF_CERT_PEM.as_bytes());
    write_file(&key, LEAF_KEY_PEM.as_bytes());

    let output = wait_with_timeout(
        Command::new(env!("CARGO_BIN_EXE_atp"))
            .arg("serve")
            .arg(&dest)
            .args([
                "--listen",
                "127.0.0.1:0",
                "--transport",
                "quic",
                "--no-delta",
                "--server-cert",
            ])
            .arg(&cert)
            .arg("--server-key")
            .arg(&key)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn persistent QUIC port-zero receiver"),
        "persistent QUIC port-zero receiver",
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("requires a fixed non-zero --listen port"));
    assert!(!stderr.contains("listening on"));
    assert!(!dest.exists(), "port-zero rejection created destination");
}

#[test]
fn atp_quic_persistent_serve_does_not_report_readiness_when_bind_fails() {
    let root = unique_tmp("persistent-bind-failure");
    let cert = root.join("tls/leaf.pem");
    let key = root.join("tls/leaf.key");
    let dest = root.join("dest-must-not-exist");
    write_file(&cert, LEAF_CERT_PEM.as_bytes());
    write_file(&key, LEAF_KEY_PEM.as_bytes());
    let occupied = std::net::UdpSocket::bind("127.0.0.1:0").expect("reserve UDP port");
    let occupied_addr = occupied.local_addr().expect("reserved UDP address");

    let output = wait_with_timeout(
        Command::new(env!("CARGO_BIN_EXE_atp"))
            .arg("serve")
            .arg(&dest)
            .arg("--listen")
            .arg(occupied_addr.to_string())
            .args(["--transport", "quic", "--no-delta", "--server-cert"])
            .arg(&cert)
            .arg("--server-key")
            .arg(&key)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn persistent QUIC receiver on occupied port"),
        "persistent QUIC occupied-port receiver",
    );
    drop(occupied);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("listening on"),
        "false readiness: {stderr}"
    );
    assert!(!dest.exists(), "bind failure created destination");
}

#[test]
fn atp_quic_persistent_serve_reuses_one_fixed_port_for_two_localhost_transfers() {
    let root = unique_tmp("persistent-two-transfers");
    let cert = root.join("tls/leaf.pem");
    let key = root.join("tls/leaf.key");
    let ca = root.join("tls/ca.pem");
    let dest = root.join("dest");
    write_file(&cert, LEAF_CERT_PEM.as_bytes());
    write_file(&key, LEAF_KEY_PEM.as_bytes());
    write_file(&ca, CA_CERT_PEM.as_bytes());

    let reservation = std::net::UdpSocket::bind("127.0.0.1:0").expect("reserve QUIC port");
    let listen = reservation.local_addr().expect("reserved QUIC address");
    drop(reservation);
    let server = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("serve")
        .arg(&dest)
        .arg("--listen")
        .arg(listen.to_string())
        .args(["--transport", "quic", "--no-delta", "--server-cert"])
        .arg(&cert)
        .arg("--server-key")
        .arg(&key)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn persistent QUIC server");
    let mut server = ChildKillGuard::new(server);
    let server_stderr = spawn_stderr_reader(server.child_mut());
    let reported = wait_for_quic_listen_addr(&server_stderr);
    assert_eq!(reported, listen);

    for (name, multiplier) in [("first.bin", 17u32), ("second.bin", 43u32)] {
        let source = root.join("source").join(name);
        let payload = (0..96 * 1024u32)
            .map(|index| (index.wrapping_mul(multiplier) % 251) as u8)
            .collect::<Vec<_>>();
        write_file(&source, &payload);
        let sender = wait_with_timeout(
            Command::new(env!("CARGO_BIN_EXE_atp"))
                .arg("send")
                .arg(&source)
                .arg(format!("localhost:{}", listen.port()))
                .args([
                    "--transport",
                    "quic",
                    "--no-delta",
                    "--quic-handshake-timeout-ms",
                    "1000",
                    "--ca",
                ])
                .arg(&ca)
                .args(["--server-name", "localhost"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|error| panic!("spawn persistent sender for {name}: {error}")),
            &format!("persistent QUIC sender for {name}"),
        );
        assert!(
            sender.status.success(),
            "persistent QUIC sender for {name} failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&sender.stdout),
            String::from_utf8_lossy(&sender.stderr)
        );
        let report = parse_cli_json(&sender, &format!("persistent QUIC sender for {name}"));
        assert_eq!(report["committed"], serde_json::json!(true));
        assert_eq!(
            std::fs::read(dest.join(name)).expect("read persistent QUIC payload"),
            payload
        );
        assert!(
            server
                .child_mut()
                .try_wait()
                .expect("poll persistent QUIC server")
                .is_none(),
            "persistent QUIC server exited after {name}"
        );
    }
    assert!(staging_dirs(&dest).is_empty());
    server.kill_and_wait();
}

#[test]
fn atp_send_auto_does_not_downgrade_after_quic_certificate_failure() {
    let root = unique_tmp("auto-cert-no-downgrade");
    let cert = root.join("tls/leaf.pem");
    let key = root.join("tls/leaf.key");
    let source = root.join("source/payload.bin");
    let dest = root.join("dest");
    write_file(&cert, LEAF_CERT_PEM.as_bytes());
    write_file(&key, LEAF_KEY_PEM.as_bytes());
    write_file(&source, b"certificate failures must not downgrade");
    std::fs::create_dir_all(&dest).expect("create auto certificate destination");

    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("recv")
        .arg(&dest)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "quic",
            "--once",
            "--no-delta",
            "--server-cert",
        ])
        .arg(&cert)
        .arg("--server-key")
        .arg(&key)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn private-CA QUIC receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let listen_addr = wait_for_quic_listen_addr(&receiver_stderr);

    let sender = wait_with_timeout(
        Command::new(env!("CARGO_BIN_EXE_atp"))
            .arg("send")
            .arg(&source)
            .arg(format!("localhost:{}", listen_addr.port()))
            .args([
                "--transport",
                "auto",
                "--no-delta",
                "--allow-plaintext-fallback",
                "--quic-handshake-timeout-ms",
                "1000",
                "--server-name",
                "localhost",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn auto sender with untrusted QUIC receiver"),
        "auto sender certificate failure",
    );
    receiver.kill_and_wait();
    assert!(!sender.status.success());
    let diagnostics = format!(
        "{}\n{}",
        String::from_utf8_lossy(&sender.stdout),
        String::from_utf8_lossy(&sender.stderr)
    )
    .to_ascii_lowercase();
    assert!(
        diagnostics.contains("certificate")
            || diagnostics.contains("issuer")
            || diagnostics.contains("read_hs_fatal_alert")
            || diagnostics.contains("quic handshake: crypto provider failure"),
        "TLS certificate failure was not explicit: {diagnostics}"
    );
    assert!(
        !diagnostics.contains("transport selection: trying tcp"),
        "certificate failure triggered plaintext downgrade: {diagnostics}"
    );
    assert!(!dest.join("payload.bin").exists());
    assert!(staging_dirs(&dest).is_empty());
}

#[test]
fn atp_send_recv_quic_loopback_moves_file_bytes() {
    let root = unique_tmp("loopback");
    let cert = root.join("tls/leaf.pem");
    let key = root.join("tls/leaf.key");
    let ca = root.join("tls/ca.pem");
    write_file(&cert, LEAF_CERT_PEM.as_bytes());
    write_file(&key, LEAF_KEY_PEM.as_bytes());
    write_file(&ca, CA_CERT_PEM.as_bytes());

    let source_dir = root.join("source");
    let dest_dir = root.join("dest");
    let payload_path = source_dir.join("payload.bin");
    let payload = (0..8192u32)
        .map(|i| (i.wrapping_mul(17) % 251) as u8)
        .collect::<Vec<_>>();
    write_file(&payload_path, &payload);
    std::fs::create_dir_all(&dest_dir).expect("create dest dir");
    write_file(&dest_dir.join("payload.bin"), b"stale destination bytes");

    let mut receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .args([
            "recv",
            dest_dir.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "quic",
            "--once",
            "--server-cert",
            cert.to_str().unwrap(),
            "--server-key",
            key.to_str().unwrap(),
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn atp quic receiver");
    let receiver_stderr = spawn_stderr_reader(&mut receiver);
    let listen_addr = wait_for_quic_listen_addr(&receiver_stderr);

    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .args([
            "send",
            payload_path.to_str().unwrap(),
            &listen_addr.to_string(),
            "--transport",
            "quic",
            "--ca",
            ca.to_str().unwrap(),
            "--server-name",
            "localhost",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .output()
        .expect("run atp quic sender");
    if !sender.status.success() {
        let _ = receiver.kill();
        let _ = receiver.wait();
        panic!(
            "atp quic sender failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&sender.stdout),
            String::from_utf8_lossy(&sender.stderr)
        );
    }

    let receiver = wait_with_timeout(receiver, "atp quic receiver");
    assert!(
        receiver.status.success(),
        "atp quic receiver failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&receiver.stdout),
        String::from_utf8_lossy(&receiver.stderr)
    );

    let sender_stdout = String::from_utf8_lossy(&sender.stdout);
    let receiver_stdout = String::from_utf8_lossy(&receiver.stdout);
    assert!(
        sender_stdout.contains("\"event\":\"atp_send\"")
            && sender_stdout.contains("\"transport\":\"quic\"")
            && sender_stdout.contains("\"committed\":true")
            && sender_stdout.contains("\"bytes_sent\":8192"),
        "sender stdout: {sender_stdout}"
    );
    assert!(
        receiver_stdout.contains("\"event\":\"atp_receive\"")
            && receiver_stdout.contains("\"transport\":\"quic\"")
            && receiver_stdout.contains("\"committed\":true")
            && receiver_stdout.contains("\"bytes_received\":8192"),
        "receiver stdout: {receiver_stdout}"
    );
    assert_eq!(
        std::fs::read(dest_dir.join("payload.bin")).expect("read received payload"),
        payload
    );
}

#[test]
fn atp_send_recv_quic_loopback_accepts_explicit_self_signed_leaf_pin() {
    check_self_signed_leaf_pin(SELF_SIGNED_LEAF_CERT_PEM, true);
}

#[test]
fn atp_send_recv_quic_loopback_rejects_explicit_self_signed_ca_as_leaf_pin() {
    check_self_signed_leaf_pin(SELF_SIGNED_CA_TRUE_CERT_PEM, false);
}

fn check_self_signed_leaf_pin(cert_pem: &str, expected_success: bool) {
    let root = unique_tmp("self-signed-leaf-pin");
    let cert = root.join("tls/self-signed.pem");
    let key = root.join("tls/self-signed.key");
    write_file(&cert, cert_pem.as_bytes());
    write_file(&key, SELF_SIGNED_CA_TRUE_KEY_PEM.as_bytes());

    let source_dir = root.join("source");
    let dest_dir = root.join("dest");
    let payload_path = source_dir.join("payload.bin");
    let payload = (0..4096u32)
        .map(|i| (i.wrapping_mul(29) % 251) as u8)
        .collect::<Vec<_>>();
    write_file(&payload_path, &payload);
    std::fs::create_dir_all(&dest_dir).expect("create dest dir");

    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .args([
            "recv",
            dest_dir.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "quic",
            "--once",
            "--symbol-size",
            "1144",
            "--rq-allow-unauthenticated-lab",
            "--server-cert",
            cert.to_str().unwrap(),
            "--server-key",
            key.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn atp quic receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let listen_addr = wait_for_quic_listen_addr(&receiver_stderr);

    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .args([
            "send",
            payload_path.to_str().unwrap(),
            &listen_addr.to_string(),
            "--transport",
            "quic",
            "--symbol-size",
            "1144",
            "--rq-allow-unauthenticated-lab",
            "--ca",
            cert.to_str().unwrap(),
            "--server-name",
            "127.0.0.1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn atp quic sender");
    let sender = wait_with_timeout(sender, "self-signed leaf pin sender");
    if !expected_success {
        receiver.kill_and_wait();
        assert!(
            !sender.status.success(),
            "CA certificate accepted as a leaf"
        );
        let diagnostics = String::from_utf8_lossy(&sender.stderr);
        assert!(
            diagnostics.contains("server_certificate_invalid"),
            "expected TLS certificate refusal: {diagnostics}"
        );
        assert!(!dest_dir.join("payload.bin").exists());
        assert!(staging_dirs(&dest_dir).is_empty());
        return;
    }
    assert!(
        sender.status.success(),
        "atp quic sender failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&sender.stdout),
        String::from_utf8_lossy(&sender.stderr)
    );

    let receiver = wait_with_timeout(receiver.into_inner(), "atp quic receiver");
    assert!(
        receiver.status.success(),
        "atp quic receiver failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&receiver.stdout),
        String::from_utf8_lossy(&receiver.stderr)
    );
    assert_eq!(
        std::fs::read(dest_dir.join("payload.bin")).expect("read received payload"),
        payload
    );
}

#[test]
fn atp_send_auto_falls_back_to_tcp_after_quic_and_rq_fail() {
    let root = unique_tmp("auto-fallback-tcp");
    let source_dir = root.join("source");
    let dest_dir = root.join("dest");
    let payload_path = source_dir.join("payload.bin");
    let payload = (0..4096u32)
        .map(|i| (i.wrapping_mul(31) % 251) as u8)
        .collect::<Vec<_>>();
    write_file(&payload_path, &payload);
    std::fs::create_dir_all(&dest_dir).expect("create dest dir");
    write_file(&dest_dir.join("payload.bin"), b"stale destination bytes");

    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .args([
            "recv",
            dest_dir.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "tcp",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn persistent atp tcp receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let listen_addr = wait_for_tcp_listen_addr(&receiver_stderr);

    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .args([
            "send",
            payload_path.to_str().unwrap(),
            &listen_addr.to_string(),
            "--transport",
            "auto",
            "--no-delta",
            "--allow-plaintext-fallback",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
            "--quic-handshake-timeout-ms",
            "100",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn atp auto sender");
    let sender = wait_with_timeout(sender, "atp auto sender");
    if !sender.status.success() {
        receiver.kill_and_wait();
        panic!(
            "atp auto sender failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&sender.stdout),
            String::from_utf8_lossy(&sender.stderr)
        );
    }

    wait_for_file(&dest_dir.join("payload.bin"), "auto fallback TCP payload");
    assert_eq!(
        std::fs::read(dest_dir.join("payload.bin")).expect("read received payload"),
        payload
    );

    let sender_report: serde_json::Value =
        serde_json::from_slice(&sender.stdout).expect("sender stdout json");
    assert_eq!(sender_report["event"], serde_json::json!("atp_send"));
    assert_eq!(sender_report["transport"], serde_json::json!("tcp"));
    assert_eq!(
        sender_report["requested_transport"],
        serde_json::json!("auto")
    );
    assert_eq!(
        sender_report["selected_transport"],
        serde_json::json!("tcp")
    );
    assert_eq!(sender_report["committed"], serde_json::json!(true));
    assert_eq!(sender_report["bytes_sent"], serde_json::json!(4096));

    let attempts = sender_report["transport_attempts"]
        .as_array()
        .expect("transport attempts array");
    assert_eq!(attempts.len(), 3);
    assert_eq!(attempts[0]["transport"], serde_json::json!("quic"));
    assert_eq!(attempts[0]["status"], serde_json::json!("failed"));
    assert_eq!(attempts[1]["transport"], serde_json::json!("rq"));
    assert_eq!(attempts[1]["status"], serde_json::json!("failed"));
    assert_eq!(attempts[2]["transport"], serde_json::json!("tcp"));
    assert_eq!(attempts[2]["status"], serde_json::json!("selected"));

    let sender_stderr = String::from_utf8_lossy(&sender.stderr);
    assert!(sender_stderr.contains("transport selection: trying quic"));
    assert!(sender_stderr.contains("transport selection: quic unavailable"));
    assert!(sender_stderr.contains("transport selection: trying rq"));
    assert!(sender_stderr.contains("transport selection: rq unavailable"));
    assert!(sender_stderr.contains("transport selection: selected tcp"));

    receiver.kill_and_wait();
}

#[test]
fn atp_send_auto_falls_back_to_rq_after_quic_fails() {
    let root = unique_tmp("auto-fallback-rq");
    let source_dir = root.join("source");
    let dest_dir = root.join("dest");
    let payload_path = source_dir.join("payload.bin");
    let payload = (0..4096u32)
        .map(|i| (i.wrapping_mul(43) % 251) as u8)
        .collect::<Vec<_>>();
    write_file(&payload_path, &payload);
    std::fs::create_dir_all(&dest_dir).expect("create dest dir");

    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .args([
            "recv",
            dest_dir.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "rq",
            "--once",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn one-shot atp rq receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let listen_addr = wait_for_rq_listen_addr(&receiver_stderr);

    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .args([
            "send",
            payload_path.to_str().unwrap(),
            &listen_addr.to_string(),
            "--transport",
            "auto",
            "--no-delta",
            "--allow-plaintext-fallback",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
            "--quic-handshake-timeout-ms",
            "100",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn atp auto sender");
    let sender = wait_with_timeout(sender, "atp auto sender");
    if !sender.status.success() {
        receiver.kill_and_wait();
        panic!(
            "atp auto sender failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&sender.stdout),
            String::from_utf8_lossy(&sender.stderr)
        );
    }

    let receiver = wait_with_timeout(receiver.into_inner(), "atp rq receiver");
    assert!(
        receiver.status.success(),
        "atp rq receiver failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&receiver.stdout),
        String::from_utf8_lossy(&receiver.stderr)
    );
    assert_eq!(
        std::fs::read(dest_dir.join("payload.bin")).expect("read received payload"),
        payload
    );

    let sender_report: serde_json::Value =
        serde_json::from_slice(&sender.stdout).expect("sender stdout json");
    assert_eq!(sender_report["event"], serde_json::json!("atp_send"));
    assert_eq!(sender_report["transport"], serde_json::json!("rq"));
    assert_eq!(
        sender_report["requested_transport"],
        serde_json::json!("auto")
    );
    assert_eq!(sender_report["selected_transport"], serde_json::json!("rq"));
    assert_eq!(sender_report["committed"], serde_json::json!(true));
    assert_eq!(sender_report["bytes_sent"], serde_json::json!(4096));

    let attempts = sender_report["transport_attempts"]
        .as_array()
        .expect("transport attempts array");
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0]["transport"], serde_json::json!("quic"));
    assert_eq!(attempts[0]["status"], serde_json::json!("failed"));
    assert_eq!(attempts[1]["transport"], serde_json::json!("rq"));
    assert_eq!(attempts[1]["status"], serde_json::json!("selected"));

    let sender_stderr = String::from_utf8_lossy(&sender.stderr);
    assert!(sender_stderr.contains("transport selection: trying quic"));
    assert!(sender_stderr.contains("transport selection: quic unavailable"));
    assert!(sender_stderr.contains("transport selection: trying rq"));
    assert!(sender_stderr.contains("transport selection: selected rq"));
}

/// D1 direct-IP acceptance: exercise the real `atp` binary across a Linux
/// veth boundary, not loopback. The receiver deliberately advertises both its
/// reachable veth IP and a planted unreachable decoy. The donor must retain
/// only the control-affine IP (with all of that IP's UDP fanout ports), move
/// real packets across the namespace boundary, and commit exact bytes.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root plus iproute2 network-namespace and veth support"]
fn bond_direct_ip_netns_selects_reachable_advertised_endpoint() {
    let uid = run_linux_command("id", &["-u"], "query effective uid");
    assert_eq!(
        String::from_utf8_lossy(&uid.stdout).trim(),
        "0",
        "explicit D1 netns acceptance requires root/CAP_NET_ADMIN"
    );
    let _ = run_linux_command("ip", &["-Version"], "query iproute2 version");

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos() as u64;
    let pid = std::process::id();
    let slot = (nanos ^ u64::from(pid)) % (2 * 256 * 64);
    let second_octet = 18 + slot / (256 * 64);
    let remainder = slot % (256 * 64);
    let third_octet = remainder / 64;
    let fourth_octet = (remainder % 64) * 4;
    let host_ip = format!("198.{second_octet}.{third_octet}.{}", fourth_octet + 1);
    let donor_ip = format!("198.{second_octet}.{third_octet}.{}", fourth_octet + 2);
    let decoy_ip = "192.0.2.99";
    let suffix = format!("{:04x}{:02x}", pid % 65_536, nanos % 256);
    let namespace = format!("atpd1-{suffix}");
    let host_veth = format!("ad1h{suffix}");
    let donor_veth = format!("ad1d{suffix}");
    let _netns_guard = LinuxNetnsGuard {
        namespace: namespace.clone(),
        host_veth: host_veth.clone(),
    };

    run_linux_command("ip", &["netns", "add", &namespace], "create D1 namespace");
    run_linux_command(
        "ip",
        &[
            "link",
            "add",
            &host_veth,
            "type",
            "veth",
            "peer",
            "name",
            &donor_veth,
        ],
        "create D1 veth pair",
    );
    run_linux_command(
        "ip",
        &["link", "set", &donor_veth, "netns", &namespace],
        "move donor veth into namespace",
    );
    let host_cidr = format!("{host_ip}/30");
    let donor_cidr = format!("{donor_ip}/30");
    run_linux_command(
        "ip",
        &["addr", "add", &host_cidr, "dev", &host_veth],
        "address receiver veth",
    );
    run_linux_command(
        "ip",
        &["link", "set", "dev", &host_veth, "up"],
        "bring receiver veth up",
    );
    run_linux_command(
        "ip",
        &[
            "-n",
            &namespace,
            "addr",
            "add",
            &donor_cidr,
            "dev",
            &donor_veth,
        ],
        "address donor veth",
    );
    run_linux_command(
        "ip",
        &["-n", &namespace, "link", "set", "lo", "up"],
        "bring donor loopback up",
    );
    run_linux_command(
        "ip",
        &["-n", &namespace, "link", "set", "dev", &donor_veth, "up"],
        "bring donor veth up",
    );
    let decoy_cidr = format!("{decoy_ip}/32");
    run_linux_command(
        "ip",
        &["-n", &namespace, "route", "add", "unreachable", &decoy_cidr],
        "plant unreachable advertised route",
    );

    let root = unique_tmp("bond-direct-ip-netns");
    let receiver_source = root.join("receiver-source/payload.bin");
    let donor_source = root.join("donor-source/payload.bin");
    let dest = root.join("dest");
    let payload = (0..(64 * 1024 + 173u32))
        .map(|index| (index.wrapping_mul(67) % 251) as u8)
        .collect::<Vec<_>>();
    write_file(&receiver_source, &payload);
    write_file(&donor_source, &payload);
    std::fs::create_dir_all(&dest).expect("create bonded destination");

    let listen = format!("{host_ip}:0");
    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .env("ATP_BOND_TRACE", "1")
        .arg("bond-recv")
        .arg(&dest)
        .arg(&receiver_source)
        .args([
            "--listen",
            &listen,
            "--expect-donors",
            "1",
            "--udp-bind",
            "0.0.0.0",
            "--udp-advertise",
            decoy_ip,
            "--udp-advertise",
            &host_ip,
            "--workers",
            "2",
            "--max-block-size",
            "65536",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn direct-IP bonded receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let (listen_addr, mut receiver_lines) = wait_for_bonded_listen_addr(&receiver_stderr);
    assert_eq!(
        listen_addr.ip().to_string(),
        host_ip,
        "receiver must report the concrete veth control address"
    );

    let packets_before = linux_interface_counter(&host_veth, "rx_packets");
    let donor = Command::new("ip")
        .args(["netns", "exec", &namespace, "env", "ATP_BOND_TRACE=1"])
        .arg(env!("CARGO_BIN_EXE_atp"))
        .arg("bond-donate")
        .arg(&donor_source)
        .args([
            "--to",
            &listen_addr.to_string(),
            "--workers",
            "2",
            "--max-block-size",
            "65536",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn namespaced direct-IP bonded donor");
    let donor = wait_with_timeout(donor, "namespaced direct-IP bonded donor");
    if !donor.status.success() {
        receiver.kill_and_wait();
        panic!(
            "namespaced direct-IP bonded donor failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&donor.stdout),
            String::from_utf8_lossy(&donor.stderr)
        );
    }

    let receiver = wait_with_timeout(receiver.into_inner(), "direct-IP bonded receiver");
    receiver_lines.extend(receiver_stderr.into_iter());
    assert!(
        receiver.status.success(),
        "direct-IP bonded receiver failed; stdout: {}; trace lines: {:?}",
        String::from_utf8_lossy(&receiver.stdout),
        receiver_lines
    );

    let donor_report = parse_cli_json(&donor, "namespaced direct-IP bonded donor");
    let receiver_report = parse_cli_json(&receiver, "direct-IP bonded receiver");
    assert_eq!(donor_report["committed"], serde_json::json!(true));
    assert_eq!(receiver_report["committed"], serde_json::json!(true));
    assert_eq!(receiver_report["enrolled_donors"], serde_json::json!(1));
    assert!(
        receiver_report["donor_ingress"][0]["symbols_accepted"]
            .as_u64()
            .is_some_and(|accepted| accepted > 0),
        "receiver must report positive ingress from the namespaced donor: {receiver_report}"
    );

    let selected_endpoints = donor_report["receiver_endpoints"]
        .as_array()
        .expect("donor receiver_endpoints array")
        .iter()
        .map(|value| {
            value
                .as_str()
                .expect("receiver endpoint string")
                .parse::<SocketAddr>()
                .expect("receiver endpoint socket address")
        })
        .collect::<Vec<_>>();
    let expected_ip: std::net::IpAddr = host_ip.parse().expect("receiver veth IP");
    assert!(
        !selected_endpoints.is_empty(),
        "donor must report its selected UDP fanout endpoints"
    );
    assert!(
        selected_endpoints
            .iter()
            .all(|endpoint| endpoint.ip() == expected_ip),
        "donor selected endpoints must stay on the control-affine veth IP: {selected_endpoints:?}"
    );
    assert!(
        selected_endpoints
            .iter()
            .all(|endpoint| endpoint.ip().to_string() != decoy_ip),
        "planted unreachable decoy must never become a spray endpoint: {selected_endpoints:?}"
    );

    let donor_trace = String::from_utf8_lossy(&donor.stderr);
    assert!(
        donor_trace.contains("endpoint_path_selected")
            && donor_trace.contains("reason=control-path-affinity")
            && donor_trace.contains(&host_ip)
            && donor_trace.contains(decoy_ip),
        "donor trace must record advertised and selected path sets: {donor_trace}"
    );
    let admission_line = receiver_lines
        .iter()
        .find(|line| line.contains("receiver: donor_admitted "))
        .unwrap_or_else(|| panic!("receiver admission trace missing: {receiver_lines:?}"));
    let admission_json = admission_line
        .split_once("receiver: donor_admitted ")
        .expect("receiver admission trace marker")
        .1;
    let admission: serde_json::Value =
        serde_json::from_str(admission_json).expect("receiver admission trace JSON");
    let advertised_endpoints = admission["receiver_udp_endpoints"]
        .as_array()
        .expect("admission receiver_udp_endpoints array");
    assert!(
        advertised_endpoints.iter().any(|endpoint| endpoint
            .as_str()
            .is_some_and(|value| value.starts_with(&host_ip))),
        "receiver admission must advertise its reachable veth IP: {admission}"
    );
    assert!(
        advertised_endpoints.iter().any(|endpoint| {
            endpoint
                .as_str()
                .is_some_and(|value| value.starts_with(decoy_ip))
        }),
        "receiver admission must carry the planted decoy so donor filtering is causal: {admission}"
    );

    let packets_after = linux_interface_counter(&host_veth, "rx_packets");
    assert!(
        packets_after > packets_before,
        "real control/UDP traffic must cross the receiver veth: before={packets_before}, after={packets_after}"
    );
    assert_eq!(
        std::fs::read(dest.join("payload.bin")).expect("read committed direct-IP payload"),
        payload
    );
    assert!(
        staging_dirs(&dest).is_empty(),
        "successful direct-IP bonded transfer left staging directories: {:?}",
        staging_dirs(&dest)
    );
}

/// H2 acceptance: three independent donor namespaces feed one receiver across
/// three veth pairs. Every donor leg has real kernel `netem` loss and delay,
/// while the receiver advertises all three routed addresses. A successful run
/// therefore proves that endpoint affinity, N-donor enrollment, loss recovery,
/// and the atomic commit path compose across real sockets rather than only in
/// the in-process loopback model.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root plus iproute2 network-namespace, veth, and netem support"]
fn bond_three_donor_netns_commits_under_per_donor_loss() {
    let uid = run_linux_command("id", &["-u"], "query effective uid");
    assert_eq!(
        String::from_utf8_lossy(&uid.stdout).trim(),
        "0",
        "explicit H2 netns acceptance requires root/CAP_NET_ADMIN"
    );
    let _ = run_linux_command("ip", &["-Version"], "query iproute2 version");
    let _ = run_linux_command("tc", &["-Version"], "query tc version");

    struct Leg {
        namespace: String,
        host_veth: String,
        donor_veth: String,
        host_ip: String,
        donor_ip: String,
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos() as u64;
    let pid = std::process::id();
    let slot = (nanos ^ u64::from(pid)) % (2 * 256 * 16);
    let second_octet = 18 + slot / (256 * 16);
    let remainder = slot % (256 * 16);
    let third_octet = remainder / 16;
    let fourth_octet = (remainder % 16) * 16;
    let suffix = format!("{:04x}{:02x}", pid % 65_536, nanos % 256);

    let mut legs = Vec::new();
    let mut netns_guards = Vec::new();
    let loss_rates = ["5%", "7%", "9%"];
    let delays = ["2ms", "3ms", "4ms"];
    for index in 0..3u64 {
        let namespace = format!("atph2{index}-{suffix}");
        let host_veth = format!("ah2h{index}{suffix}");
        let donor_veth = format!("ah2d{index}{suffix}");
        let subnet_base = fourth_octet + index * 4;
        let host_ip = format!("198.{second_octet}.{third_octet}.{}", subnet_base + 1);
        let donor_ip = format!("198.{second_octet}.{third_octet}.{}", subnet_base + 2);

        run_linux_command(
            "ip",
            &["netns", "add", &namespace],
            "create H2 donor namespace",
        );
        netns_guards.push(LinuxNetnsGuard {
            namespace: namespace.clone(),
            host_veth: host_veth.clone(),
        });
        run_linux_command(
            "ip",
            &[
                "link",
                "add",
                &host_veth,
                "type",
                "veth",
                "peer",
                "name",
                &donor_veth,
            ],
            "create H2 veth pair",
        );
        run_linux_command(
            "ip",
            &["link", "set", &donor_veth, "netns", &namespace],
            "move H2 donor veth into namespace",
        );
        let host_cidr = format!("{host_ip}/30");
        let donor_cidr = format!("{donor_ip}/30");
        run_linux_command(
            "ip",
            &["addr", "add", &host_cidr, "dev", &host_veth],
            "address H2 receiver veth",
        );
        run_linux_command(
            "ip",
            &["link", "set", "dev", &host_veth, "up"],
            "bring H2 receiver veth up",
        );
        run_linux_command(
            "ip",
            &[
                "-n",
                &namespace,
                "addr",
                "add",
                &donor_cidr,
                "dev",
                &donor_veth,
            ],
            "address H2 donor veth",
        );
        run_linux_command(
            "ip",
            &["-n", &namespace, "link", "set", "lo", "up"],
            "bring H2 donor loopback up",
        );
        run_linux_command(
            "ip",
            &["-n", &namespace, "link", "set", "dev", &donor_veth, "up"],
            "bring H2 donor veth up",
        );
        run_linux_command(
            "ip",
            &[
                "netns",
                "exec",
                &namespace,
                "tc",
                "qdisc",
                "add",
                "dev",
                &donor_veth,
                "root",
                "netem",
                "loss",
                loss_rates[index as usize],
                "delay",
                delays[index as usize],
            ],
            "attach H2 donor-side netem",
        );
        run_linux_command(
            "tc",
            &[
                "qdisc",
                "add",
                "dev",
                &host_veth,
                "root",
                "netem",
                "loss",
                loss_rates[index as usize],
                "delay",
                delays[index as usize],
            ],
            "attach H2 receiver-side netem",
        );

        legs.push(Leg {
            namespace,
            host_veth,
            donor_veth,
            host_ip,
            donor_ip,
        });
    }

    let root = unique_tmp("bond-three-donor-netns");
    let receiver_source = root.join("receiver-source/payload.bin");
    let dest = root.join("dest");
    let payload = (0..(1024 * 1024 + 173u32))
        .map(|index| (index.wrapping_mul(71) % 251) as u8)
        .collect::<Vec<_>>();
    write_file(&receiver_source, &payload);
    std::fs::create_dir_all(&dest).expect("create H2 bonded destination");
    let donor_sources = (0..3)
        .map(|index| {
            let source = root.join(format!("donor-{index}-source/payload.bin"));
            write_file(&source, &payload);
            source
        })
        .collect::<Vec<_>>();

    let mut receiver_command = Command::new(env!("CARGO_BIN_EXE_atp"));
    receiver_command
        .env("ATP_BOND_TRACE", "1")
        .arg("bond-recv")
        .arg(&dest)
        .arg(&receiver_source)
        .args([
            "--listen",
            "0.0.0.0:0",
            "--expect-donors",
            "3",
            "--udp-bind",
            "0.0.0.0",
        ]);
    for leg in &legs {
        receiver_command.arg("--udp-advertise").arg(&leg.host_ip);
    }
    let receiver = receiver_command
        .args([
            "--workers",
            "3",
            "--max-block-size",
            "65536",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn H2 bonded receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let (listen_addr, mut receiver_lines) = wait_for_bonded_listen_addr(&receiver_stderr);
    assert!(
        listen_addr.ip().is_unspecified(),
        "multi-interface H2 receiver must bind wildcard control address: {listen_addr}"
    );

    let packets_before = legs
        .iter()
        .map(|leg| linux_interface_counter(&leg.host_veth, "rx_packets"))
        .collect::<Vec<_>>();
    let mut donor_guards = Vec::new();
    for (index, leg) in legs.iter().enumerate() {
        let control = SocketAddr::new(
            leg.host_ip.parse().expect("H2 receiver-side veth IP"),
            listen_addr.port(),
        );
        let donor = Command::new("ip")
            .args(["netns", "exec", &leg.namespace, "env", "ATP_BOND_TRACE=1"])
            .arg(env!("CARGO_BIN_EXE_atp"))
            .arg("bond-donate")
            .arg(&donor_sources[index])
            .args([
                "--to",
                &control.to_string(),
                "--workers",
                "3",
                "--max-block-size",
                "65536",
                "--rq-auth-key-hex",
                VALID_KEY_HEX,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("spawn H2 donor {index}: {error}"));
        let mut donor = ChildKillGuard::new(donor);
        let donor_stderr = spawn_stderr_reader(donor.child_mut());
        donor_guards.push((donor, donor_stderr));
    }

    let deadline = Instant::now() + Duration::from_secs(120);
    let donor_outputs = donor_guards
        .into_iter()
        .enumerate()
        .map(|(index, (donor, donor_stderr))| {
            let output = wait_with_deadline(
                donor.into_inner(),
                &format!("H2 namespaced donor {index}"),
                deadline,
            );
            let trace_lines = donor_stderr.into_iter().collect::<Vec<_>>();
            (output, trace_lines)
        })
        .collect::<Vec<_>>();
    for (index, (donor, trace_lines)) in donor_outputs.iter().enumerate() {
        if !donor.status.success() {
            receiver.kill_and_wait();
            panic!(
                "H2 namespaced donor {index} failed; stdout: {}; trace lines: {:?}",
                String::from_utf8_lossy(&donor.stdout),
                trace_lines
            );
        }
    }

    let receiver = wait_with_deadline(
        receiver.into_inner(),
        "H2 three-donor bonded receiver",
        deadline,
    );
    receiver_lines.extend(receiver_stderr.into_iter());
    assert!(
        receiver.status.success(),
        "H2 bonded receiver failed; stdout: {}; trace lines: {:?}",
        String::from_utf8_lossy(&receiver.stdout),
        receiver_lines
    );

    let mut assigned_indices = Vec::new();
    for (index, (donor, trace_lines)) in donor_outputs.iter().enumerate() {
        let report = parse_cli_json(donor, &format!("H2 namespaced donor {index}"));
        assert_eq!(report["committed"], serde_json::json!(true));
        assert_eq!(report["sha_ok"], serde_json::json!(true));
        assert_eq!(report["merkle_ok"], serde_json::json!(true));
        assert_eq!(report["donor_count"], serde_json::json!(3));
        assert!(
            report["symbols_sent"]
                .as_u64()
                .is_some_and(|symbols| symbols > 0),
            "H2 donor {index} must send real symbols: {report}"
        );
        assigned_indices.push(
            report["donor_index"]
                .as_u64()
                .expect("H2 donor_index report"),
        );

        let selected_endpoints = report["receiver_endpoints"]
            .as_array()
            .expect("H2 donor receiver_endpoints array")
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .expect("H2 receiver endpoint string")
                    .parse::<SocketAddr>()
                    .expect("H2 receiver endpoint socket address")
            })
            .collect::<Vec<_>>();
        let expected_ip = legs[index]
            .host_ip
            .parse::<std::net::IpAddr>()
            .expect("H2 expected receiver IP");
        assert!(
            !selected_endpoints.is_empty()
                && selected_endpoints
                    .iter()
                    .all(|endpoint| endpoint.ip() == expected_ip),
            "H2 donor {index} must retain only its control-affine path: {selected_endpoints:?}"
        );

        let donor_trace = trace_lines.join("\n");
        assert!(
            donor_trace.contains("endpoint_path_selected")
                && donor_trace.contains("reason=control-path-affinity")
                && legs.iter().all(|leg| donor_trace.contains(&leg.host_ip)),
            "H2 donor {index} trace must show all advertised paths and its selected path: {donor_trace}"
        );
    }
    assigned_indices.sort_unstable();
    assert_eq!(assigned_indices, vec![0, 1, 2]);

    let receiver_report = parse_cli_json(&receiver, "H2 three-donor bonded receiver");
    assert_eq!(receiver_report["committed"], serde_json::json!(true));
    assert_eq!(receiver_report["enrolled_donors"], serde_json::json!(3));
    assert!(
        receiver_report["symbols_accepted"]
            .as_u64()
            .is_some_and(|symbols| symbols > 0),
        "H2 receiver must accept real symbols: {receiver_report}"
    );
    let ingress = receiver_report["donor_ingress"]
        .as_array()
        .expect("H2 donor_ingress array");
    assert_eq!(ingress.len(), 3, "every H2 donor must appear in ingress");
    let mut ingress_indices = Vec::new();
    for row in ingress {
        ingress_indices.push(row["donor_index"].as_u64().expect("H2 ingress donor index"));
        assert!(
            row["symbols_accepted"]
                .as_u64()
                .is_some_and(|symbols| symbols > 0),
            "every H2 donor must contribute novel accepted symbols: {row}"
        );
    }
    ingress_indices.sort_unstable();
    assert_eq!(ingress_indices, vec![0, 1, 2]);

    for (index, leg) in legs.iter().enumerate() {
        let packets_after = linux_interface_counter(&leg.host_veth, "rx_packets");
        assert!(
            packets_after > packets_before[index],
            "H2 donor {index} traffic must cross {}: before={}, after={packets_after}",
            leg.host_veth,
            packets_before[index]
        );
        let dropped = linux_tc_dropped_packets(&leg.namespace, &leg.donor_veth);
        assert!(
            dropped > 0,
            "H2 donor {index} netem leg ({} -> {}, loss {}) must drop real packets",
            leg.donor_ip,
            leg.host_ip,
            loss_rates[index]
        );
    }

    let committed = std::fs::read(dest.join("payload.bin")).expect("read H2 committed payload");
    assert_eq!(committed, payload, "H2 commit must be byte-identical");
    assert_eq!(
        Sha256::digest(&committed),
        Sha256::digest(&payload),
        "H2 committed payload SHA-256 must match the source"
    );
    assert!(
        staging_dirs(&dest).is_empty(),
        "successful H2 transfer left staging directories: {:?}",
        staging_dirs(&dest)
    );

    // Keep the guards visibly live until every counter and qdisc assertion has
    // completed; their Drop impl performs the only namespace cleanup.
    assert_eq!(netns_guards.len(), 3);
}

#[cfg(windows)]
#[test]
fn atp_dry_run_rejects_non_unicode_windows_source_names() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let root = WindowsTestRoot::new("windows-non-unicode");
    let source = root.join("source");
    std::fs::create_dir_all(&source).expect("create source dir");
    let invalid_name = OsString::from_wide(&[0xd800, b'.' as u16, b'b' as u16]);
    std::fs::write(source.join(invalid_name), b"must not be aliased")
        .expect("create non-Unicode source path");

    let output = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("send")
        .arg(&source)
        .arg("127.0.0.1:9")
        .arg("--dry-run")
        .output()
        .expect("run atp dry-run");
    assert!(
        !output.status.success(),
        "non-Unicode source must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("not valid Unicode"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(windows)]
#[test]
fn windows_tcp_round_trips_nested_zero_large_and_replacement_files() {
    let root = WindowsTestRoot::new("windows-tcp-tree");
    let source = root.join("source");
    let dest = root.join("dest");
    let nested = source.join("nested/deeper");
    std::fs::create_dir_all(&nested).expect("create nested source tree");
    std::fs::create_dir_all(dest.join("source/nested")).expect("create destination tree");

    let tiny = b"windows tcp nested payload";
    let replacement = b"authoritative replacement bytes";
    let large = windows_payload(16 * 1024 * 1024 + 37, 65_537);
    write_file(&source.join("tiny.txt"), tiny);
    write_file(&nested.join("large.bin"), &large);
    write_file(&source.join("nested/replace.txt"), replacement);
    write_file(&source.join("nested/empty.bin"), b"");
    write_file(
        &dest.join("source/nested/replace.txt"),
        b"stale destination bytes that must be replaced",
    );

    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("recv")
        .arg(&dest)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "tcp",
            "--once",
            "--no-delta",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows TCP receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let listen_addr = wait_for_tcp_listen_addr(&receiver_stderr);

    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("send")
        .arg(&source)
        .arg(listen_addr.to_string())
        .args(["--transport", "tcp", "--no-delta"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows TCP sender");
    let sender = wait_with_timeout(sender, "Windows TCP sender");
    if !sender.status.success() {
        receiver.kill_and_wait();
        panic!(
            "Windows TCP sender failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&sender.stdout),
            String::from_utf8_lossy(&sender.stderr)
        );
    }
    let receiver = wait_with_timeout(receiver.into_inner(), "Windows TCP receiver");
    assert!(
        receiver.status.success(),
        "Windows TCP receiver failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&receiver.stdout),
        String::from_utf8_lossy(&receiver.stderr)
    );

    let expected_bytes =
        u64::try_from(tiny.len() + replacement.len() + large.len()).expect("fixture size fits u64");
    let sender_report = parse_cli_json(&sender, "Windows TCP sender");
    let receiver_report = parse_cli_json(&receiver, "Windows TCP receiver");
    assert_eq!(sender_report["transport"], serde_json::json!("tcp"));
    assert_eq!(sender_report["committed"], serde_json::json!(true));
    assert_eq!(
        sender_report["bytes_sent"],
        serde_json::json!(expected_bytes)
    );
    assert_eq!(receiver_report["transport"], serde_json::json!("tcp"));
    assert_eq!(receiver_report["committed"], serde_json::json!(true));
    assert_eq!(
        receiver_report["bytes_received"],
        serde_json::json!(expected_bytes)
    );

    assert_eq!(
        std::fs::read(dest.join("source/tiny.txt")).expect("read nested tiny file"),
        tiny
    );
    assert_eq!(
        std::fs::read(dest.join("source/nested/deeper/large.bin")).expect("read nested large file"),
        large
    );
    assert_eq!(
        std::fs::read(dest.join("source/nested/replace.txt")).expect("read replacement file"),
        replacement
    );
    assert_eq!(
        std::fs::metadata(dest.join("source/nested/empty.bin"))
            .expect("stat zero-byte file")
            .len(),
        0
    );
    assert!(
        staging_dirs(&dest).is_empty(),
        "successful TCP transfer left staging directories: {:?}",
        staging_dirs(&dest)
    );
}

#[cfg(windows)]
#[test]
fn windows_tcp_default_delta_repairs_stale_destination_without_legacy_state() {
    let root = WindowsTestRoot::new("windows-tcp-default-delta");
    let source = root.join("source/delta-default.bin");
    let dest = root.join("dest");
    let mut expected = windows_payload(3 * 1024 * 1024 + 73, 131_071);
    write_file(&source, &expected);

    let (first_sender, first_receiver) = run_windows_tcp_transfer(&source, &dest, false);
    let first_sender_report = parse_cli_json(&first_sender, "initial Windows TCP delta sender");
    let first_receiver_report =
        parse_cli_json(&first_receiver, "initial Windows TCP delta receiver");
    let logical_bytes = u64::try_from(expected.len()).expect("delta fixture length fits u64");
    assert_eq!(first_sender_report["transport"], serde_json::json!("tcp"));
    assert_eq!(first_sender_report["committed"], serde_json::json!(true));
    assert_eq!(first_sender_report["sha_ok"], serde_json::json!(true));
    assert_eq!(first_sender_report["merkle_ok"], serde_json::json!(true));
    assert_eq!(
        first_sender_report["bytes_sent"],
        serde_json::json!(logical_bytes),
        "an empty destination must receive the complete initial object"
    );
    assert_eq!(first_receiver_report["committed"], serde_json::json!(true));

    let received = dest.join("delta-default.bin");
    assert_file_bytes_and_hash(&received, &expected, "initial default-delta payload");
    let legacy_state_dir = dest.join(".asupersync-atp-delta-v1");
    assert!(
        !legacy_state_dir.exists(),
        "metadata-preserving default unexpectedly created legacy plaintext delta state at {}",
        legacy_state_dir.display()
    );

    for byte in &mut expected[1024 * 1024 + 19..1024 * 1024 + 4096 + 19] {
        *byte ^= 0xa5;
    }
    std::fs::write(&source, &expected).expect("write edited default-delta source");
    let (edited_sender, edited_receiver) = run_windows_tcp_transfer(&source, &dest, false);
    let edited_sender_report = parse_cli_json(&edited_sender, "edited Windows TCP delta sender");
    let edited_receiver_report =
        parse_cli_json(&edited_receiver, "edited Windows TCP delta receiver");
    let edited_bytes = edited_sender_report["bytes_sent"]
        .as_u64()
        .expect("edited delta sender bytes_sent");
    assert!(
        edited_bytes > 0 && edited_bytes < logical_bytes,
        "default TCP delta did not reuse the stale destination; report: {edited_sender_report}"
    );
    assert_eq!(edited_sender_report["committed"], serde_json::json!(true));
    assert_eq!(edited_sender_report["sha_ok"], serde_json::json!(true));
    assert_eq!(edited_sender_report["merkle_ok"], serde_json::json!(true));
    assert_eq!(
        edited_receiver_report["bytes_received"],
        serde_json::json!(edited_bytes)
    );
    assert_file_bytes_and_hash(&received, &expected, "edited default-delta payload");
    assert!(
        !legacy_state_dir.exists(),
        "live TCP delta unexpectedly materialized legacy plaintext state at {}",
        legacy_state_dir.display()
    );

    let mut stale_destination = expected.clone();
    for byte in &mut stale_destination[2 * 1024 * 1024 + 7..2 * 1024 * 1024 + 2048 + 7] {
        *byte ^= 0x3c;
    }
    std::fs::write(&received, &stale_destination).expect("make committed destination stale");
    assert_ne!(
        sha256_hex(&std::fs::read(&received).expect("read stale destination")),
        sha256_hex(&expected)
    );

    let (repair_sender, repair_receiver) = run_windows_tcp_transfer(&source, &dest, false);
    let repair_sender_report = parse_cli_json(&repair_sender, "repair Windows TCP delta sender");
    let repair_receiver_report =
        parse_cli_json(&repair_receiver, "repair Windows TCP delta receiver");
    let repair_bytes = repair_sender_report["bytes_sent"]
        .as_u64()
        .expect("repair delta sender bytes_sent");
    assert!(
        repair_bytes > 0 && repair_bytes < logical_bytes,
        "default TCP delta did not repair the stale destination incrementally; report: {repair_sender_report}"
    );
    assert_eq!(repair_sender_report["committed"], serde_json::json!(true));
    assert_eq!(repair_sender_report["sha_ok"], serde_json::json!(true));
    assert_eq!(repair_sender_report["merkle_ok"], serde_json::json!(true));
    assert_eq!(
        repair_receiver_report["bytes_received"],
        serde_json::json!(repair_bytes)
    );
    assert_file_bytes_and_hash(&received, &expected, "repaired default-delta payload");
    assert!(
        !legacy_state_dir.exists(),
        "stale-destination repair unexpectedly created legacy plaintext state at {}",
        legacy_state_dir.display()
    );
    assert!(
        staging_dirs(&dest).is_empty(),
        "default delta transfers left staging directories: {:?}",
        staging_dirs(&dest)
    );
}

#[cfg(windows)]
#[test]
fn windows_tcp_preserves_attributes_mtime_typed_symlinks_and_hardlinks() {
    let root = WindowsTestRoot::new("windows-tcp-metadata-links");
    let source = root.join("source");
    let dest = root.join("dest");
    let fixture = create_windows_metadata_fixture(&source);

    let (sender, receiver) = run_windows_tcp_transfer(&source, &dest, true);
    let sender_report = parse_cli_json(&sender, "Windows TCP metadata sender");
    let receiver_report = parse_cli_json(&receiver, "Windows TCP metadata receiver");
    assert_eq!(sender_report["transport"], serde_json::json!("tcp"));
    assert_eq!(sender_report["committed"], serde_json::json!(true));
    assert_eq!(sender_report["sha_ok"], serde_json::json!(true));
    assert_eq!(sender_report["merkle_ok"], serde_json::json!(true));
    assert_eq!(receiver_report["transport"], serde_json::json!("tcp"));
    assert_eq!(receiver_report["committed"], serde_json::json!(true));

    assert_windows_metadata_fixture(&dest.join("source"), &fixture);

    let (update_sender, update_receiver) = run_windows_tcp_transfer(&source, &dest, true);
    let update_sender_report = parse_cli_json(&update_sender, "Windows TCP metadata update sender");
    let update_receiver_report =
        parse_cli_json(&update_receiver, "Windows TCP metadata update receiver");
    assert_eq!(update_sender_report["transport"], serde_json::json!("tcp"));
    assert_eq!(update_sender_report["committed"], serde_json::json!(true));
    assert_eq!(update_sender_report["sha_ok"], serde_json::json!(true));
    assert_eq!(update_sender_report["merkle_ok"], serde_json::json!(true));
    assert_eq!(
        update_receiver_report["transport"],
        serde_json::json!("tcp")
    );
    assert_eq!(update_receiver_report["committed"], serde_json::json!(true));
    assert_windows_metadata_fixture(&dest.join("source"), &fixture);
    assert!(
        staging_dirs(&dest).is_empty(),
        "TCP metadata create/update left staging directories: {:?}",
        staging_dirs(&dest)
    );
}

#[cfg(windows)]
#[test]
fn windows_quic_round_trip_requires_and_accepts_explicit_ca() {
    let root = WindowsTestRoot::new("windows-quic-explicit-ca");
    let cert = root.join("tls/leaf.pem");
    let key = root.join("tls/leaf.key");
    let ca = root.join("tls/ca.pem");
    write_file(&cert, LEAF_CERT_PEM.as_bytes());
    write_file(&key, LEAF_KEY_PEM.as_bytes());
    write_file(&ca, CA_CERT_PEM.as_bytes());

    let source = root.join("source/quic-explicit-ca.bin");
    let dest = root.join("dest");
    let payload = windows_payload(256 * 1024 + 19, 8_191);
    write_file(&source, &payload);
    std::fs::create_dir_all(&dest).expect("create QUIC destination");

    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("recv")
        .arg(&dest)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "quic",
            "--once",
            "--no-delta",
            "--server-cert",
        ])
        .arg(&cert)
        .arg("--server-key")
        .arg(&key)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows QUIC receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let listen_addr = wait_for_quic_listen_addr(&receiver_stderr);

    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("send")
        .arg(&source)
        .arg(listen_addr.to_string())
        .args(["--transport", "quic", "--no-delta", "--ca"])
        .arg(&ca)
        .args(["--server-name", "localhost"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows QUIC sender");
    let sender = wait_with_timeout(sender, "Windows QUIC sender");
    if !sender.status.success() {
        receiver.kill_and_wait();
        panic!(
            "Windows QUIC sender failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&sender.stdout),
            String::from_utf8_lossy(&sender.stderr)
        );
    }
    let receiver = wait_with_timeout(receiver.into_inner(), "Windows QUIC receiver");
    assert!(
        receiver.status.success(),
        "Windows QUIC receiver failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&receiver.stdout),
        String::from_utf8_lossy(&receiver.stderr)
    );

    let sender_report = parse_cli_json(&sender, "Windows QUIC sender");
    let receiver_report = parse_cli_json(&receiver, "Windows QUIC receiver");
    assert_eq!(sender_report["transport"], serde_json::json!("quic"));
    assert_eq!(sender_report["committed"], serde_json::json!(true));
    assert_eq!(sender_report["sha_ok"], serde_json::json!(true));
    assert_eq!(sender_report["merkle_ok"], serde_json::json!(true));
    assert_eq!(receiver_report["transport"], serde_json::json!("quic"));
    assert_eq!(receiver_report["committed"], serde_json::json!(true));
    assert_eq!(
        std::fs::read(dest.join("quic-explicit-ca.bin")).expect("read QUIC payload"),
        payload
    );
    assert!(
        staging_dirs(&dest).is_empty(),
        "successful QUIC transfer left staging directories: {:?}",
        staging_dirs(&dest)
    );
}

#[cfg(windows)]
#[test]
fn windows_quic_preserves_attributes_mtime_typed_symlinks_and_hardlinks() {
    let root = WindowsTestRoot::new("windows-quic-metadata-links");
    let cert = root.join("tls/leaf.pem");
    let key = root.join("tls/leaf.key");
    let ca = root.join("tls/ca.pem");
    write_file(&cert, LEAF_CERT_PEM.as_bytes());
    write_file(&key, LEAF_KEY_PEM.as_bytes());
    write_file(&ca, CA_CERT_PEM.as_bytes());

    let source = root.join("source");
    let dest = root.join("dest");
    let fixture = create_windows_metadata_fixture(&source);
    let (sender, receiver) = run_windows_quic_transfer(&source, &dest, &cert, &key, &ca);
    let sender_report = parse_cli_json(&sender, "Windows QUIC metadata sender");
    let receiver_report = parse_cli_json(&receiver, "Windows QUIC metadata receiver");
    assert_eq!(sender_report["transport"], serde_json::json!("quic"));
    assert_eq!(sender_report["committed"], serde_json::json!(true));
    assert_eq!(sender_report["sha_ok"], serde_json::json!(true));
    assert_eq!(sender_report["merkle_ok"], serde_json::json!(true));
    assert_eq!(receiver_report["transport"], serde_json::json!("quic"));
    assert_eq!(receiver_report["committed"], serde_json::json!(true));

    assert_windows_metadata_fixture(&dest.join("source"), &fixture);

    let (update_sender, update_receiver) =
        run_windows_quic_transfer(&source, &dest, &cert, &key, &ca);
    let update_sender_report =
        parse_cli_json(&update_sender, "Windows QUIC metadata update sender");
    let update_receiver_report =
        parse_cli_json(&update_receiver, "Windows QUIC metadata update receiver");
    assert_eq!(update_sender_report["transport"], serde_json::json!("quic"));
    assert_eq!(update_sender_report["committed"], serde_json::json!(true));
    assert_eq!(update_sender_report["sha_ok"], serde_json::json!(true));
    assert_eq!(update_sender_report["merkle_ok"], serde_json::json!(true));
    assert_eq!(
        update_receiver_report["transport"],
        serde_json::json!("quic")
    );
    assert_eq!(update_receiver_report["committed"], serde_json::json!(true));
    assert_windows_metadata_fixture(&dest.join("source"), &fixture);
    assert!(
        staging_dirs(&dest).is_empty(),
        "QUIC metadata create/update left staging directories: {:?}",
        staging_dirs(&dest)
    );
}

#[cfg(windows)]
#[test]
fn windows_quic_rejects_private_ca_when_sender_omits_ca() {
    let root = WindowsTestRoot::new("windows-quic-missing-ca");
    let cert = root.join("tls/leaf.pem");
    let key = root.join("tls/leaf.key");
    write_file(&cert, LEAF_CERT_PEM.as_bytes());
    write_file(&key, LEAF_KEY_PEM.as_bytes());

    let source = root.join("source/missing-ca.bin");
    let dest = root.join("dest");
    let payload = windows_payload(64 * 1024 + 17, 8_191);
    write_file(&source, &payload);
    std::fs::create_dir_all(&dest).expect("create missing-CA destination");

    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("recv")
        .arg(&dest)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "quic",
            "--once",
            "--no-delta",
            "--listen-timeout-ms",
            "4000",
            "--quic-handshake-timeout-ms",
            "1500",
            "--server-cert",
        ])
        .arg(&cert)
        .arg("--server-key")
        .arg(&key)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows QUIC receiver for missing-CA rejection");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let listen_addr = wait_for_quic_listen_addr(&receiver_stderr);

    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("send")
        .arg(&source)
        .arg(listen_addr.to_string())
        .args([
            "--transport",
            "quic",
            "--no-delta",
            "--quic-handshake-timeout-ms",
            "1500",
            "--server-name",
            "localhost",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows QUIC sender without private CA");
    let sender = wait_with_timeout(sender, "Windows QUIC sender without CA");
    receiver.kill_and_wait();
    assert!(
        !sender.status.success(),
        "QUIC sender trusted a private CA without --ca; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&sender.stdout),
        String::from_utf8_lossy(&sender.stderr)
    );
    let diagnostics = format!(
        "{}\n{}",
        String::from_utf8_lossy(&sender.stdout),
        String::from_utf8_lossy(&sender.stderr)
    )
    .to_ascii_lowercase();
    assert!(
        diagnostics.contains("certificate")
            || diagnostics.contains("issuer")
            || diagnostics.contains("unknown ca")
            || diagnostics.contains("trust"),
        "missing-CA failure was not attributed to certificate trust: {diagnostics}"
    );
    assert!(
        !dest.join("missing-ca.bin").exists(),
        "missing-CA transfer wrote destination bytes"
    );
    assert!(
        staging_dirs(&dest).is_empty(),
        "missing-CA rejection left staging directories: {:?}",
        staging_dirs(&dest)
    );
}

#[cfg(windows)]
#[test]
fn windows_rq_round_trip_uses_real_udp_datagrams() {
    let root = WindowsTestRoot::new("windows-rq-real-udp");
    let source = root.join("source/rq-real-udp.bin");
    let dest = root.join("dest");
    let payload = windows_payload(2 * 1024 * 1024 + 101, 131_071);
    write_file(&source, &payload);
    std::fs::create_dir_all(&dest).expect("create RQ destination");

    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("recv")
        .arg(&dest)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "rq",
            "--once",
            "--no-delta",
            "--repair-overhead",
            "1.10",
            "--rq-round0-loss-pct",
            "2",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows RQ receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let listen_addr = wait_for_rq_listen_addr(&receiver_stderr);

    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("send")
        .arg(&source)
        .arg(listen_addr.to_string())
        .args([
            "--transport",
            "rq",
            "--no-delta",
            "--streams",
            "1",
            "--repair-overhead",
            "1.10",
            "--rq-round0-loss-pct",
            "2",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows RQ sender");
    let sender = wait_with_timeout(sender, "Windows RQ sender");
    if !sender.status.success() {
        receiver.kill_and_wait();
        panic!(
            "Windows RQ sender failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&sender.stdout),
            String::from_utf8_lossy(&sender.stderr)
        );
    }
    let receiver = wait_with_timeout(receiver.into_inner(), "Windows RQ receiver");
    assert!(
        receiver.status.success(),
        "Windows RQ receiver failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&receiver.stdout),
        String::from_utf8_lossy(&receiver.stderr)
    );

    let sender_report = parse_cli_json(&sender, "Windows RQ sender");
    let receiver_report = parse_cli_json(&receiver, "Windows RQ receiver");
    let symbols_sent = sender_report["symbols_sent"]
        .as_u64()
        .expect("RQ sender symbols_sent counter");
    let udp_datagrams = sender_report["udp_send_acceleration"]["datagrams"]
        .as_u64()
        .expect("RQ sender UDP datagram counter");
    let udp_payload_bytes = sender_report["udp_send_acceleration"]["payload_bytes"]
        .as_u64()
        .expect("RQ sender UDP payload counter");
    let symbols_accepted = receiver_report["symbols_accepted"]
        .as_u64()
        .expect("RQ receiver symbols_accepted counter");
    assert!(symbols_sent > 0, "RQ sender report: {sender_report}");
    assert!(udp_datagrams > 0, "RQ sender report: {sender_report}");
    assert!(udp_payload_bytes > 0, "RQ sender report: {sender_report}");
    assert!(
        symbols_accepted > 0,
        "RQ receiver report: {receiver_report}"
    );
    assert_eq!(sender_report["transport"], serde_json::json!("rq"));
    assert_eq!(sender_report["committed"], serde_json::json!(true));
    assert_eq!(receiver_report["transport"], serde_json::json!("rq"));
    assert_eq!(receiver_report["committed"], serde_json::json!(true));
    assert_eq!(
        std::fs::read(dest.join("rq-real-udp.bin")).expect("read RQ payload"),
        payload
    );
    assert!(
        staging_dirs(&dest).is_empty(),
        "successful RQ transfer left staging directories: {:?}",
        staging_dirs(&dest)
    );
}

#[cfg(windows)]
#[test]
fn windows_rq_preserves_attributes_mtime_and_updates_readonly_destination() {
    let root = WindowsTestRoot::new("windows-rq-metadata-contract");
    let source = root.join("source");
    let dest = root.join("dest");
    let readonly_payload = windows_payload(1021, 257);
    let peer_payload = windows_payload(2039, 509);
    let readonly_source = source.join("packed/readonly-small.bin");
    write_file(&readonly_source, &readonly_payload);
    set_windows_readonly_hidden_and_mtime(&readonly_source);
    write_file(&source.join("packed/peer-small.bin"), &peer_payload);
    // Root and non-empty-directory metadata are separate wire records; apply
    // them only after populating descendants so the receiver must replay them
    // deepest-first/root-last on both initial and update passes.
    set_windows_readonly_hidden_and_mtime(&source.join("packed"));
    set_windows_readonly_hidden_and_mtime(&source);

    let dry_run = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("send")
        .arg(&source)
        .arg("127.0.0.1:9")
        .args(["--transport", "rq", "--dry-run"])
        .output()
        .expect("run Windows RQ metadata dry-run");
    assert!(
        dry_run.status.success(),
        "Windows RQ metadata dry-run failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&dry_run.stdout),
        String::from_utf8_lossy(&dry_run.stderr)
    );
    assert!(
        !dest.exists(),
        "RQ metadata dry-run mutated the destination"
    );

    let received_root = dest.join("source");
    let received_readonly = received_root.join("packed/readonly-small.bin");
    let received_peer = received_root.join("packed/peer-small.bin");
    for pass in ["initial", "readonly destination update"] {
        let (sender, receiver) = run_windows_rq_metadata_transfer(&source, &dest);
        let sender_report = parse_cli_json(&sender, &format!("{pass} Windows RQ metadata sender"));
        let receiver_report =
            parse_cli_json(&receiver, &format!("{pass} Windows RQ metadata receiver"));
        assert_eq!(sender_report["transport"], serde_json::json!("rq"));
        assert_eq!(sender_report["committed"], serde_json::json!(true));
        assert_eq!(sender_report["sha_ok"], serde_json::json!(true));
        assert_eq!(sender_report["merkle_ok"], serde_json::json!(true));
        assert_eq!(receiver_report["transport"], serde_json::json!("rq"));
        assert_eq!(receiver_report["committed"], serde_json::json!(true));
        assert!(
            sender_report["udp_send_acceleration"]["datagrams"]
                .as_u64()
                .is_some_and(|datagrams| datagrams > 0),
            "{pass} RQ metadata transfer did not exercise UDP: {sender_report}"
        );
        assert_file_bytes_and_hash(
            &received_readonly,
            &readonly_payload,
            &format!("{pass} RQ packed readonly member"),
        );
        assert_windows_readonly_hidden_and_mtime(&received_readonly);
        assert_file_bytes_and_hash(
            &received_peer,
            &peer_payload,
            &format!("{pass} RQ packed peer member"),
        );
        assert_windows_readonly_hidden_and_mtime(&received_root);
        assert_windows_readonly_hidden_and_mtime(&received_root.join("packed"));
        assert!(
            staging_dirs(&dest).is_empty(),
            "{pass} RQ metadata transfer left staging directories: {:?}",
            staging_dirs(&dest)
        );
    }
}

#[cfg(windows)]
#[test]
fn windows_quic_peer_cancellation_rolls_back_and_reclaims_staging() {
    let root = WindowsTestRoot::new("windows-quic-cancel-cleanup");
    let cert = root.join("tls/leaf.pem");
    let key = root.join("tls/leaf.key");
    let ca = root.join("tls/ca.pem");
    write_file(&cert, LEAF_CERT_PEM.as_bytes());
    write_file(&key, LEAF_KEY_PEM.as_bytes());
    write_file(&ca, CA_CERT_PEM.as_bytes());

    let source = root.join("source/cancel.bin");
    let dest = root.join("dest");
    let payload = windows_payload(4 * 1024 * 1024 + 23, 524_287);
    write_file(&source, &payload);
    std::fs::create_dir_all(&dest).expect("create cancellation destination");
    let sentinel = b"preexisting destination must survive cancellation";
    write_file(&dest.join("cancel.bin"), sentinel);

    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("recv")
        .arg(&dest)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "quic",
            "--once",
            "--no-delta",
            "--server-cert",
        ])
        .arg(&cert)
        .arg("--server-key")
        .arg(&key)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cancellable Windows QUIC receiver");
    let mut receiver = ChildKillGuard::new(receiver);
    let receiver_stderr = spawn_stderr_reader(receiver.child_mut());
    let listen_addr = wait_for_quic_listen_addr(&receiver_stderr);

    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("send")
        .arg(&source)
        .arg(listen_addr.to_string())
        .args([
            "--transport",
            "quic",
            "--no-delta",
            "--bwlimit",
            "65536",
            "--ca",
        ])
        .arg(&ca)
        .args(["--server-name", "localhost"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cancellable Windows QUIC sender");
    let mut sender = ChildKillGuard::new(sender);

    let staging = wait_for_staging_dir(&dest, "Windows QUIC receiver");
    assert!(
        sender
            .child_mut()
            .try_wait()
            .expect("poll Windows QUIC sender before cancellation")
            .is_none(),
        "sender completed before cancellation after staging appeared at {}",
        staging.display()
    );
    sender
        .child_mut()
        .kill()
        .expect("terminate in-flight Windows QUIC sender");
    let sender = wait_with_timeout(sender.into_inner(), "cancelled Windows QUIC sender");
    assert!(
        !sender.status.success(),
        "cancelled sender unexpectedly succeeded; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&sender.stdout),
        String::from_utf8_lossy(&sender.stderr)
    );

    let receiver = wait_with_timeout(
        receiver.into_inner(),
        "Windows QUIC receiver after peer cancellation",
    );
    assert!(
        !receiver.status.success(),
        "receiver unexpectedly committed a cancelled transfer; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&receiver.stdout),
        String::from_utf8_lossy(&receiver.stderr)
    );
    assert_eq!(
        std::fs::read(dest.join("cancel.bin")).expect("read preserved cancellation sentinel"),
        sentinel
    );
    assert!(
        staging_dirs(&dest).is_empty(),
        "cancelled QUIC transfer leaked staging directories: {:?}",
        staging_dirs(&dest)
    );
}

#[cfg(windows)]
#[test]
fn windows_tcp_rejects_junction_destination_ancestor_without_writes() {
    let root = WindowsTestRoot::new("windows-junction-destination");
    let junction_target = root.join("junction-target");
    let junction = root.join("junction");
    std::fs::create_dir_all(&junction_target).expect("create junction target");
    create_windows_junction(&junction_target, &junction);
    let dest = junction.join("receive");

    let receiver = Command::new(env!("CARGO_BIN_EXE_atp"))
        .arg("recv")
        .arg(&dest)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "tcp",
            "--once",
            "--no-delta",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Windows TCP receiver with junction destination");
    let receiver = wait_with_timeout(receiver, "Windows TCP junction preflight");
    assert!(
        !receiver.status.success(),
        "receiver unexpectedly accepted a destination junction; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&receiver.stdout),
        String::from_utf8_lossy(&receiver.stderr)
    );
    let diagnostics = format!(
        "{}\n{}",
        String::from_utf8_lossy(&receiver.stdout),
        String::from_utf8_lossy(&receiver.stderr)
    )
    .to_ascii_lowercase();
    assert!(
        diagnostics.contains("reparse") || diagnostics.contains("symlink"),
        "junction rejection was not attributed to the link/reparse guard: {diagnostics}"
    );
    assert!(
        !junction_target.join("receive").exists(),
        "receiver wrote through the junction into {}",
        junction_target.display()
    );
    assert!(
        staging_dirs(&junction_target).is_empty(),
        "junction rejection left staging directories in the target: {:?}",
        staging_dirs(&junction_target)
    );
}

#[cfg(feature = "atpd-daemon")]
#[test]
fn atpd_quic_listener_accepts_atp_send_and_reports_diagnostics() {
    let root = unique_tmp("atpd-loopback");
    let cert = root.join("tls/leaf.pem");
    let key = root.join("tls/leaf.key");
    let ca = root.join("tls/ca.pem");
    write_file(&cert, LEAF_CERT_PEM.as_bytes());
    write_file(&key, LEAF_KEY_PEM.as_bytes());
    write_file(&ca, CA_CERT_PEM.as_bytes());

    let daemon_dir = root.join("daemon");
    let init = Command::new(env!("CARGO_BIN_EXE_atpd"))
        .args([
            "init",
            "--data-dir",
            daemon_dir.to_str().unwrap(),
            "--new-identity",
        ])
        .output()
        .expect("run atpd init");
    assert!(
        init.status.success(),
        "atpd init failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );

    let source_dir = root.join("source");
    let payload_path = source_dir.join("payload.bin");
    let payload = (0..8192u32)
        .map(|i| (i.wrapping_mul(17) % 251) as u8)
        .collect::<Vec<_>>();
    write_file(&payload_path, &payload);

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_atpd"))
        .args([
            "--config",
            write_atpd_config(&root).to_str().unwrap(),
            "--pid-file",
            root.join("atpd.pid").to_str().unwrap(),
            "--log-level",
            "info",
            "--foreground",
            "start",
            "--bind",
            "127.0.0.1:0",
            "--data-dir",
            daemon_dir.to_str().unwrap(),
            "--enable-quic",
            "--quic-server-cert",
            cert.to_str().unwrap(),
            "--quic-server-key",
            key.to_str().unwrap(),
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
            "--diagnostics-bind",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn atpd");
    let daemon_output = spawn_atpd_output_reader(&mut daemon);
    let (quic_addr, diagnostics_addr) = wait_for_atpd_quic_and_diagnostics_addrs(&daemon_output);

    let sender = Command::new(env!("CARGO_BIN_EXE_atp"))
        .args([
            "send",
            payload_path.to_str().unwrap(),
            &quic_addr.to_string(),
            "--transport",
            "quic",
            "--ca",
            ca.to_str().unwrap(),
            "--server-name",
            "localhost",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .output()
        .expect("run atp quic sender to atpd");
    if !sender.status.success() {
        let _ = daemon.kill();
        let _ = daemon.wait();
        // atpd logs why it refused or dropped the transfer; the sender only
        // sees silence (br-asupersync-t1a9cf).
        let mut daemon_lines = Vec::new();
        while let Ok(line) = daemon_output.recv_timeout(Duration::from_secs(2)) {
            daemon_lines.push(strip_ansi_escapes(&line));
        }
        panic!(
            "atp quic sender to atpd failed; stdout: {}; stderr: {}; atpd output after readiness: {daemon_lines:#?}",
            String::from_utf8_lossy(&sender.stdout),
            String::from_utf8_lossy(&sender.stderr)
        );
    }

    let received = daemon_dir.join("inbox/payload.bin");
    wait_for_file(&received, "atpd received payload");
    assert_eq!(
        std::fs::read(&received).expect("read atpd payload"),
        payload
    );

    let diagnostics = fetch_diagnostics_json(diagnostics_addr);
    assert_eq!(diagnostics["quic_enabled"], serde_json::json!(true));
    assert_eq!(
        diagnostics["quic_transfer_listener_addr"],
        serde_json::json!(quic_addr.to_string())
    );
    assert_eq!(
        diagnostics["transfers"]["transfers_committed"],
        serde_json::json!(1)
    );
    assert_eq!(
        diagnostics["transfers"]["bytes_received_total"],
        serde_json::json!(8192)
    );

    let _ = daemon.kill();
    let daemon = wait_with_timeout(daemon, "atpd quic daemon");
    assert!(
        !daemon.status.success(),
        "test terminates atpd after diagnostics; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&daemon.stdout),
        String::from_utf8_lossy(&daemon.stderr)
    );
}

/// An attacker on the path between `atp send` and a running `atpd`
/// (asupersync-bi2462.234, item 4).
///
/// atpd's QUIC listener proves who it is with its certificate, and every packet is
/// protected with the keys of the TLS handshake. It ignores `--rq-auth-key-hex`, so these
/// scenarios pass no such key.
#[cfg(feature = "atpd-daemon")]
mod atpd_quic_on_path_attacker {
    use super::*;
    use std::net::{Shutdown, TcpListener, UdpSocket};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const TICK: Duration = Duration::from_millis(20);
    const SEND_LIMIT: Duration = Duration::from_secs(120);
    /// Longer than it takes to see that the sender has ended.
    const HELD_BACK: Duration = Duration::from_secs(1);

    /// atpd with its QUIC listener, in a directory of its own.
    struct Daemon {
        _process: ChildKillGuard,
        output: mpsc::Receiver<String>,
        root: PathBuf,
        quic: SocketAddr,
        /// The plaintext listener that every atpd has.
        tcp: SocketAddr,
        diagnostics: SocketAddr,
    }

    impl Daemon {
        fn start(label: &str) -> Self {
            let root = unique_tmp(label);
            let [cert, key] = ["tls/leaf.pem", "tls/leaf.key"].map(|name| root.join(name));
            write_file(&cert, LEAF_CERT_PEM.as_bytes());
            write_file(&key, LEAF_KEY_PEM.as_bytes());
            write_file(&root.join("tls/ca.pem"), CA_CERT_PEM.as_bytes());
            let data_dir = root.join("daemon");
            let init = Command::new(env!("CARGO_BIN_EXE_atpd"))
                .args(["init", "--data-dir"])
                .arg(&data_dir)
                .arg("--new-identity")
                .output()
                .expect("run atpd init");
            assert!(init.status.success(), "atpd init failed: {init:?}");

            let process = Command::new(env!("CARGO_BIN_EXE_atpd"))
                .arg("--config")
                .arg(write_atpd_config(&root))
                .arg("--pid-file")
                .arg(root.join("atpd.pid"))
                .args(["--log-level", "info", "--foreground", "start"])
                .args(["--bind", "127.0.0.1:0", "--data-dir"])
                .arg(&data_dir)
                .args(["--enable-quic", "--quic-server-cert"])
                .arg(&cert)
                .arg("--quic-server-key")
                .arg(&key)
                .args(["--diagnostics-bind", "127.0.0.1:0"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn atpd");
            let mut process = ChildKillGuard::new(process);
            let output = spawn_atpd_output_reader(process.child_mut());
            let (quic, diagnostics) = wait_for_atpd_quic_and_diagnostics_addrs(&output);
            let tcp = fetch_diagnostics_json(diagnostics)["transfer_listener_addr"]
                .as_str()
                .and_then(|address| address.parse().ok())
                .expect("atpd reports its plaintext listener");
            Self {
                _process: process,
                output,
                root,
                quic,
                tcp,
                diagnostics,
            }
        }

        fn payload(&self, name: &str, len: u32) -> (PathBuf, Vec<u8>) {
            let path = self.root.join("source").join(name);
            let bytes: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
                .collect();
            write_file(&path, &bytes);
            (path, bytes)
        }

        /// `atp send`, started, trusting the CA in the file `ca` and nobody else.
        fn send(&self, payload: &Path, to: SocketAddr, ca: &str, options: &[&str]) -> Child {
            Command::new(env!("CARGO_BIN_EXE_atp"))
                .arg("send")
                .arg(payload)
                .arg(to.to_string())
                .args(["--no-delta", "--server-name", "localhost", "--ca"])
                .arg(self.root.join(ca))
                .args(options)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn atp send")
        }

        /// How many transfers atpd has committed and how many have failed.
        fn transfers(&self) -> (u64, u64) {
            let report = fetch_diagnostics_json(self.diagnostics);
            let count = |name: &str| {
                report["transfers"][name]
                    .as_u64()
                    .unwrap_or_else(|| panic!("atpd reports no {name}: {report}"))
            };
            (count("transfers_committed"), count("transfers_failed"))
        }

        fn wait_for_transfers(&self, expected: (u64, u64), limit: Duration) {
            let deadline = Instant::now() + limit;
            loop {
                let seen = self.transfers();
                if seen == expected {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "atpd counts (committed, failed) = {seen:?}, not {expected:?}; its log: {:#?}",
                    self.output.try_iter().collect::<Vec<_>>()
                );
                thread::sleep(Duration::from_millis(100));
            }
        }

        fn inbox(&self) -> PathBuf {
            self.root.join("daemon/inbox")
        }

        /// The names in the inbox. What atpd has only begun to receive counts as well.
        fn inbox_names(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(self.inbox())
                .into_iter()
                .flatten()
                .map(|entry| entry.expect("read the inbox").file_name())
                .map(|name| name.to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }
    }

    #[derive(Clone, Copy)]
    enum Attack {
        /// Forward every datagram as it is.
        ListenOnly,
        /// Alter every 1-RTT packet, in both directions.
        AlterData,
        /// Alter every fifth 1-RTT packet and send every datagram twice, in both directions.
        AlterSomeRepeatAll,
        /// Keep each packet of the sender back until the next one comes, or for a while. The
        /// very last one is lost, because the sender has ended by then.
        LoseTheLast,
        /// Forward nothing.
        Block,
        /// Forward nothing, and answer like a server that speaks an old draft only.
        ForgeVersions,
    }

    /// What the attacker does and what it has seen.
    struct Wire {
        attack: Mutex<Attack>,
        sender: Mutex<Option<SocketAddr>>,
        /// Every datagram of the sender, in order.
        recorded: Mutex<Vec<Vec<u8>>>,
        altered_to_daemon: AtomicUsize,
        altered_to_sender: AtomicUsize,
        plaintext_connections: AtomicUsize,
        /// The test has seen the sender end.
        sender_ended: AtomicBool,
        stopped: AtomicBool,
    }

    impl Wire {
        /// What the attacker passes on for one datagram.
        fn pass_on(
            &self,
            mut datagram: Vec<u8>,
            seen: usize,
            altered: &AtomicUsize,
        ) -> Vec<Vec<u8>> {
            let is_data = is_one_rtt(&datagram);
            let attack = *self.attack.lock().expect("attack");
            let alter_this = match attack {
                Attack::Block | Attack::ForgeVersions => return Vec::new(),
                Attack::ListenOnly | Attack::LoseTheLast => false,
                Attack::AlterData => is_data,
                Attack::AlterSomeRepeatAll => is_data && seen.is_multiple_of(5),
            };
            if alter_this {
                alter(&mut datagram, altered.fetch_add(1, Ordering::Relaxed));
            }
            if matches!(attack, Attack::AlterSomeRepeatAll) {
                vec![datagram.clone(), datagram]
            } else {
                vec![datagram]
            }
        }
    }

    fn is_one_rtt(datagram: &[u8]) -> bool {
        datagram.first().is_some_and(|flags| flags & 0x80 == 0)
    }

    /// Flips one bit: in turn the key phase, the packet number, the first and the middle
    /// byte after the header, and the authentication tag.
    fn alter(packet: &mut [u8], nth: usize) {
        let last = packet.len() - 1;
        let places = [
            (0, 0x04),
            (8, 0x01),
            (9, 0x01),
            (last / 2, 0x10),
            (last, 0x80),
        ];
        let (at, bit) = places[nth % places.len()];
        packet[at.min(last)] ^= bit;
    }

    /// The answer of a server that speaks draft 29 only, to the sender's Initial. Nothing
    /// authenticates such a packet (RFC 9000 section 17.2.1), so anyone who sees the
    /// Initial can write one.
    fn forged_versions(initial: &[u8]) -> Option<Vec<u8>> {
        if is_one_rtt(initial) {
            return None;
        }
        let connection_id = |at: usize| {
            let len = usize::from(*initial.get(at)?);
            initial.get(at + 1..at + 1 + len)
        };
        let daemon_id = connection_id(5)?;
        let sender_id = connection_id(6 + daemon_id.len())?;
        let mut answer = vec![0xc0, 0, 0, 0, 0];
        for id in [sender_id, daemon_id] {
            answer.push(u8::try_from(id.len()).ok()?);
            answer.extend_from_slice(id);
        }
        answer.extend_from_slice(&0xff00_001d_u32.to_be_bytes());
        Some(answer)
    }

    /// Hands one plaintext connection on to atpd, as if nobody were there.
    fn forward_plaintext(sender: TcpStream, daemon: SocketAddr) {
        sender.set_nonblocking(false).expect("blocking stream");
        let Ok(server) = TcpStream::connect(daemon) else {
            return;
        };
        let back = (
            server.try_clone().expect("clone"),
            sender.try_clone().expect("clone"),
        );
        for (mut from, mut to) in [(sender, server), back] {
            thread::spawn(move || {
                let _ = std::io::copy(&mut from, &mut to);
                let _ = to.shutdown(Shutdown::Write);
            });
        }
    }

    /// The attacker itself. A sender reaches it instead of atpd, over QUIC and, at the same
    /// port, over TCP.
    struct OnPath {
        address: SocketAddr,
        wire: Arc<Wire>,
        workers: Vec<thread::JoinHandle<()>>,
    }

    impl OnPath {
        fn before(daemon: &Daemon, attack: Attack) -> Self {
            let (front, plaintext) = (0..50)
                .find_map(|_| {
                    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind UDP");
                    let tcp = TcpListener::bind(udp.local_addr().expect("address")).ok()?;
                    Some((udp, tcp))
                })
                .expect("a port that is free for UDP and TCP");
            let back = UdpSocket::bind("127.0.0.1:0").expect("bind UDP");
            back.connect(daemon.quic).expect("connect to atpd");
            for socket in [&front, &back] {
                socket.set_read_timeout(Some(TICK)).expect("read timeout");
            }
            plaintext.set_nonblocking(true).expect("nonblocking");
            let address = front.local_addr().expect("address");
            let wire = Arc::new(Wire {
                attack: Mutex::new(attack),
                sender: Mutex::new(None),
                recorded: Mutex::new(Vec::new()),
                altered_to_daemon: AtomicUsize::new(0),
                altered_to_sender: AtomicUsize::new(0),
                plaintext_connections: AtomicUsize::new(0),
                sender_ended: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
            });

            // A datagram that cannot be sent or received is lost, as on any path.
            let to_daemon = {
                let wire = Arc::clone(&wire);
                let front = front.try_clone().expect("clone");
                let back = back.try_clone().expect("clone");
                move || {
                    let mut buffer = vec![0; 65_536];
                    let mut seen = 0;
                    let mut held: Option<(Vec<u8>, Instant)> = None;
                    while !wire.stopped.load(Ordering::Relaxed) {
                        if let Some((datagram, _)) =
                            held.take_if(|(_, since)| since.elapsed() >= HELD_BACK)
                            && !wire.sender_ended.load(Ordering::Relaxed)
                        {
                            let _ = back.send(&datagram);
                        }
                        let Ok((len, sender)) = front.recv_from(&mut buffer) else {
                            continue;
                        };
                        let datagram = buffer[..len].to_vec();
                        *wire.sender.lock().expect("sender") = Some(sender);
                        wire.recorded.lock().expect("record").push(datagram.clone());
                        let attack = *wire.attack.lock().expect("attack");
                        if matches!(attack, Attack::ForgeVersions)
                            && let Some(answer) = forged_versions(&datagram)
                        {
                            let _ = front.send_to(&answer, sender);
                        }
                        if matches!(attack, Attack::LoseTheLast) {
                            if let Some((earlier, _)) = held.replace((datagram, Instant::now())) {
                                let _ = back.send(&earlier);
                            }
                            continue;
                        }
                        for datagram in wire.pass_on(datagram, seen, &wire.altered_to_daemon) {
                            let _ = back.send(&datagram);
                        }
                        seen += 1;
                    }
                }
            };
            let to_sender = {
                let wire = Arc::clone(&wire);
                move || {
                    let mut buffer = vec![0; 65_536];
                    let mut seen = 0;
                    while !wire.stopped.load(Ordering::Relaxed) {
                        let Ok(len) = back.recv(&mut buffer) else {
                            continue;
                        };
                        let Some(sender) = *wire.sender.lock().expect("sender") else {
                            continue;
                        };
                        let datagram = buffer[..len].to_vec();
                        for datagram in wire.pass_on(datagram, seen, &wire.altered_to_sender) {
                            let _ = front.send_to(&datagram, sender);
                        }
                        seen += 1;
                    }
                }
            };
            let in_plaintext = {
                let wire = Arc::clone(&wire);
                let daemon = daemon.tcp;
                move || {
                    while !wire.stopped.load(Ordering::Relaxed) {
                        if let Ok((sender, _)) = plaintext.accept() {
                            wire.plaintext_connections.fetch_add(1, Ordering::Relaxed);
                            forward_plaintext(sender, daemon);
                        } else {
                            thread::sleep(TICK);
                        }
                    }
                }
            };
            let workers = vec![
                thread::spawn(to_daemon),
                thread::spawn(to_sender),
                thread::spawn(in_plaintext),
            ];
            Self {
                address,
                wire,
                workers,
            }
        }

        fn recorded(&self) -> Vec<Vec<u8>> {
            self.wire.recorded.lock().expect("record").clone()
        }
    }

    impl Drop for OnPath {
        fn drop(&mut self) {
            self.wire.stopped.store(true, Ordering::Relaxed);
            for worker in self.workers.drain(..) {
                let _ = worker.join();
            }
        }
    }

    fn finish(sender: Child, label: &str) -> Output {
        wait_with_deadline(sender, label, Instant::now() + SEND_LIMIT)
    }

    #[test]
    fn altered_and_repeated_packets_change_nothing() {
        let daemon = Daemon::start("attacker-alters");
        let (path, payload) = daemon.payload("payload.bin", 64 * 1024);
        let attacker = OnPath::before(&daemon, Attack::AlterData);
        let wire = &attacker.wire;
        let mut sender = ChildKillGuard::new(daemon.send(
            &path,
            attacker.address,
            "tls/ca.pem",
            &["--transport", "quic"],
        ));

        // The handshake is through and each place of a packet has been altered twice.
        let deadline = Instant::now() + Duration::from_secs(60);
        while wire.altered_to_daemon.load(Ordering::Relaxed) < 10 {
            assert!(
                Instant::now() < deadline,
                "the sender sent too few data packets: {} altered",
                wire.altered_to_daemon.load(Ordering::Relaxed)
            );
            let ended = sender.child_mut().try_wait().expect("poll the sender");
            assert!(
                ended.is_none(),
                "altered packets ended the sender: {ended:?}"
            );
            thread::sleep(TICK);
        }
        assert_eq!(daemon.transfers(), (0, 0), "altered packets reached atpd");
        assert_eq!(daemon.inbox_names(), Vec::<String>::new());

        *wire.attack.lock().expect("attack") = Attack::AlterSomeRepeatAll;
        let altered = wire.altered_to_daemon.load(Ordering::Relaxed);
        let output = finish(sender.into_inner(), "sender whose packets are altered");
        assert!(output.status.success(), "the transfer failed: {output:?}");
        daemon.wait_for_transfers((1, 0), Duration::from_secs(30));
        assert_eq!(daemon.inbox_names(), ["payload.bin"]);
        let received = std::fs::read(daemon.inbox().join("payload.bin")).expect("read the inbox");
        assert!(received == payload, "atpd committed other bytes");
        assert!(wire.altered_to_daemon.load(Ordering::Relaxed) > altered);
        assert!(wire.altered_to_sender.load(Ordering::Relaxed) > 0);
    }

    /// br-asupersync-bi2462.352: the sender's last packet carries its Close, and nobody is there to
    /// send it again. atpd held such a transfer, and its place among the running ones, for its
    /// whole idle timeout of 360 s.
    #[test]
    fn a_lost_last_packet_does_not_hold_a_committed_transfer() {
        let daemon = Daemon::start("last-packet-lost");
        let (path, payload) = daemon.payload("payload.bin", 64 * 1024);
        let attacker = OnPath::before(&daemon, Attack::LoseTheLast);
        let quic = ["--transport", "quic"];
        let sender = daemon.send(&path, attacker.address, "tls/ca.pem", &quic);
        let output = finish(sender, "sender whose last packet is lost");
        attacker.wire.sender_ended.store(true, Ordering::Relaxed);
        assert!(output.status.success(), "the transfer failed: {output:?}");
        daemon.wait_for_transfers((1, 0), Duration::from_secs(30));
        let received = std::fs::read(daemon.inbox().join("payload.bin")).expect("read the inbox");
        assert!(received == payload, "atpd committed other bytes");
    }

    #[test]
    fn a_recorded_transfer_cannot_be_played_again() {
        let daemon = Daemon::start("attacker-replays");
        let (path, payload) = daemon.payload("payload.bin", 64 * 1024);
        let attacker = OnPath::before(&daemon, Attack::ListenOnly);
        let quic = ["--transport", "quic"];
        let sender = daemon.send(&path, attacker.address, "tls/ca.pem", &quic);
        let output = finish(sender, "recorded sender");
        assert!(output.status.success(), "the transfer failed: {output:?}");
        daemon.wait_for_transfers((1, 0), Duration::from_secs(30));
        let received = daemon.inbox().join("payload.bin");
        assert!(std::fs::read(&received).expect("read the inbox") == payload);
        let recorded = attacker.recorded();
        assert!(recorded.iter().any(|datagram| is_one_rtt(datagram)));
        drop(attacker);

        // The owner has edited the file. A second commit of the old one would show.
        write_file(&received, b"edited after it arrived");
        let replayer = UdpSocket::bind("127.0.0.1:0").expect("bind UDP");
        replayer
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("read timeout");
        let play = || {
            for datagram in &recorded {
                let _ = replayer.send_to(datagram, daemon.quic);
            }
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut answer = [0; 2048];
        loop {
            play();
            if let Ok((len, from)) = replayer.recv_from(&mut answer)
                && from == daemon.quic
                && !is_one_rtt(&answer[..len])
            {
                break;
            }
            assert!(Instant::now() < deadline, "atpd did not answer the replay");
        }
        // atpd takes the replay for a new client. Now it also gets the rest once more.
        play();
        daemon.wait_for_transfers((1, 1), Duration::from_secs(100));
        assert_eq!(daemon.inbox_names(), ["payload.bin"]);
        assert_eq!(
            std::fs::read(&received).expect("read the inbox"),
            b"edited after it arrived"
        );

        let (path, payload) = daemon.payload("next.bin", 8 * 1024);
        let sender = daemon.send(&path, daemon.quic, "tls/ca.pem", &quic);
        let output = finish(sender, "sender after the replay");
        assert!(output.status.success(), "the transfer failed: {output:?}");
        daemon.wait_for_transfers((2, 1), Duration::from_secs(30));
        assert!(std::fs::read(daemon.inbox().join("next.bin")).expect("read") == payload);
    }

    #[test]
    fn a_blocked_or_forged_handshake_does_not_end_in_plaintext() {
        let daemon = Daemon::start("attacker-downgrades");
        let (path, payload) = daemon.payload("payload.bin", 8 * 1024);
        let auto = ["--transport", "auto", "--quic-handshake-timeout-ms", "3000"];
        let opted_in = [&auto[..], &["--allow-plaintext-fallback"]].concat();
        // Without the opt-in no attack leads to plaintext. With it, silence does, as
        // documented, but a forged answer still does not.
        for (attack, options, reason) in [
            (Attack::Block, &auto[..], "quic client handshake"),
            (
                Attack::ForgeVersions,
                &auto[..],
                "version_negotiation_mismatch",
            ),
            (
                Attack::ForgeVersions,
                &opted_in[..],
                "version_negotiation_mismatch",
            ),
        ] {
            let attacker = OnPath::before(&daemon, attack);
            let sender = daemon.send(&path, attacker.address, "tls/ca.pem", options);
            let output = finish(sender, "sender under attack");
            let log = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{options:?}: {log}");
            assert!(log.contains(reason), "{options:?}: {log}");
            assert!(!log.contains("trying tcp"), "{options:?}: {log}");
            assert_eq!(
                attacker.wire.plaintext_connections.load(Ordering::Relaxed),
                0,
                "{options:?}: {log}"
            );
            assert!(!attacker.recorded().is_empty());
            assert_eq!(daemon.inbox_names(), Vec::<String>::new());
        }

        // The plaintext way was open all the time: with the opt-in the file arrives on it.
        let attacker = OnPath::before(&daemon, Attack::Block);
        let sender = daemon.send(&path, attacker.address, "tls/ca.pem", &opted_in);
        let output = finish(sender, "sender with the opt-in");
        assert!(output.status.success(), "the transfer failed: {output:?}");
        assert!(attacker.wire.plaintext_connections.load(Ordering::Relaxed) > 0);
        daemon.wait_for_transfers((1, 0), Duration::from_secs(30));
        assert!(std::fs::read(daemon.inbox().join("payload.bin")).expect("read") == payload);
    }

    #[test]
    fn a_daemon_without_a_trusted_certificate_gets_no_data() {
        let daemon = Daemon::start("attacker-poses-as-daemon");
        let (path, payload) = daemon.payload("payload.bin", 8 * 1024);
        write_file(
            &daemon.root.join("tls/other.pem"),
            SELF_SIGNED_LEAF_CERT_PEM.as_bytes(),
        );
        let quic = ["--transport", "quic"];
        let attacker = OnPath::before(&daemon, Attack::ListenOnly);
        let sender = daemon.send(&path, attacker.address, "tls/other.pem", &quic);
        let output = finish(sender, "sender that trusts another certificate");
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{log}");
        assert!(log.contains("server_certificate_invalid"), "{log}");
        let recorded = attacker.recorded();
        assert!(!recorded.is_empty());
        assert!(
            !recorded.iter().any(|datagram| is_one_rtt(datagram)),
            "the sender sent data to a daemon that it does not trust"
        );
        daemon.wait_for_transfers((0, 1), Duration::from_secs(100));
        assert_eq!(daemon.inbox_names(), Vec::<String>::new());

        // The same daemon still serves a sender that trusts it.
        let sender = daemon.send(&path, daemon.quic, "tls/ca.pem", &quic);
        let output = finish(sender, "sender that trusts the daemon");
        assert!(output.status.success(), "the transfer failed: {output:?}");
        daemon.wait_for_transfers((1, 1), Duration::from_secs(30));
        assert!(std::fs::read(daemon.inbox().join("payload.bin")).expect("read") == payload);
    }
}
