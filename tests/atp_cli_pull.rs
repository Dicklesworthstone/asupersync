//! Real standalone ATP directory pulls through an owned SSH-shaped relay.
//!
//! Bead: asupersync-bi2462.63. The fixture substitutes only the SSH boundary:
//! it opens the requested reverse TCP forward and runs the exact remote shell
//! command. Both ATP endpoints, their framing, hashing, delta negotiation and
//! filesystem publication are real. These tests make no SSH encryption claim.
//! Fixtures and command logs are retained; no file cleanup is performed here.
//!
//! Replay: `RCH_REQUIRE_REMOTE=1 rch exec -- env
//! CARGO_TARGET_DIR=/tmp/rch_target_atp_cli_pull cargo test -p asupersync
//! --features atp-cli --test atp_cli_pull -- --nocapture`.

#![cfg(all(unix, feature = "atp-cli"))]
#![allow(missing_docs)]

use serde_json::Value;
use std::cell::Cell;
use std::fs::{self, DirBuilder, File};
use std::io;
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const ATP_BIN: &str = env!("CARGO_BIN_EXE_atp");
// Shorter than the default 60-second accept budget: SSH startup failures
// must cancel the local receiver rather than waiting out that budget.
const COMMAND_LIMIT: Duration = Duration::from_secs(45);

const SSH_SHIM: &str = r#"#!/usr/bin/env python3
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import threading
import time

audit = Path(os.environ['ATP_PULL_SHIM_AUDIT'])
arguments = sys.argv[1:]
audit.joinpath('ssh.pid').write_text(str(os.getpid()))
audit.joinpath('arguments.json').write_text(json.dumps(arguments))
separator = arguments.index('--')
options = arguments[:separator]
assert arguments[separator + 1] == 'pull-test-host', arguments
mode = os.environ.get('ATP_PULL_SHIM_MODE', 'normal')
if '-G' in options:
    print('batchmode yes\nrequesttty no\nstdinnull no\nsessiontype default\n'
          'forkafterauthentication no\ncontrolmaster false\ncontrolpersist no\n'
          'controlpath none\nforwardx11 no\npermitlocalcommand no\nremotecommand none')
    sys.exit(0)
remote_command = arguments[separator + 2]
with audit.joinpath('commands').open('a') as calls:
    calls.write(remote_command + '\n')
if mode.startswith('command-'):
    assert 'ClearAllForwardings=yes' in options, options
    assert all(x not in options for x in ('-W', '-L', '-D', '-R', '-J')), options
    assert not remote_command.startswith('powershell.exe ')
if remote_command.startswith('powershell.exe '):
    audit.joinpath('shell-probe.pid').write_text(str(os.getpid()))
    if mode == 'auto-probe-stall':
        # No command or forwarding starts before automatic shell detection ends.
        while True:
            time.sleep(1)
    # An authenticated POSIX host has no PowerShell; this normal command failure
    # selects POSIX, while an SSH transport failure would have exited 255.
    sys.exit(127)
if mode == 'forward-fail':
    print('fixture: reverse forwarding refused', file=sys.stderr)
    sys.exit(255)

listener = None
stop = threading.Event()
relay = None
if '-R' in options:
    spec = options[options.index('-R') + 1]
    match = re.fullmatch(r'127\.0\.0\.1:(\d+):(?:\[([^]]+)\]|([^:]+)):(\d+)', spec)
    assert match, spec
    remote_port = int(match[1])
    destination = (match[2] or match[3], int(match[4]))
    assert destination[0] in ('127.0.0.1', '::1'), destination
    audit.joinpath('forward.json').write_text(json.dumps([remote_port, destination]))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(('127.0.0.1', remote_port))
    listener.listen(1)
    listener.settimeout(0.1)

    def forward():
        incoming = None
        outgoing = None
        try:
            while not stop.is_set():
                try:
                    incoming, _ = listener.accept()
                    break
                except socket.timeout:
                    pass
            if incoming is None:
                return
            audit.joinpath('connected').write_text('true')
            outgoing = socket.create_connection(destination, timeout=10)
            incoming.settimeout(10)
            outgoing.settimeout(10)
            peers = {incoming: outgoing, outgoing: incoming}
            while peers and not stop.is_set():
                ready, _, _ = select.select(list(peers), [], [], 0.1)
                for source in ready:
                    data = source.recv(65536)
                    target = peers[source]
                    if data:
                        target.sendall(data)
                    else:
                        target.shutdown(socket.SHUT_WR)
                        del peers[source]
        except OSError as error:
            if not stop.is_set():
                audit.joinpath('relay-error').write_text(str(error))
        finally:
            if incoming is not None:
                incoming.close()
            if outgoing is not None:
                outgoing.close()

    relay = threading.Thread(target=forward)
    relay.start()

if mode == 'stall':
    # No remote subprocess: killing this owned SSH child must leave no donor.
    while True:
        time.sleep(1)

child = subprocess.Popen(['/bin/sh', '-c', remote_command],
                         stdin=None if mode.startswith('command-') else subprocess.DEVNULL)
audit.joinpath('sender.pid').write_text(str(child.pid))
status = child.wait()
audit.joinpath('sender-status').write_text(str(status))
stop.set()
if relay is not None:
    relay.join(12)
    assert not relay.is_alive(), 'forwarding thread did not drain'
if listener is not None:
    listener.close()
if mode in ('after-commit-fail', 'command-late-fail') and status == 0:
    print('fixture: SSH failed after sender acknowledgement', file=sys.stderr)
    sys.exit(42)
sys.exit(status if status >= 0 else 128 - status)
"#;

struct Fixture {
    root: PathBuf,
    bin: PathBuf,
    next: Cell<u64>,
}

impl Fixture {
    fn new(scenario: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let parent = std::env::temp_dir().canonicalize().unwrap();
        let root = loop {
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(
                "atp-cli-pull-{scenario}-{}-{sequence}",
                std::process::id()
            ));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create retained fixture {}: {error}", candidate.display()),
            }
        };
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        let ssh = bin.join("ssh");
        fs::write(&ssh, SSH_SHIM).unwrap();
        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
        eprintln!("pull scenario={scenario} retained={}", root.display());
        Self {
            root,
            bin,
            next: Cell::new(0),
        }
    }

    fn invoke(&self, remote_path: &str, dest: &Path, extra: &[&str], mode: &str) -> Invocation {
        self.invoke_with_shell(remote_path, dest, extra, mode, "posix")
    }

    fn invoke_with_shell(
        &self,
        remote_path: &str,
        dest: &Path,
        extra: &[&str],
        mode: &str,
        shell: &str,
    ) -> Invocation {
        let sequence = self.next.get();
        self.next.set(sequence + 1);
        let audit = self.root.join(format!("invocation-{sequence}"));
        fs::create_dir(&audit).unwrap();
        let stdout = audit.join("stdout.jsonl");
        let stderr = audit.join("stderr.log");
        let forward_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut paths = vec![self.bin.clone()];
        if let Some(existing) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&existing));
        }
        let mut command = Command::new(ATP_BIN);
        command
            .arg("pull")
            .arg(format!("pull-test-host:{remote_path}"))
            .arg(dest)
            .args([
                "--remote-atp",
                ATP_BIN,
                "--remote-shell",
                shell,
                "--max-bytes",
                "2097152",
                "--workers",
                "2",
            ])
            .args(extra);
        if !extra.contains(&"--ssh-stdio") {
            command.args(["--ssh-forward-port", &forward_port.to_string()]);
        }
        command.current_dir(&self.root)
            .env("PATH", std::env::join_paths(paths).unwrap())
            .env("ATP_PULL_SHIM_AUDIT", &audit)
            .env("ATP_PULL_SHIM_MODE", mode)
            .env_remove("ATP_RQ_AUTH_KEY_HEX")
            .stdin(Stdio::null())
            .stdout(File::create_new(&stdout).unwrap())
            .stderr(File::create_new(&stderr).unwrap());
        let arguments: Vec<_> = command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        fs::write(
            audit.join("command.json"),
            serde_json::to_vec_pretty(&arguments).unwrap(),
        )
        .unwrap();
        let mut child = OwnedChild(command.spawn().expect("run Cargo-built ATP"));
        let deadline = Instant::now() + COMMAND_LIMIT;
        let status = loop {
            if let Some(status) = child.0.try_wait().expect("poll ATP pull") {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "pull exceeded {COMMAND_LIMIT:?}; retained {}; stderr: {}",
                audit.display(),
                fs::read_to_string(&stderr).unwrap_or_default()
            );
            thread::sleep(Duration::from_millis(20));
        };
        let stdout = fs::read_to_string(stdout).unwrap();
        let stderr = fs::read_to_string(stderr).unwrap();
        let report = stdout
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|value| matches!(value["event"].as_str(), Some("atp_pull" | "atp_pull_plan")));
        Invocation {
            status,
            stdout,
            stderr,
            report,
            audit,
        }
    }
}

struct OwnedChild(Child);

impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Invocation {
    status: ExitStatus,
    stdout: String,
    stderr: String,
    report: Option<Value>,
    audit: PathBuf,
}

impl Invocation {
    fn report(&self, success: bool) -> &Value {
        assert_eq!(
            self.status.success(),
            success,
            "stdout: {}; stderr: {}; audit: {}",
            self.stdout,
            self.stderr,
            self.audit.display()
        );
        self.report.as_ref().unwrap_or_else(|| {
            panic!(
                "pull emitted no terminal JSON; stdout: {}; stderr: {}",
                self.stdout, self.stderr
            )
        })
    }

    fn assert_ssh_reaped(&self) {
        self.assert_pid_reaped("ssh.pid");
    }

    fn assert_pid_reaped(&self, witness: &str) {
        let pid: i32 = fs::read_to_string(self.audit.join(witness))
            .expect("SSH process reached its fixture witness")
            .parse()
            .unwrap();
        assert_eq!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
            Err(nix::errno::Errno::ESRCH),
            "pull returned while its SSH child {pid} was still alive"
        );
    }
}

fn write_file(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn assert_empty_destination(dest: &Path) {
    if dest.exists() {
        assert!(
            fs::read_dir(dest).unwrap().next().is_none(),
            "failed pull left destination contents or staging under {}",
            dest.display()
        );
    }
}

#[test]
fn pull_nested_tree_filters_sources_preserves_existing_files_and_reuses_delta() {
    let fixture = Fixture::new("filtered_tree");
    let source = fixture.root.join("source 'quoted' $(touch PULL_INJECTION)");
    let payload: Vec<_> = (0u8..=250).cycle().take(600 * 1024 + 17).collect();
    write_file(&source.join("nested/payload.bin"), &payload);
    write_file(&source.join("read me 'literal'.txt"), b"verified tree");
    write_file(&source.join("empty.bin"), b"");
    write_file(&source.join("target/build.bin"), b"excluded build");
    write_file(&source.join(".git/config"), b"excluded repository config");
    let dest = fixture.root.join("destination");
    write_file(&dest.join("receiver-only.txt"), b"must remain");
    let flags = ["--exclude", "target/", "--exclude", ".git/"];
    let first = fixture.invoke(source.to_str().unwrap(), &dest, &flags, "normal");
    let report = first.report(true);
    assert_eq!(report["event"], "atp_pull");
    assert_eq!(report["path"], "ssh");
    assert_eq!(report["transport"], "tcp");
    assert_eq!(report["committed"], true);
    assert_eq!(report["receiver"]["committed"], true);
    assert_eq!(report["sender"]["sha_ok"], true);
    assert_eq!(report["sender"]["merkle_ok"], true);
    assert_eq!(report["remote_exit_ok"], true);
    assert_eq!(report["delivery_uncertain"], false);
    let received = dest.join(source.file_name().unwrap());
    assert_eq!(
        fs::read(received.join("nested/payload.bin")).unwrap(),
        payload
    );
    assert_eq!(
        fs::read(received.join("read me 'literal'.txt")).unwrap(),
        b"verified tree"
    );
    assert_eq!(fs::metadata(received.join("empty.bin")).unwrap().len(), 0);
    assert!(!received.join("target").exists());
    assert!(!received.join(".git").exists());
    assert!(!fixture.root.join("PULL_INJECTION").exists());
    assert_eq!(
        fs::read(dest.join("receiver-only.txt")).unwrap(),
        b"must remain"
    );
    assert!(first.audit.join("connected").is_file());
    first.assert_ssh_reaped();

    let second = fixture.invoke(source.to_str().unwrap(), &dest, &flags, "normal");
    let second_report = second.report(true);
    assert_eq!(second_report["committed"], true);
    assert_eq!(second_report["sender"]["bytes_sent"], 0);
    assert_eq!(
        fs::read(received.join("nested/payload.bin")).unwrap(),
        payload
    );
    second.assert_ssh_reaped();
}

#[test]
fn pull_dry_run_accepts_relative_remote_paths_without_creating_destination_or_forward() {
    let fixture = Fixture::new("dry_run");
    write_file(
        &fixture.root.join("relative-source/nested/data.txt"),
        b"plan bytes",
    );
    write_file(&fixture.root.join("relative-source/skip.tmp"), b"omit");
    let dest = fixture.root.join("must-not-be-created");
    let result = fixture.invoke(
        "relative-source",
        &dest,
        &["--dry-run", "--exclude", "*.tmp"],
        "normal",
    );
    let report = result.report(true);
    assert_eq!(report["event"], "atp_pull_plan");
    assert_eq!(report["path"], "ssh");
    assert_eq!(report["plan"]["file_count"], 1);
    assert_eq!(report["plan"]["total_bytes"], 10);
    assert!(!dest.exists());
    assert!(!result.audit.join("forward.json").exists());
    assert!(!result.audit.join("connected").exists());
    result.assert_ssh_reaped();
}

#[test]
fn pull_missing_remote_source_cancels_local_receive_and_reaps_ssh() {
    let fixture = Fixture::new("missing_source");
    let dest = fixture.root.join("destination");
    let result = fixture.invoke("absent-source", &dest, &[], "normal");
    let report = result.report(false);
    assert_eq!(report["committed"], false);
    assert_eq!(report["remote_exit_ok"], false);
    assert!(report["error"].is_string());
    assert_empty_destination(&dest);
    result.assert_ssh_reaped();
}

#[test]
fn pull_forward_failure_cancels_receive_without_waiting_for_accept_timeout() {
    let fixture = Fixture::new("forward_failure");
    write_file(&fixture.root.join("payload.bin"), b"must not transfer");
    let dest = fixture.root.join("destination");
    let result = fixture.invoke("payload.bin", &dest, &[], "forward-fail");
    let report = result.report(false);
    assert_eq!(report["committed"], false);
    assert_eq!(report["remote_exit_ok"], false);
    assert!(
        report["stderr_tail"]
            .as_str()
            .unwrap()
            .contains("reverse forwarding refused")
    );
    assert_empty_destination(&dest);
    result.assert_ssh_reaped();
}

#[test]
fn pull_receive_timeout_terminates_owned_ssh_and_leaves_no_staging() {
    let fixture = Fixture::new("accept_timeout");
    let dest = fixture.root.join("destination");
    let result = fixture.invoke(
        "unused-source",
        &dest,
        &["--accept-timeout-secs", "1", "--idle-timeout-secs", "1"],
        "stall",
    );
    let report = result.report(false);
    assert_eq!(report["committed"], false);
    assert!(report["error"].is_string());
    assert_empty_destination(&dest);
    result.assert_ssh_reaped();
}

#[test]
fn pull_automatic_shell_probe_obeys_startup_timeout_before_creating_destination() {
    let fixture = Fixture::new("auto_probe_timeout");
    let dest = fixture.root.join("destination");
    let result = fixture.invoke_with_shell(
        "unused-source",
        &dest,
        &["--accept-timeout-secs", "1"],
        "auto-probe-stall",
        "auto",
    );
    assert!(
        !result.status.success(),
        "unexpected automatic probe success: {}",
        result.stdout
    );
    assert!(!dest.exists());
    assert!(!result.audit.join("forward.json").exists());
    result.assert_ssh_reaped();
}

#[test]
fn pull_automatic_shell_probe_falls_back_to_posix_and_transfers_real_bytes() {
    let fixture = Fixture::new("auto_probe_posix");
    write_file(&fixture.root.join("payload.bin"), b"automatic POSIX pull");
    let dest = fixture.root.join("destination");
    let result = fixture.invoke_with_shell("payload.bin", &dest, &[], "normal", "auto");
    let report = result.report(true);
    assert_eq!(report["committed"], true);
    assert_eq!(report["remote_exit_ok"], true);
    assert_eq!(
        fs::read(dest.join("payload.bin")).unwrap(),
        b"automatic POSIX pull"
    );
    assert!(result.audit.join("connected").is_file());
    result.assert_pid_reaped("shell-probe.pid");
    result.assert_ssh_reaped();
}

#[test]
fn pull_retains_verified_receiver_commit_when_ssh_fails_after_acknowledgement() {
    let fixture = Fixture::new("late_ssh_failure");
    write_file(
        &fixture.root.join("payload.bin"),
        b"committed despite late SSH error",
    );
    let dest = fixture.root.join("destination");
    let result = fixture.invoke("payload.bin", &dest, &[], "after-commit-fail");
    let report = result.report(false);
    assert_eq!(report["committed"], true);
    assert_eq!(report["receiver"]["committed"], true);
    assert_eq!(report["sender"]["sha_ok"], true);
    assert_eq!(report["sender"]["merkle_ok"], true);
    assert_eq!(report["remote_exit_ok"], false);
    assert_eq!(report["delivery_uncertain"], true);
    assert_eq!(
        fs::read(dest.join("payload.bin")).unwrap(),
        b"committed despite late SSH error"
    );
    result.assert_ssh_reaped();
}

#[test]
fn pull_rejects_detached_ssh_options_before_starting_a_child() {
    let fixture = Fixture::new("reject_detach");
    let dest = fixture.root.join("destination");
    let result = fixture.invoke("payload.bin", &dest, &["--ssh-option=-N"], "normal");
    assert!(!result.status.success());
    assert!(!result.audit.join("ssh.pid").exists());
    assert!(!dest.exists());
}

#[test]
fn pull_stdio_uses_one_command_without_forwarding_and_retains_late_failure() {
    let fixture = Fixture::new("command_only");
    let source = fixture.root.join("tree 'remote'");
    let dest = fixture.root.join("receiver");
    let data: Vec<_> = (0..271_009).map(|index| (index % 239) as u8).collect();
    write_file(&source.join("nested/data"), &data);
    write_file(&source.join("empty"), b"");
    write_file(&source.join("private.tmp"), b"excluded");
    let flags = ["--ssh-stdio", "--exclude=*.tmp"];
    let plan = fixture.invoke_with_shell(
        source.to_str().unwrap(), &dest, &["--ssh-stdio", "--exclude=*.tmp", "--dry-run"],
        "command-plan", "auto",
    );
    assert_eq!(plan.report(true)["plan"]["total_bytes"], data.len() as u64);
    assert_eq!(plan.report(true)["path"], "ssh-stdio");
    assert!(!dest.exists());
    for (i, mode) in ["command-first", "command-repeat", "command-late-fail"].into_iter().enumerate() {
        let got = fixture.invoke_with_shell(source.to_str().unwrap(), &dest, &flags, mode, "auto");
        let report = got.report(i < 2);
        assert_eq!(report["path"], "ssh-stdio");
        assert_eq!(report["committed"], true);
        assert_eq!(report["sender"]["sha_ok"], true);
        assert_eq!(report["sender"]["merkle_ok"], true);
        assert_eq!(report["sender"]["transfer_id"], report["receiver"]["transfer_id"]);
        assert_eq!(report["sender"]["bytes_sent"].as_u64().unwrap() == 0, i > 0);
        assert_eq!(report["remote_exit_ok"], i < 2);
        assert_eq!(report["delivery_uncertain"], i == 2);
        let commands = fs::read_to_string(got.audit.join("commands")).unwrap();
        assert_eq!(commands.lines().count(), 1);
        assert!(commands.contains("__send-stdio"));
        assert!(!got.audit.join("forward.json").exists());
        assert!(!got.audit.join("shell-probe.pid").exists());
        got.assert_ssh_reaped();
    }
    let tree = dest.join("tree 'remote'");
    assert_eq!(fs::read(tree.join("nested/data")).unwrap(), data);
    assert!(fs::read(tree.join("empty")).unwrap().is_empty());
    assert!(!tree.join("private.tmp").exists());
}
