//! End-to-end sender, receiver and stdio-forward handling on Unix.
#![cfg(all(unix, feature = "atp-cli"))]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

#[test]
fn tunneled_push_keeps_selection_and_receipt_on_late_forward_failure() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("payload");
    let inbox = temp.path().join("inbox");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&inbox).unwrap();
    let data = vec![0x9a; 256 * 1024 + 51];
    fs::write(source.join("keep.bin"), &data).unwrap();
    fs::write(source.join("private.tmp"), b"excluded").unwrap();
    let ssh = temp.path().join("ssh");
    fs::write(&ssh, r#"#!/usr/bin/env python3
import os, shlex, socket, sys, threading
args = sys.argv[1:]
assert "-T" in args and "--" in args
host = args.index("--")
assert args[host + 1] == "fixture"
if "-W" not in args:
    argv = shlex.split(args[host + 2])
    assert argv[1] == "recv" and argv[argv.index("--listen") + 1] == "127.0.0.1:0"
    assert "--allow-plaintext" not in argv
    os.execv(argv[0], argv)
host, port = args[args.index("-W") + 1].rsplit(":", 1)
assert host == "127.0.0.1" and int(port) != 0
with socket.create_connection((host, int(port)), timeout=10) as peer:
    peer.settimeout(20)
    def upload():
        while True:
            data = os.read(0, 65536)
            if not data:
                peer.shutdown(socket.SHUT_WR)
                return
            peer.sendall(data)
    sender = threading.Thread(target=upload)
    sender.start()
    while True:
        data = peer.recv(65536)
        if not data:
            break
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    sender.join(20)
    assert not sender.is_alive()
sys.exit(int(os.environ.get("ATP_TEST_FORWARD_EXIT", "0")))
"#).unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    let mut paths = vec![temp.path().to_owned()];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let path = std::env::join_paths(paths).unwrap();
    let target = format!("fixture:{}", inbox.display());
    let mut command = Command::new(env!("CARGO_BIN_EXE_atp"));
    command.env("PATH", path).args(["send", "--ssh-tunnel", "--remote-shell", "posix",
        "--remote-atp", env!("CARGO_BIN_EXE_atp"), "--workers", "1", "--exclude=*.tmp"])
        .arg(&source).arg(target);
    for code in ["0", "24"] {
        let result = command.env("ATP_TEST_FORWARD_EXIT", code).output().unwrap();
        assert_eq!(result.status.success(), code == "0", "{}", String::from_utf8_lossy(&result.stderr));
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["path"], "ssh");
        assert_eq!(report["committed"], true);
        assert_eq!(report["sha_ok"], true);
        assert_eq!(report["merkle_ok"], true);
        assert_eq!(report["ssh_tunnel_error"].is_string(), code == "24");
        assert_eq!(report["error"].is_string(), code == "24");
        assert_eq!(fs::read(inbox.join("payload/keep.bin")).unwrap(), data);
        assert!(!inbox.join("payload/private.tmp").exists());
        if code == "24" {
            assert_eq!(report["bytes_sent"], 0);
        }
    }
}

#[test]
fn pinned_bond_pull_identifies_a_failed_donor_before_starting_the_receiver() {
    let temp = tempfile::tempdir().unwrap();
    let dest = temp.path().join("inbox");
    let ssh = temp.path().join("ssh");
    fs::write(&ssh, "#!/bin/sh\nexit 37\n").unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    let mut paths = vec![temp.path().to_owned()];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let pin = "a1".repeat(32);
    let output = Command::new(env!("CARGO_BIN_EXE_atp"))
        .args([
            "bond-pull", "--donors", "first,second", "--remote-shell", "posix",
            "--transport", "ssh", "--listen", "127.0.0.1:0",
            "--expect-file-sha256", &pin, "--", "/srv/artifact",
        ])
        .arg(&dest)
        .env("PATH", std::env::join_paths(paths).unwrap())
        .env_remove("ATP_RQ_AUTH_KEY_HEX")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!dest.exists());
    let failure: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(failure["event"], "atp_bond_pull_preflight_failed");
    assert_eq!(failure["phase"], "reference_preflight");
    assert_eq!(failure["receiver_started"], false);
    assert_eq!(failure["expected_file_sha256"], pin);
    assert_eq!(failure["source"], "/srv/artifact");
    assert_eq!(failure["donor_hosts"], serde_json::json!(["first", "second"]));
    assert_eq!(failure["failed_donor_hosts"], serde_json::json!(["first"]));
}
