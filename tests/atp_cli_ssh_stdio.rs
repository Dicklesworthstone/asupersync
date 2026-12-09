//! Run both CLI endpoints over a remote command's standard input and output.
#![cfg(all(unix, feature = "atp-cli"))]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn executable(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

// Bound a broken EOF handshake too. Regular files for output avoid a wait on
// full diagnostic pipes when a failing child writes unusually large errors.
fn run(command: &mut Command, dir: &Path) -> Output {
    let stdout = dir.join("stdout");
    let stderr = dir.join("stderr");
    let mut child = command
        .stdin(Stdio::null())
        .stdout(fs::File::create(&stdout).unwrap())
        .stderr(fs::File::create(&stderr).unwrap())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Output {
                status,
                stdout: fs::read(stdout).unwrap(),
                stderr: fs::read(stderr).unwrap(),
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "SSH stdio transfer timed out: {}",
                fs::read_to_string(stderr).unwrap()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn ssh_stdio_uses_one_remote_command_and_keeps_verified_receipts() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let tree = root.join("tree");
    let inbox = root.join("inbox with spaces");
    let events = root.join("ssh-events");
    fs::create_dir_all(tree.join("nested")).unwrap();
    fs::create_dir(&inbox).unwrap();
    let data: Vec<_> = (0..271_361).map(|i| (i % 239) as u8).collect();
    fs::write(tree.join("nested/data.bin"), &data).unwrap();
    fs::write(tree.join("empty"), b"").unwrap();
    fs::write(tree.join("private.tmp"), b"must stay local").unwrap();

    let remote = root.join("remote-atp");
    // Run exactly the hidden receiver. Its stdout and stdin are inherited
    // from ssh, unmodified. Simulate a late SSH failure only after it succeeds.
    executable(
        &remote,
        r#"#!/bin/sh
set -eu
[ "$1" = "__recv-stdio" ] || exit 89
printf 'receiver\n' >> "$ATP_STDIO_TEST_EVENTS"
"$ATP_STDIO_TEST_BINARY" "$@"
exit "$ATP_STDIO_TEST_LATE_EXIT"
"#,
    );
    // Permit a remote command only. Reject TCP/UNIX/agent forwarding, jump
    // hosts, TTYs and remote configuration that could add another data path.
    executable(
        &root.join("ssh"),
        r#"#!/bin/sh
set -eu
printf 'ssh\n' >> "$ATP_STDIO_TEST_EVENTS"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --) shift; break ;;
        -T|-x) shift ;;
        -S) [ "$2" = none ]; shift 2 ;;
        -o)
            case "$(printf %s "$2" | tr '[:upper:]' '[:lower:]')" in
                localforward*|remoteforward*|dynamicforward*|proxycommand*|proxyjump*|forwardagent=yes|forwardx11=yes) exit 90 ;;
            esac
            shift 2 ;;
        *) exit 91 ;;
    esac
done
[ "$#" -eq 2 ] && [ "$1" = "user@fixture" ] || exit 92
exec /bin/sh -c "$2"
"#,
    );
    let mut paths = vec![root.to_owned()];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let path = std::env::join_paths(paths).unwrap();
    let target = format!("user@fixture:{}", inbox.display());
    let send = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_atp"));
        cmd.env("PATH", &path)
            .env("ATP_STDIO_TEST_EVENTS", &events)
            .env("ATP_STDIO_TEST_BINARY", env!("CARGO_BIN_EXE_atp"))
            .env("ATP_STDIO_TEST_LATE_EXIT", "0")
            .args([
                "send",
                "--ssh-stdio",
                "--remote-shell",
                "posix",
                "--remote-atp",
            ])
            .arg(&remote)
            .args(["--workers", "1", "--exclude=*.tmp"])
            .arg(&tree)
            .arg(&target);
        cmd
    };
    let plan = run(send().arg("--dry-run"), root);
    assert!(
        plan.status.success(),
        "{}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let plan: Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(plan["total_bytes"], data.len() as u64);
    assert_eq!(plan["path"], "ssh-stdio");
    assert!(!events.exists());
    assert!(!inbox.join("tree").exists());

    let installed = inbox.join("tree/nested/data.bin");
    for attempt in 1..=3 {
        let mut cmd = send();
        if attempt == 3 {
            fs::write(&installed, b"old data").unwrap();
            cmd.env("ATP_STDIO_TEST_LATE_EXIT", "29");
        }
        let output = run(&mut cmd, root);
        assert_eq!(
            output.status.success(),
            attempt != 3,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["path"], "ssh-stdio");
        assert_eq!(report["transport"], "tcp");
        assert_eq!(report["committed"], true);
        assert_eq!(report["sha_ok"], true);
        assert_eq!(report["merkle_ok"], true);
        assert!(
            report["transfer_id"]
                .as_str()
                .is_some_and(|id| !id.is_empty())
        );
        assert_eq!(report["bytes_sent"].as_u64().unwrap() == 0, attempt == 2);
        assert_eq!(report["ssh_receiver_error"].is_string(), attempt == 3);
        assert_eq!(report["error"].is_string(), attempt == 3);
        assert!(report.get("ssh_tunnel_error").is_none());
        assert_eq!(fs::read(&installed).unwrap(), data);
        assert!(fs::read(inbox.join("tree/empty")).unwrap().is_empty());
        assert!(!inbox.join("tree/private.tmp").exists());
        assert_eq!(
            fs::read_to_string(&events).unwrap(),
            "ssh\nreceiver\n".repeat(attempt)
        );
    }
}
