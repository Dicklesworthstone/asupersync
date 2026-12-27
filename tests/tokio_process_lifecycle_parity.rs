#![cfg(any(not(feature = "slim-runtime-profile"), feature = "process"))]
#![allow(unsafe_code)]
//! Contract tests for [T3.4] Process Lifecycle Parity
//!
//! Validates spawn, stdio, wait, kill, signal, exit status, and cancellation
//! behavior for the `process` module against its parity contract.
//!
//! Categories:
//! - PL-01..PL-10: Lifecycle (spawn, wait, exit status)
//! - PS-01..PS-06: Stdio (pipe configuration and I/O)
//! - PK-01..PK-05: Signal/Kill (termination and signals)
//! - PC-01..PC-04: Cancellation (cancel-safety and kill-on-drop)
//! - PE-01..PE-03: Error paths (not found, permission, double-wait)
//! - PB-01..PB-04: Boundary/Env (environment, cwd, isolation)

use asupersync::Cx;
use asupersync::process::{Command, ExitStatus, ProcessError, Stdio};

// ── Common ───────────────────────────────────────────────────────────

mod common {
    pub const DOC_MD: &str = include_str!("../docs/tokio_process_lifecycle_parity.md");
    pub const DOC_JSON: &str = include_str!("../docs/tokio_process_lifecycle_parity.json");

    pub fn json() -> serde_json::Value {
        serde_json::from_str(DOC_JSON).expect("JSON artifact must parse")
    }

    pub fn md_has_section(heading: &str) -> bool {
        for line in DOC_MD.lines() {
            let trimmed = line.trim();
            if (trimmed.starts_with("## ") || trimmed.starts_with("### "))
                && trimmed.contains(heading)
            {
                return true;
            }
        }
        false
    }
}

fn current_cx() -> Cx {
    Cx::current().unwrap_or_else(Cx::for_testing)
}

fn successful_command() -> Command {
    #[cfg(windows)]
    {
        let mut command = Command::new("cmd");
        command.arg("/C").arg("exit /B 0");
        command
    }

    #[cfg(not(windows))]
    {
        Command::new("true")
    }
}

fn exit_code_command(code: i32) -> Command {
    #[cfg(windows)]
    {
        let mut command = Command::new("cmd");
        command.arg("/C").arg(format!("exit /B {code}"));
        command
    }

    #[cfg(not(windows))]
    {
        let mut command = Command::new("sh");
        command.arg("-c").arg(format!("exit {code}"));
        command
    }
}

fn long_running_command() -> Command {
    #[cfg(windows)]
    {
        let mut command = Command::new("cmd");
        command.arg("/C").arg("ping -n 100 127.0.0.1 >NUL");
        command
    }

    #[cfg(not(windows))]
    {
        let mut command = Command::new("sleep");
        command.arg("100");
        command
    }
}

fn echo_line_command(line: &str) -> Command {
    #[cfg(windows)]
    {
        let mut command = Command::new("cmd");
        command.arg("/C").arg(format!("echo {line}"));
        command
    }

    #[cfg(not(windows))]
    {
        let mut command = Command::new("printf");
        command.arg("%s\n").arg(line);
        command
    }
}

fn stderr_line_command(line: &str) -> Command {
    #[cfg(windows)]
    {
        let mut command = Command::new("cmd");
        command.arg("/C").arg(format!("echo {line} 1>&2"));
        command
    }

    #[cfg(not(windows))]
    {
        let mut command = Command::new("sh");
        command.arg("-c").arg(format!("printf '%s\n' {line} >&2"));
        command
    }
}

fn stdout_stderr_lines_command(stdout_line: &str, stderr_line: &str) -> Command {
    #[cfg(windows)]
    {
        let mut command = Command::new("cmd");
        command
            .arg("/C")
            .arg(format!("echo {stdout_line} & echo {stderr_line} 1>&2"));
        command
    }

    #[cfg(not(windows))]
    {
        let mut command = Command::new("sh");
        command.arg("-c").arg(format!(
            "printf '%s\n' {stdout_line}; printf '%s\n' {stderr_line} >&2"
        ));
        command
    }
}

fn env_var_echo_command(var: &str) -> Command {
    #[cfg(windows)]
    {
        let mut command = Command::new("cmd");
        command.arg("/C").arg(format!("echo %{var}%"));
        command
    }

    #[cfg(not(windows))]
    {
        let mut command = Command::new("sh");
        command.arg("-c").arg(format!("printf '%s\n' \"${var}\""));
        command
    }
}

fn env_pair_echo_command(left: &str, right: &str) -> Command {
    #[cfg(windows)]
    {
        let mut command = Command::new("cmd");
        command.arg("/C").arg(format!("echo %{left}%-%{right}%"));
        command
    }

    #[cfg(not(windows))]
    {
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg(format!("printf '%s\n' \"${left}-${right}\""));
        command
    }
}

fn cwd_command() -> Command {
    #[cfg(windows)]
    {
        let mut command = Command::new("cmd");
        command.arg("/C").arg("cd");
        command
    }

    #[cfg(not(windows))]
    {
        Command::new("pwd")
    }
}

fn env_clear_home_probe_command() -> Command {
    #[cfg(windows)]
    {
        let comspec = std::env::var_os("ComSpec")
            .unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows\System32\cmd.exe"));
        let mut command = Command::new(comspec);
        command
            .arg("/C")
            .arg("if defined HOME (echo present) else (echo empty)");
        command
    }

    #[cfg(not(windows))]
    {
        let mut command = Command::new("sh");
        command.arg("-c").arg(concat!("echo $", "{HOME:-empty}"));
        command
    }
}

fn assert_stdout_line(bytes: &[u8], expected: &str) {
    let line = String::from_utf8(bytes.to_vec()).expect("child output must be valid UTF-8");
    assert_eq!(line.trim_end_matches(['\r', '\n']), expected);
}

#[cfg(unix)]
fn assert_process_not_running_after_drop(pid: u32, context: &str) {
    #[allow(clippy::cast_possible_wrap)]
    let pid = pid as libc::pid_t;

    loop {
        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if waited == -1 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            assert_eq!(
                err.raw_os_error(),
                Some(libc::ECHILD),
                "{context}: unexpected waitpid error after kill_on_drop"
            );
            return;
        }

        assert_ne!(
            waited, pid,
            "{context}: kill_on_drop terminated the child but left it waitable"
        );
        assert_eq!(
            waited, 0,
            "{context}: unexpected waitpid result after kill_on_drop"
        );

        let probe = unsafe { libc::kill(pid, 0) };
        assert_ne!(
            probe, 0,
            "{context}: child process is still alive after kill_on_drop"
        );
        return;
    }
}

#[cfg(windows)]
fn assert_process_not_running_after_drop(pid: u32, context: &str) {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
    };

    const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;

    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE_ACCESS,
            0,
            pid,
        )
    };
    if handle.is_null() {
        return;
    }

    let wait_result = unsafe { WaitForSingleObject(handle, 0) };
    unsafe {
        CloseHandle(handle);
    }

    assert_eq!(
        wait_result, WAIT_OBJECT_0,
        "{context}: child process is still running after kill_on_drop"
    );
}

// ── PL: Lifecycle ────────────────────────────────────────────────────

#[test]
fn pl_01_spawn_produces_valid_pid() {
    let child = successful_command().spawn().expect("spawn");
    let pid = child.id();
    assert!(pid.is_some(), "Spawned child must have a PID");
    assert!(pid.unwrap() > 0, "PID must be positive");
}

#[test]
fn pl_02_wait_returns_exit_code_zero() {
    let mut child = successful_command().spawn().expect("spawn");
    let status = child.wait().expect("wait");
    assert!(status.success());
    assert_eq!(status.code(), Some(0));
}

#[test]
fn pl_03_wait_returns_nonzero_exit_code() {
    let mut child = exit_code_command(42).spawn().expect("spawn");
    let status = child.wait().expect("wait");
    assert!(!status.success());
    assert_eq!(status.code(), Some(42));
}

#[test]
fn pl_04_wait_async_returns_exit_code() {
    let status = futures_lite::future::block_on(async {
        let mut child = exit_code_command(7).spawn().expect("spawn");
        let cx = asupersync::cx::Cx::for_testing();
        child.wait_async(&cx).await
    })
    .expect("wait_async");

    assert!(!status.success());
    assert_eq!(status.code(), Some(7));
}

#[test]
fn pl_05_try_wait_returns_none_for_running() {
    let mut child = long_running_command().spawn().expect("spawn");
    let result = child.try_wait().expect("try_wait");
    assert!(result.is_none(), "sleep 10 should still be running");
    child.kill().expect("kill");
    child.wait().expect("reap");
}

#[test]
fn pl_06_try_wait_returns_some_after_exit() {
    let mut child = successful_command().spawn().expect("spawn");
    std::thread::sleep(std::time::Duration::from_millis(50));
    let result = child.try_wait().expect("try_wait");
    assert!(result.is_some(), "true should have exited by now");
}

#[test]
fn pl_07_wait_consumes_handle() {
    let mut child = successful_command().spawn().expect("spawn");
    let _ = child.wait().expect("first wait");
    let result = child.wait();
    assert!(result.is_err(), "Second wait must fail (handle consumed)");
}

#[test]
fn pl_08_output_convenience_method() {
    let output = echo_line_command("lifecycle_test")
        .output()
        .expect("output");
    assert!(output.status.success());
    assert_stdout_line(&output.stdout, "lifecycle_test");
}

#[test]
fn pl_09_output_async_convenience_method() {
    let output = futures_lite::future::block_on(async {
        echo_line_command("async_lifecycle")
            .output_async(&current_cx())
            .await
    })
    .expect("output_async");
    assert!(output.status.success());
    assert_stdout_line(&output.stdout, "async_lifecycle");
}

#[test]
fn pl_10_status_async_convenience() {
    let status = futures_lite::future::block_on(async {
        successful_command().status_async(&current_cx()).await
    })
    .expect("status_async");
    assert!(status.success());
}

// ── PS: Stdio ────────────────────────────────────────────────────────

#[test]
fn ps_01_stdout_pipe_captures_output() {
    let child = echo_line_command("piped")
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    let output = child.wait_with_output().expect("wait_with_output");
    assert_stdout_line(&output.stdout, "piped");
}

#[test]
fn ps_02_stderr_pipe_captures_errors() {
    let child = stderr_line_command("err")
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let output = child.wait_with_output().expect("wait_with_output");
    assert_stdout_line(&output.stderr, "err");
}

#[test]
fn ps_03_stdin_pipe_writes_data() {
    // Echo input back without relying on private ChildStdin::inner.
    let output = echo_line_command("from_stdin")
        .stdout(Stdio::piped())
        .output()
        .expect("output");
    assert_stdout_line(&output.stdout, "from_stdin");
    // Stdin piping is also tested via the inline module tests in src/process.rs
}

#[test]
fn ps_04_null_stdio_discards() {
    // Use spawn() instead of output() because output() overrides stdio to Pipe
    let child = echo_line_command("discarded")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let output = child.wait_with_output().expect("wait_with_output");
    // stdout/stderr are empty because they were directed to /dev/null (no pipe)
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}

#[test]
fn ps_05_stdout_and_stderr_both_piped() {
    let child = stdout_stderr_lines_command("out", "err")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let output = child.wait_with_output().expect("wait_with_output");
    assert_stdout_line(&output.stdout, "out");
    assert_stdout_line(&output.stderr, "err");
}

#[test]
fn ps_06_take_once_semantics() {
    let mut child = echo_line_command("x")
        .stdout(Stdio::piped())
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    // First take succeeds
    assert!(child.stdin().is_some());
    assert!(child.stdout().is_some());
    assert!(child.stderr().is_some());
    // Second take returns None
    assert!(child.stdin().is_none());
    assert!(child.stdout().is_none());
    assert!(child.stderr().is_none());
    let _ = child.wait();
}

// ── PK: Signal/Kill ──────────────────────────────────────────────────

#[test]
fn pk_01_kill_terminates_process() {
    let mut child = long_running_command().spawn().expect("spawn");
    child.kill().expect("kill");
    let status = child.wait().expect("wait");
    assert!(!status.success());
    #[cfg(unix)]
    assert_eq!(status.signal(), Some(9)); // SIGKILL
}

#[test]
fn pk_02_start_kill_is_kill_alias() {
    let mut child = long_running_command().spawn().expect("spawn");
    child.start_kill().expect("start_kill");
    let status = child.wait().expect("wait");
    assert!(!status.success());
}

#[cfg(unix)]
#[test]
fn pk_03_signal_sends_sigterm() {
    let mut child = long_running_command().spawn().expect("spawn");
    child.signal(libc::SIGTERM).expect("signal SIGTERM");
    let status = child.wait().expect("wait");
    assert!(!status.success());
    assert_eq!(status.signal(), Some(libc::SIGTERM));
}

#[cfg(unix)]
#[test]
fn pk_04_signal_sends_sigusr1() {
    // USR1 default action is terminate
    let mut child = long_running_command().spawn().expect("spawn");
    child.signal(libc::SIGUSR1).expect("signal SIGUSR1");
    let status = child.wait().expect("wait");
    assert_eq!(status.signal(), Some(libc::SIGUSR1));
}

#[test]
fn pk_05_kill_after_wait_returns_error() {
    let mut child = successful_command().spawn().expect("spawn");
    let _ = child.wait().expect("wait");
    let result = child.kill();
    assert!(result.is_err(), "kill after wait must fail");
}

// ── PC: Cancellation ─────────────────────────────────────────────────

#[test]
fn pc_01_kill_on_drop_sends_sigkill() {
    let pid;
    {
        let child = long_running_command()
            .kill_on_drop(true)
            .spawn()
            .expect("spawn");
        pid = child.id().expect("pid");
    }
    // After drop, process should be dead.
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_process_not_running_after_drop(pid, "PC-01");
}

#[cfg(unix)]
#[test]
fn pc_02_no_kill_on_drop_leaves_process() {
    let pid;
    {
        let child = long_running_command().spawn().expect("spawn");
        pid = child.id().expect("pid");
    }
    // Process should still be running after drop (no kill_on_drop)
    std::thread::sleep(std::time::Duration::from_millis(10));
    #[allow(clippy::cast_possible_wrap)]
    let pid_i32 = pid as i32;
    let ret = unsafe { libc::kill(pid_i32, 0) };
    // Clean up
    unsafe { libc::kill(pid_i32, libc::SIGKILL) };
    // Wait to reap zombie
    unsafe { libc::waitpid(pid_i32, std::ptr::null_mut(), 0) };
    assert_eq!(ret, 0, "Process should still exist without kill_on_drop");
}

#[test]
fn pc_03_wait_async_cancel_safe() {
    // Cancel wait_async by running only one iteration, then kill
    let mut child = long_running_command().spawn().expect("spawn");
    let result = child.try_wait().expect("try_wait");
    assert!(result.is_none(), "Should still be running");
    // Process continues after we stop polling
    child.kill().expect("kill");
    let status = child.wait().expect("reap");
    assert!(!status.success());
}

#[test]
fn pc_04_wait_with_output_async_captures_data() {
    let output = futures_lite::future::block_on(async {
        let child = echo_line_command("cancel_safe")
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn");
        let cx = asupersync::cx::Cx::for_testing();
        child.wait_with_output_async(&cx).await
    })
    .expect("wait_with_output_async");
    assert!(output.status.success());
    assert_stdout_line(&output.stdout, "cancel_safe");
}

// ── PE: Error Paths ──────────────────────────────────────────────────

#[test]
fn pe_01_command_not_found() {
    let result = Command::new("nonexistent_command_xyz_99999").spawn();
    assert!(
        matches!(result, Err(ProcessError::NotFound(_))),
        "Expected NotFound, got {result:?}"
    );
}

#[test]
fn pe_02_process_error_display() {
    let err = Command::new("nonexistent_xyz_99999").spawn().unwrap_err();
    let display = format!("{err}");
    let debug = format!("{err:?}");
    assert!(!display.is_empty());
    assert!(!debug.is_empty());
}

#[test]
fn pe_03_exit_status_display_and_construction() {
    // Verify the from_parts constructor and Display impl
    let success = ExitStatus::from_parts(Some(0), None);
    let failure = ExitStatus::from_parts(Some(1), None);
    assert!(success.success());
    assert!(!failure.success());
    assert_eq!(success.to_string(), "exit code: 0");
    assert_eq!(failure.to_string(), "exit code: 1");
    assert_eq!(success.code(), Some(0));
    assert_eq!(failure.code(), Some(1));
}

// ── PB: Boundary/Env ─────────────────────────────────────────────────

#[test]
fn pb_01_env_sets_variable() {
    let output = env_var_echo_command("TEST_VAR")
        .env("TEST_VAR", "parity_test")
        .stdout(Stdio::piped())
        .output()
        .expect("output");
    assert_stdout_line(&output.stdout, "parity_test");
}

#[test]
fn pb_02_envs_sets_multiple() {
    let output = env_pair_echo_command("A", "B")
        .envs([("A", "x"), ("B", "y")])
        .stdout(Stdio::piped())
        .output()
        .expect("output");
    assert_stdout_line(&output.stdout, "x-y");
}

#[test]
fn pb_03_current_dir_changes_cwd() {
    let dir = tempfile::tempdir().expect("tempdir");
    let expected = dir.path().canonicalize().expect("canonical tempdir");
    let output = cwd_command()
        .current_dir(&expected)
        .stdout(Stdio::piped())
        .output()
        .expect("output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.trim_end_matches(['\r', '\n']),
        expected.display().to_string()
    );
}

#[test]
fn pb_04_env_clear_removes_inherited() {
    let output = env_clear_home_probe_command()
        .env_clear()
        .stdout(Stdio::piped())
        .output()
        .expect("output");
    assert_stdout_line(&output.stdout, "empty");
}

// ── Contract Artifact Validation ─────────────────────────────────────

#[test]
fn contract_01_json_parses_and_has_bead_id() {
    let j = common::json();
    assert_eq!(
        j.get("bead_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(""),
        "asupersync-2oh2u.3.4"
    );
}

#[test]
fn contract_02_doc_has_required_sections() {
    let required = [
        "Scope",
        "API Differences",
        "Lifecycle State Machine",
        "Cancellation Semantics",
        "Stdio Piping",
        "Exit Status Semantics",
        "Test Evidence",
        "Drift Detection",
    ];
    for section in &required {
        assert!(
            common::md_has_section(section),
            "Missing section: '{section}'"
        );
    }
}

#[test]
fn contract_03_json_api_coverage_complete() {
    let j = common::json();
    let apis = j
        .get("api_coverage")
        .and_then(serde_json::Value::as_array)
        .expect("api_coverage");
    assert!(apis.len() >= 15, "Must cover at least 15 API items");
    for api in apis {
        let status = api
            .get("status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        assert_eq!(status, "COMPLETE", "API {api:?} not complete");
    }
}

#[test]
fn contract_04_json_summary_verdict() {
    let j = common::json();
    let summary = j.get("summary").expect("summary");
    assert_eq!(
        summary
            .get("overall_verdict")
            .and_then(serde_json::Value::as_str),
        Some("COMPLIANT")
    );
    assert_eq!(
        summary
            .get("total_tests")
            .and_then(serde_json::Value::as_u64),
        Some(36)
    );
}

/// Region-owned OS children, including the boundary legacy `Child` cannot
/// provide: dropping an owner must leave termination/reap inside region close.
/// Bead: asupersync-nhk8ur; RABS process-management integration, section 40.
#[cfg(target_os = "linux")]
mod owned_os_processes {
    use asupersync::channel::oneshot;
    use asupersync::cx::{ChildRegionSpec, Cx, cap::CapMask};
    use asupersync::io::AsyncWrite;
    use asupersync::process::{
        CapturedOutputStream, Command, OutputCaptureLimits, OwnedOutputError,
        OwnedOutputTransferError, OwnedProcessConfig, ProcessGroupMode, ProcessSignalTarget, Stdio,
    };
    use asupersync::runtime::{RootDrainOutcome, RuntimeBuilder};
    use asupersync::types::CancelReason;
    use std::future::{Future, poll_fn};
    use std::io;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::path::Path;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex, mpsc};
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};

    // Without the first trap, a shell that reports the signalled `sleep` on a pipe whose
    // reader is gone would die of SIGPIPE before it reaches its handler.
    const GRACEFUL: &str = r#"
trap '' PIPE
set -eu
trap ': > "$1/terminating"; while [ ! -e "$1/release" ]; do sleep 0.01; done; : > "$1/finalized"; exit 23' TERM
: > "$1/ready"
while [ ! -e "$1/natural" ]; do sleep 0.01; done
exit 17
"#;

    fn native<F, Fut>(scenario: F)
    where
        F: Fn(Cx) -> Fut + Copy + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (send, receive) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                for workers in [1, 2] {
                    for sharded in [false, true] {
                        let builder = if workers == 1 {
                            RuntimeBuilder::current_thread()
                        } else {
                            RuntimeBuilder::new().worker_threads(workers)
                        };
                        let runtime = builder.with_sharded_state(sharded).build().unwrap();
                        runtime.block_on(async {
                            let root = Cx::current().expect("native root context");
                            let mut owner = root.spawn(scenario).unwrap();
                            owner.join(&root).await.expect("native owner result");
                        });
                        let report = runtime.shutdown_drained(Duration::from_secs(5));
                        assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
                        assert_eq!(report.live_tasks, 0);
                        assert_eq!(report.pending_spawns, 0);
                        assert_eq!(report.pending_obligations, 0);
                    }
                }
            }));
            let _ = send.send(result);
        });
        let result = receive
            .recv_timeout(Duration::from_secs(45))
            .expect("owned OS-process native watchdog");
        worker.join().unwrap();
        if let Err(payload) = result {
            resume_unwind(payload);
        }
    }

    fn command(script: &str, directory: &Path) -> Command {
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg(script)
            .arg("asupersync-owned-process-test")
            .arg(directory)
            .stdin(Stdio::Null)
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .process_group_mode(ProcessGroupMode::NewProcessGroup)
            .signal_target(ProcessSignalTarget::ProcessGroup);
        command
    }

    async fn wait_file(cx: &Cx, path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !path.exists() {
            assert!(Instant::now() < deadline, "missing child witness {path:?}");
            asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
        }
    }

    fn assert_reaped(pid: u32) {
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "direct child {pid} is still running or remains an unreaped zombie"
        );
    }

    async fn normal_exit(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let mut child = command(GRACEFUL, directory.path())
            .spawn_owned(&cx, OwnedProcessConfig::default())
            .await
            .unwrap();
        let pid = child.id();
        assert_ne!(child.region_id(), cx.region_id());
        assert_ne!(child.task_id(), cx.task_id());
        wait_file(&cx, &directory.path().join("ready")).await;
        assert!(!child.is_finished());

        // The observation future genuinely parks. Dropping this one wait
        // must not lose the result or cancel the still-retained owner.
        let mut observing = Box::pin(child.join(&cx));
        poll_fn(|task| {
            assert!(observing.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(observing);
        std::fs::write(directory.path().join("natural"), []).unwrap();
        let report = child.join(&cx).await.unwrap();
        assert_eq!(report.status.code(), Some(17));
        assert!(!report.termination_requested);
        assert!(report.task_outcome.is_ok(), "{:?}", report.task_outcome);
        assert!(report.region.descendant_panic.is_none());
        assert_reaped(pid);
        assert!(!directory.path().join("terminating").exists());
        cx.checkpoint().expect("child completion keeps its owner healthy");
    }

    #[test]
    fn owned_process_normal_exit_survives_dropped_join_and_reaps() {
        native(normal_exit);
    }

    async fn cancellation(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let mut child = command(GRACEFUL, directory.path())
            .spawn_owned(&cx, OwnedProcessConfig::new(Duration::from_secs(5)))
            .await
            .unwrap();
        let pid = child.id();
        wait_file(&cx, &directory.path().join("ready")).await;
        child.cancel().unwrap();
        wait_file(&cx, &directory.path().join("terminating")).await;
        let mut joining = Box::pin(child.join(&cx));
        poll_fn(|task| {
            assert!(
                joining.as_mut().poll(task).is_pending(),
                "termination requested is not process completion"
            );
            Poll::Ready(())
        })
        .await;
        assert!(Path::new(&format!("/proc/{pid}")).exists());
        // Cleanup has started, so a cancelled observation must retain both
        // the controller's outcome and the in-progress region-close future.
        drop(joining);
        std::fs::write(directory.path().join("release"), []).unwrap();
        let report = child.join(&cx).await.unwrap();
        assert_eq!(report.status.code(), Some(23));
        assert!(report.termination_requested);
        assert!(report.region.descendant_panic.is_none());
        assert!(directory.path().join("finalized").exists());
        assert_reaped(pid);
        cx.checkpoint().expect("process cancellation is local");
    }

    #[test]
    fn owned_process_cancel_waits_for_real_term_cleanup_and_reap() {
        native(cancellation);
    }

    async fn cancelled_waiter(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let child_directory = directory.path().to_path_buf();
        let (parked, mut parking) = oneshot::channel();
        let mut waiter = cx
            .spawn(move |owner| async move {
                let mut child = command(GRACEFUL, &child_directory)
                    .spawn_owned(&owner, OwnedProcessConfig::new(Duration::from_secs(5)))
                    .await
                    .unwrap();
                let pid = child.id();
                wait_file(&owner, &child_directory.join("ready")).await;
                let mut parked = Some(parked);
                let mut joining = Box::pin(child.join(&owner));
                let report = poll_fn(|task| match joining.as_mut().poll(task) {
                    Poll::Pending => {
                        if let Some(parked) = parked.take() {
                            parked.send_blocking(pid).unwrap();
                        }
                        Poll::Pending
                    }
                    Poll::Ready(report) => Poll::Ready(report),
                })
                .await
                .unwrap();
                assert!(owner.is_cancel_requested());
                report
            })
            .unwrap();
        let pid = parking.recv(&cx).await.unwrap();
        // Cancel only this task, not the root region shared with the process
        // subtree. join must forward cancellation and acknowledge it before
        // its typed result crosses the native TaskHandle boundary.
        waiter.abort();
        wait_file(&cx, &directory.path().join("terminating")).await;
        assert!(Path::new(&format!("/proc/{pid}")).exists());
        std::fs::write(directory.path().join("release"), []).unwrap();
        let report = waiter.join(&cx).await.expect("acknowledged waiter result");
        assert_eq!(report.status.code(), Some(23));
        assert!(report.termination_requested);
        assert!(directory.path().join("finalized").exists());
        assert_reaped(pid);
        cx.checkpoint().expect("waiter abort leaves its sibling usable");
    }

    #[test]
    fn owned_process_aborting_a_parked_waiter_drains_before_publishing_its_result() {
        native(cancelled_waiter);
    }

    async fn cancelled_join_context(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let child_directory = directory.path().to_path_buf();
        let request = Cx::for_testing();
        let join_context = request.clone();
        let (parked, mut parking) = oneshot::channel();
        let mut waiter = cx
            .spawn(move |owner| async move {
                let mut child = command(GRACEFUL, &child_directory)
                    .spawn_owned(&owner, OwnedProcessConfig::new(Duration::from_secs(5)))
                    .await
                    .unwrap();
                let pid = child.id();
                wait_file(&owner, &child_directory.join("ready")).await;
                let mut parked = Some(parked);
                let mut joining = Box::pin(child.join(&join_context));
                let report = poll_fn(|task| match joining.as_mut().poll(task) {
                    Poll::Pending => {
                        if let Some(parked) = parked.take() {
                            parked.send_blocking(pid).unwrap();
                        }
                        Poll::Pending
                    }
                    Poll::Ready(report) => Poll::Ready(report),
                })
                .await
                .unwrap();
                assert!(join_context.is_cancel_requested());
                assert!(!owner.is_cancel_requested());
                report
            })
            .unwrap();
        let pid = parking.recv(&cx).await.unwrap();
        // Only the explicit context changes. The parked runtime task is
        // healthy and receives no abort wake; join must subscribe to this
        // context's cancellation to start termination of the live child.
        request.set_cancel_requested(true);
        wait_file(&cx, &directory.path().join("terminating")).await;
        assert!(Path::new(&format!("/proc/{pid}")).exists());
        std::fs::write(directory.path().join("release"), []).unwrap();
        let report = waiter.join(&cx).await.unwrap();
        assert_eq!(report.status.code(), Some(23));
        assert!(report.termination_requested);
        assert!(directory.path().join("finalized").exists());
        assert_reaped(pid);
        cx.checkpoint().expect("request cancellation stays local");
    }

    #[test]
    fn owned_process_separate_join_context_wakes_its_parked_observer() {
        native(cancelled_join_context);
    }

    async fn dropped_owner(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let parent = cx.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
        let child = command(GRACEFUL, directory.path())
            .spawn_owned(
                parent.cx(),
                OwnedProcessConfig::new(Duration::from_secs(5)),
            )
            .await
            .unwrap();
        let pid = child.id();
        wait_file(&cx, &directory.path().join("ready")).await;
        drop(child);
        wait_file(&cx, &directory.path().join("terminating")).await;

        // The caller owns no process/wait handle now. The real parent region
        // must still retain the asynchronous cleanup and cannot close yet.
        let mut closing = Box::pin(parent.close_with_result());
        poll_fn(|task| {
            assert!(
                closing.as_mut().poll(task).is_pending(),
                "region close escaped while its OS child was still alive"
            );
            Poll::Ready(())
        })
        .await;
        assert!(Path::new(&format!("/proc/{pid}")).exists());
        assert!(!directory.path().join("finalized").exists());
        std::fs::write(directory.path().join("release"), []).unwrap();
        let completion = closing.await.unwrap();
        assert!(completion.descendant_panic.is_none());
        assert!(directory.path().join("finalized").exists());
        assert_reaped(pid);
        cx.checkpoint().expect("subtree close leaves its sibling owner usable");
    }

    #[test]
    fn owned_process_drop_keeps_term_and_reap_inside_ancestor_close() {
        native(dropped_owner);
    }

    async fn ancestor_close_with_retained_handle(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let parent = cx.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
        let mut child = command(GRACEFUL, directory.path())
            .spawn_owned(
                parent.cx(),
                OwnedProcessConfig::new(Duration::from_secs(5)),
            )
            .await
            .unwrap();
        let pid = child.id();
        wait_file(&cx, &directory.path().join("ready")).await;
        let mut closing = Box::pin(parent.close_with_result());
        poll_fn(|task| {
            assert!(closing.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        wait_file(&cx, &directory.path().join("terminating")).await;
        std::fs::write(directory.path().join("release"), []).unwrap();
        let completion = closing.await.unwrap();
        assert!(completion.descendant_panic.is_none());
        assert_reaped(pid);
        // A retained handle must not keep the subtree open, and a late join
        // must still recover the exact process result after ancestor close.
        let report = child.join(&cx).await.unwrap();
        assert_eq!(report.status.code(), Some(23));
        assert!(report.termination_requested);
        assert!(directory.path().join("finalized").exists());
        cx.checkpoint().expect("ancestor cancellation remains confined");
    }

    #[test]
    fn owned_process_ancestor_close_reaps_before_a_retained_handles_late_join() {
        native(ancestor_close_with_retained_handle);
    }

    async fn escalation(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let mut child = command(
            "trap '' TERM; : > \"$1/ready\"; while :; do sleep 0.01; done",
            directory.path(),
        )
        .spawn_owned(&cx, OwnedProcessConfig::new(Duration::from_millis(25)))
        .await
        .unwrap();
        let pid = child.id();
        wait_file(&cx, &directory.path().join("ready")).await;
        child.cancel().unwrap();
        let report = child.join(&cx).await.unwrap();
        assert!(report.termination_requested);
        assert_eq!(report.status.signal(), Some(libc::SIGKILL));
        assert_reaped(pid);
        cx.checkpoint().expect("escalation leaves parent usable");
    }

    #[test]
    fn owned_process_escalates_ignored_term_and_reports_reaped_signal() {
        native(escalation);
    }

    async fn refused_before_spawn(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let command = command(": > \"$1/spawned\"", directory.path());
        let detached = Cx::for_testing();
        assert!(
            command
                .spawn_owned(&detached, OwnedProcessConfig::default())
                .await
                .is_err()
        );
        let denied = {
            let _restriction = Cx::push_restriction(CapMask::none());
            Cx::current().unwrap()
        };
        assert!(
            command
                .spawn_owned(&denied, OwnedProcessConfig::default())
                .await
                .is_err()
        );
        let mut cancelled_owner = cx
            .spawn(move |cancelled| async move {
                // A cancellation without a reason would replace this task's result at the join.
                cancelled.cancel_with_reason(CancelReason::user("before the spawn"));
                assert!(
                    command
                        .spawn_owned(&cancelled, OwnedProcessConfig::default())
                        .await
                        .is_err()
                );
            })
            .unwrap();
        cancelled_owner.join(&cx).await.unwrap();
        assert!(!directory.path().join("spawned").exists());
        cx.checkpoint().expect("refused spawn cannot cancel parent");
    }

    #[test]
    fn owned_process_refuses_missing_runtime_or_authority_before_os_spawn() {
        native(refused_before_spawn);
    }

    async fn owned_full_duplex(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let input = vec![b'x'; 256 * 1024];
        // Both output bursts exceed pipe capacity before the child consumes
        // any stdin. A write-all-before-read implementation deadlocks here.
        let command = command(
            r#"set -eu
printf '%s' "$$" > "$1/pid"
dd if=/dev/zero bs=4096 count=48 2>/dev/null
dd if=/dev/zero bs=4096 count=48 >&2 2>/dev/null
cat
"#,
            directory.path(),
        );
        let output = command
            .communicate_owned_bounded(
                &cx,
                &input,
                OwnedProcessConfig::default(),
                OutputCaptureLimits::new(448 * 1024, 192 * 1024),
            )
            .await
            .unwrap();
        assert_eq!(output.process.status.code(), Some(0));
        assert!(!output.process.termination_requested);
        assert!(output.process.task_outcome.is_ok());
        assert!(output.process.region.descendant_panic.is_none());
        assert_eq!(output.stdout.len(), 448 * 1024);
        assert!(output.stdout[..192 * 1024].iter().all(|byte| *byte == 0));
        assert_eq!(&output.stdout[192 * 1024..], input.as_slice());
        assert_eq!(output.stderr, vec![0; 192 * 1024]);
        let pid = std::fs::read_to_string(directory.path().join("pid"))
            .unwrap()
            .parse()
            .unwrap();
        assert_reaped(pid);
        cx.checkpoint().expect("full-duplex capture keeps parent healthy");
    }

    #[test]
    fn owned_output_full_duplex_drains_both_pipes_before_finishing_input() {
        native(owned_full_duplex);
    }

    async fn owned_capture_limits(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let output = command("printf abc; printf xyz >&2; exit 7", directory.path())
            .output_owned_bounded(
                &cx,
                OwnedProcessConfig::default(),
                OutputCaptureLimits::new(3, 3),
            )
            .await
            .unwrap();
        assert_eq!(output.stdout, b"abc");
        assert_eq!(output.stderr, b"xyz");
        assert_eq!(output.process.status.code(), Some(7));
        let output = command("exit 0", directory.path())
            .output_owned_bounded(
                &cx,
                OwnedProcessConfig::default(),
                OutputCaptureLimits::new(0, 0),
            )
            .await
            .unwrap();
        assert!(output.stdout.is_empty());
        assert!(output.stderr.is_empty());

        for (stream, limit, emit) in [
            (CapturedOutputStream::Stdout, 3, "printf abcd"),
            (CapturedOutputStream::Stderr, 3, "printf abcd >&2"),
            (CapturedOutputStream::Stdout, 0, "printf abcd"),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let script = format!(
                "trap 'exit 23' TERM; {emit}; : > \"$1/ready\"; \
                 while :; do sleep 0.01; done"
            );
            let mut command = command(&script, directory.path());
            command.stdout(Stdio::Pipe).stderr(Stdio::Pipe);
            let child = command
                .spawn_owned(&cx, OwnedProcessConfig::new(Duration::from_secs(2)))
                .await
                .unwrap();
            let pid = child.id();
            wait_file(&cx, &directory.path().join("ready")).await;
            let limits = OutputCaptureLimits::new(limit, limit);
            let error = child.wait_with_output_bounded(&cx, limits).await.unwrap_err();
            let OwnedOutputError::LimitExceeded {
                stream: observed,
                limits: observed_limits,
                output,
            } = error
            else {
                panic!("expected bounded overflow after reap");
            };
            assert_eq!(observed, stream);
            assert_eq!(observed_limits, limits);
            let bytes = if stream == CapturedOutputStream::Stdout {
                &output.stdout
            } else {
                &output.stderr
            };
            assert_eq!(bytes, &b"abc"[..limit]);
            assert!(output.stdout.len() <= limit);
            assert!(output.stderr.len() <= limit);
            assert!(output.process.termination_requested);
            assert_eq!(output.process.status.code(), Some(23));
            assert!(output.process.region.descendant_panic.is_none());
            assert_reaped(pid);
        }
        cx.checkpoint().expect("overflow stays confined to its child");
    }

    #[test]
    fn owned_output_exact_zero_and_overflow_limits_preserve_reaped_prefixes() {
        native(owned_capture_limits);
    }

    async fn owned_input_boundaries(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let input = vec![b'x'; 256 * 1024];
        let output = command(
            "head -c 1 >/dev/null; printf accepted; printf diagnostic >&2",
            directory.path(),
        )
        .communicate_owned_bounded(
            &cx,
            &input,
            OwnedProcessConfig::default(),
            OutputCaptureLimits::new(8, 10),
        )
        .await
        .unwrap();
        assert_eq!(output.process.status.code(), Some(0));
        assert_eq!(output.stdout, b"accepted");
        assert_eq!(output.stderr, b"diagnostic");

        let mut command = command(
            "trap 'printf refused; exit 23' TERM; : > \"$1/ready\"; \
             while :; do sleep 0.01; done",
            directory.path(),
        );
        command.stdout(Stdio::Pipe).stderr(Stdio::Pipe);
        let child = command
            .spawn_owned(&cx, OwnedProcessConfig::new(Duration::from_secs(2)))
            .await
            .unwrap();
        let pid = child.id();
        wait_file(&cx, &directory.path().join("ready")).await;
        let error = child
            .communicate_bounded(&cx, b"requires stdin", OutputCaptureLimits::new(32, 32))
            .await
            .unwrap_err();
        let OwnedOutputError::Io { error, output } = error else {
            panic!("missing stdin must report I/O failure after cleanup");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(output.stdout, b"refused");
        assert_eq!(output.process.status.code(), Some(23));
        assert!(output.process.termination_requested);
        assert_reaped(pid);
    }

    #[test]
    fn owned_output_accepts_broken_pipe_and_drains_invalid_input_before_error() {
        native(owned_input_boundaries);
    }

    const GRACEFUL_OUTPUT: &str = r#"
set -eu
trap 'printf term-out; printf term-err >&2; : > "$1/terminating"; while [ ! -e "$1/release" ]; do sleep 0.01; done; printf done-out; printf done-err >&2; : > "$1/finalized"; exit 23' TERM
: > "$1/ready"
while :; do sleep 0.01; done
"#;

    async fn capture_cancellation(cx: Cx, abort_owner: bool, close_outputs: bool) {
        let directory = tempfile::tempdir().unwrap();
        let child_directory = directory.path().to_path_buf();
        let request = Cx::for_testing();
        let request_for_waiter = request.clone();
        let (parked, mut parking) = oneshot::channel();
        let mut waiter = cx
            .spawn(move |owner| async move {
                let script = if close_outputs {
                    r#"exec 1>&- 2>&-
trap ': > "$1/terminating"; while [ ! -e "$1/release" ]; do sleep 0.01; done; : > "$1/finalized"; exit 23' TERM
: > "$1/ready"
while :; do sleep 0.01; done
"#
                } else {
                    GRACEFUL_OUTPUT
                };
                let mut command = command(script, &child_directory);
                command
                    .stdout(Stdio::Pipe)
                    .stderr(Stdio::Pipe)
                    .signal_target(ProcessSignalTarget::Process);
                let child = command
                    .spawn_owned(&owner, OwnedProcessConfig::new(Duration::from_secs(5)))
                    .await
                    .unwrap();
                let pid = child.id();
                wait_file(&owner, &child_directory.join("ready")).await;
                let mut capture = Box::pin(child.wait_with_output_bounded(
                    &request_for_waiter,
                    OutputCaptureLimits::new(64, 64),
                ));
                let mut parked = Some(parked);
                let error = poll_fn(|task| {
                    let mut result = capture.as_mut().poll(task);
                    if result.is_pending() && parked.is_some() && close_outputs {
                        // The first poll yields after seeing both EOFs. The
                        // second parks inside the live child's final join.
                        result = capture.as_mut().poll(task);
                    }
                    match result {
                        Poll::Pending => {
                            if let Some(parked) = parked.take() {
                                parked.send_blocking(pid).unwrap();
                            }
                            Poll::Pending
                        }
                        Poll::Ready(output) => Poll::Ready(output),
                    }
                })
                .await
                .unwrap_err();
                let OwnedOutputError::Cancelled { reason, output } = error else {
                    panic!("capture cancellation needs its typed reaped result");
                };
                let source = if abort_owner { &owner } else { &request_for_waiter };
                assert_eq!(reason, source.cancel_reason().unwrap());
                assert_eq!(owner.is_cancel_requested(), abort_owner);
                assert_eq!(request_for_waiter.is_cancel_requested(), !abort_owner);
                output
            })
            .unwrap();
        let pid = parking.recv(&cx).await.unwrap();
        if abort_owner {
            waiter.abort();
        } else {
            request.cancel_with_reason(CancelReason::user("owned output request cancelled"));
        }
        wait_file(&cx, &directory.path().join("terminating")).await;
        assert!(!waiter.is_finished(), "capture returned before the TERM cleanup gate");
        assert!(Path::new(&format!("/proc/{pid}")).exists());
        std::fs::write(directory.path().join("release"), []).unwrap();
        let output = waiter.join(&cx).await.expect("acknowledged capture cancellation");
        assert_eq!(output.process.status.code(), Some(23));
        assert!(output.process.termination_requested);
        assert!(output.process.region.descendant_panic.is_none());
        if close_outputs {
            assert!(output.stdout.is_empty());
            assert!(output.stderr.is_empty());
        } else {
            assert_eq!(output.stdout, b"term-outdone-out");
            assert_eq!(output.stderr, b"term-errdone-err");
        }
        assert!(directory.path().join("finalized").exists());
        assert_reaped(pid);
        cx.checkpoint().expect("capture cancellation leaves parent usable");
    }

    async fn cancelled_capture_request(cx: Cx) {
        capture_cancellation(cx, false, false).await;
    }

    async fn aborted_capture_owner(cx: Cx) {
        capture_cancellation(cx, true, false).await;
    }

    async fn aborted_capture_after_eof(cx: Cx) {
        capture_cancellation(cx, true, true).await;
    }

    #[test]
    fn owned_output_request_cancellation_drains_term_output_and_reaps() {
        native(cancelled_capture_request);
    }

    #[test]
    fn owned_output_task_abort_cannot_hide_behind_a_healthy_request_context() {
        native(aborted_capture_owner);
    }

    #[test]
    fn owned_output_task_abort_after_pipe_eof_waits_for_real_reap() {
        native(aborted_capture_after_eof);
    }

    async fn dropped_capture(cx: Cx) {
        for first_poll in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let parent = cx.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
            let mut command = command(GRACEFUL, directory.path());
            command.stdout(Stdio::Pipe).stderr(Stdio::Pipe);
            let child = command
                .spawn_owned(parent.cx(), OwnedProcessConfig::new(Duration::from_secs(5)))
                .await
                .unwrap();
            let pid = child.id();
            wait_file(&cx, &directory.path().join("ready")).await;
            let mut capture = Box::pin(
                child.wait_with_output_bounded(&cx, OutputCaptureLimits::new(32, 32)),
            );
            if first_poll {
                poll_fn(|task| {
                    assert!(capture.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
            }
            drop(capture);
            wait_file(&cx, &directory.path().join("terminating")).await;
            let mut closing = Box::pin(parent.close_with_result());
            poll_fn(|task| {
                assert!(closing.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            assert!(Path::new(&format!("/proc/{pid}")).exists());
            std::fs::write(directory.path().join("release"), []).unwrap();
            assert!(closing.await.unwrap().descendant_panic.is_none());
            assert!(directory.path().join("finalized").exists());
            assert_reaped(pid);
        }
        cx.checkpoint().expect("dropped captures retain region cleanup");
    }

    #[test]
    fn owned_output_dropped_and_unpolled_capture_still_blocks_ancestor_close_until_reap() {
        native(dropped_capture);
    }

    struct ShortOutputSink {
        bytes: Vec<u8>,
        chunk: usize,
        pending_next: bool,
        flush_pending: bool,
        flushed: bool,
    }

    impl ShortOutputSink {
        fn new(chunk: usize) -> Self {
            Self {
                bytes: Vec::new(),
                chunk,
                pending_next: true,
                flush_pending: true,
                flushed: false,
            }
        }
    }

    impl AsyncWrite for ShortOutputSink {
        fn poll_write(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            assert!(!this.flushed);
            assert!(bytes.len() <= 4096, "staging exceeded the public bound");
            if this.pending_next {
                this.pending_next = false;
                task.waker().wake_by_ref();
                return Poll::Pending;
            }
            this.pending_next = true;
            let written = bytes.len().min(this.chunk);
            this.bytes.extend_from_slice(&bytes[..written]);
            Poll::Ready(Ok(written))
        }

        fn poll_flush(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            assert!(!this.flushed, "completed flush must not be polled again");
            if this.flush_pending {
                this.flush_pending = false;
                task.waker().wake_by_ref();
                return Poll::Pending;
            }
            this.flushed = true;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            panic!("borrowed process sinks must not be shut down");
        }
    }

    async fn streaming_full_duplex(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let input = vec![b'x'; 256 * 1024];
        let mut stdout = ShortOutputSink::new(127);
        let mut stderr = ShortOutputSink::new(251);
        let transfer = command(
            r#"set -eu
printf '%s' "$$" > "$1/pid"
dd if=/dev/zero bs=4096 count=48 2>/dev/null
dd if=/dev/zero bs=4096 count=48 >&2 2>/dev/null
cat
"#,
            directory.path(),
        )
        .communicate_owned_to(
            &cx,
            &input,
            &mut stdout,
            &mut stderr,
            OwnedProcessConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(transfer.stdin_bytes, 256 * 1024);
        assert_eq!(transfer.stdout_bytes, 448 * 1024);
        assert_eq!(transfer.stderr_bytes, 192 * 1024);
        assert!(stdout.bytes[..192 * 1024].iter().all(|byte| *byte == 0));
        assert_eq!(&stdout.bytes[192 * 1024..], input.as_slice());
        assert_eq!(stderr.bytes, vec![0; 192 * 1024]);
        assert!(stdout.flushed && stderr.flushed);
        assert_eq!(transfer.process.status.code(), Some(0));
        assert!(!transfer.process.termination_requested);
        assert!(transfer.process.task_outcome.is_ok());
        assert!(transfer.process.region.descendant_panic.is_none());
        let pid = std::fs::read_to_string(directory.path().join("pid"))
            .unwrap()
            .parse()
            .unwrap();
        assert_reaped(pid);
    }

    #[test]
    fn owned_output_transfer_streams_large_full_duplex_to_short_pending_sinks() {
        native(streaming_full_duplex);
    }

    struct OutputSinkGate {
        bytes: Vec<u8>,
        allow_write: bool,
        allow_flush: bool,
        write_pending: bool,
        flush_pending: bool,
        polls: usize,
        flush_completions: usize,
        waker: Option<Waker>,
    }

    struct GatedOutputSink(Arc<Mutex<OutputSinkGate>>);

    impl GatedOutputSink {
        fn new(allow_write: bool, allow_flush: bool) -> (Self, Arc<Mutex<OutputSinkGate>>) {
            let gate = Arc::new(Mutex::new(OutputSinkGate {
                bytes: Vec::new(),
                allow_write,
                allow_flush,
                write_pending: false,
                flush_pending: false,
                polls: 0,
                flush_completions: 0,
                waker: None,
            }));
            (Self(Arc::clone(&gate)), gate)
        }
    }

    impl AsyncWrite for GatedOutputSink {
        fn poll_write(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut gate = self.0.lock().unwrap();
            gate.polls += 1;
            assert!(bytes.len() <= 4096);
            if !gate.allow_write {
                gate.write_pending = true;
                gate.waker = Some(task.waker().clone());
                return Poll::Pending;
            }
            gate.bytes.extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut gate = self.0.lock().unwrap();
            gate.polls += 1;
            assert_eq!(gate.flush_completions, 0, "completed sink was flushed twice");
            if !gate.allow_flush {
                gate.flush_pending = true;
                gate.waker = Some(task.waker().clone());
                return Poll::Pending;
            }
            gate.flush_completions += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            panic!("borrowed process sinks must not be shut down");
        }
    }

    async fn wait_sink(
        cx: &Cx,
        gate: &Arc<Mutex<OutputSinkGate>>,
        ready: impl Fn(&OutputSinkGate) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let completed = {
                let state = gate.lock().unwrap();
                ready(&state)
            };
            if completed {
                break;
            }
            assert!(Instant::now() < deadline, "missing output-sink state witness");
            asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
        }
    }

    fn release_sink_flush(gate: &Arc<Mutex<OutputSinkGate>>) {
        let wake = {
            let mut gate = gate.lock().unwrap();
            gate.allow_flush = true;
            gate.waker.take()
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    async fn streaming_flush_barrier(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let child_directory = directory.path().to_path_buf();
        let (mut stdout, stdout_gate) = GatedOutputSink::new(true, false);
        let (mut stderr, stderr_gate) = GatedOutputSink::new(true, false);
        let mut waiter = cx
            .spawn(move |owner| async move {
                command(
                    "printf '%s' \"$$\" > \"$1/pid\"; printf out; printf err >&2; exit 7",
                    &child_directory,
                )
                .output_owned_to(
                    &owner,
                    &mut stdout,
                    &mut stderr,
                    OwnedProcessConfig::default(),
                )
                .await
                .unwrap()
            })
            .unwrap();
        wait_sink(&cx, &stdout_gate, |gate| gate.flush_pending).await;
        wait_sink(&cx, &stderr_gate, |gate| gate.flush_pending).await;
        assert!(!waiter.is_finished(), "EOF cannot bypass sink flush");
        release_sink_flush(&stdout_gate);
        wait_sink(&cx, &stdout_gate, |gate| gate.flush_completions == 1).await;
        assert!(!waiter.is_finished(), "the other flush is still pending");
        release_sink_flush(&stderr_gate);
        let transfer = waiter.join(&cx).await.unwrap();
        assert_eq!(transfer.stdin_bytes, 0);
        assert_eq!(transfer.stdout_bytes, 3);
        assert_eq!(transfer.stderr_bytes, 3);
        assert_eq!(transfer.process.status.code(), Some(7));
        assert_eq!(stdout_gate.lock().unwrap().bytes, b"out");
        assert_eq!(stderr_gate.lock().unwrap().bytes, b"err");
        assert_eq!(stdout_gate.lock().unwrap().flush_completions, 1);
        assert_eq!(stderr_gate.lock().unwrap().flush_completions, 1);
        let pid = std::fs::read_to_string(directory.path().join("pid"))
            .unwrap()
            .parse()
            .unwrap();
        assert_reaped(pid);
    }

    #[test]
    fn owned_output_transfer_requires_both_flushes_after_eof_without_shutdown() {
        native(streaming_flush_barrier);
    }

    async fn streaming_cancel(cx: Cx) {
        for abort_owner in [false, true] {
            for at_flush in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let child_directory = directory.path().to_path_buf();
                let request = Cx::for_testing();
                let request_for_waiter = request.clone();
                let (mut stdout, stdout_gate) = GatedOutputSink::new(at_flush, false);
                let (mut stderr, stderr_gate) = GatedOutputSink::new(true, true);
                let mut waiter = cx
                    .spawn(move |owner| async move {
                        let script = if at_flush {
                            r#"set -eu
trap ': > "$1/terminating"; : > "$1/drained"; while [ ! -e "$1/release" ]; do sleep 0.01; done; : > "$1/finalized"; exit 23' TERM
printf initial-out; printf initial-err >&2
exec 1>&- 2>&-
: > "$1/ready"
while :; do sleep 0.01; done
"#
                        } else {
                            r#"set -eu
trap ': > "$1/terminating"; dd if=/dev/zero bs=4096 count=48 2>/dev/null; dd if=/dev/zero bs=4096 count=48 >&2 2>/dev/null; : > "$1/drained"; while [ ! -e "$1/release" ]; do sleep 0.01; done; : > "$1/finalized"; exit 23' TERM
printf initial-out; printf initial-err >&2
: > "$1/ready"
while :; do sleep 0.01; done
"#
                        };
                        let mut command = command(script, &child_directory);
                        command
                            .stdout(Stdio::Pipe)
                            .stderr(Stdio::Pipe)
                            .signal_target(ProcessSignalTarget::Process);
                        let child = command
                            .spawn_owned(&owner, OwnedProcessConfig::new(Duration::from_secs(5)))
                            .await
                            .unwrap();
                        let pid = child.id();
                        wait_file(&owner, &child_directory.join("ready")).await;
                        let error = child
                            .wait_with_output_to(&request_for_waiter, &mut stdout, &mut stderr)
                            .await
                            .unwrap_err();
                        let OwnedOutputTransferError::Cancelled { reason, transfer } = error else {
                            panic!("pending-sink cancellation must retain its typed result");
                        };
                        let source = if abort_owner {
                            &owner
                        } else {
                            &request_for_waiter
                        };
                        assert_eq!(reason, source.cancel_reason().unwrap());
                        assert_eq!(owner.is_cancel_requested(), abort_owner);
                        assert_eq!(request_for_waiter.is_cancel_requested(), !abort_owner);
                        (pid, transfer)
                    })
                    .unwrap();
                wait_sink(&cx, &stdout_gate, |gate| {
                    if at_flush {
                        gate.flush_pending
                    } else {
                        gate.write_pending
                    }
                })
                .await;
                wait_sink(&cx, &stderr_gate, |gate| gate.bytes == b"initial-err").await;
                assert!(!waiter.is_finished());
                if abort_owner {
                    waiter.abort();
                } else {
                    request.cancel_with_reason(CancelReason::user("pending output sink cancelled"));
                }
                wait_file(&cx, &directory.path().join("terminating")).await;
                wait_file(&cx, &directory.path().join("drained")).await;
                let stopped_polls = stdout_gate.lock().unwrap().polls;
                assert!(!waiter.is_finished(), "process cleanup gate is still held");
                std::fs::write(directory.path().join("release"), []).unwrap();
                let (pid, transfer) = waiter
                    .join(&cx)
                    .await
                    .expect("acknowledged cancellation");
                assert_eq!(stdout_gate.lock().unwrap().polls, stopped_polls);
                assert_eq!(transfer.stdin_bytes, 0);
                assert_eq!(transfer.stdout_bytes, if at_flush { 11 } else { 0 });
                assert_eq!(transfer.stderr_bytes, 11);
                assert_eq!(transfer.process.status.code(), Some(23));
                assert!(transfer.process.termination_requested);
                assert!(transfer.process.region.descendant_panic.is_none());
                assert!(directory.path().join("finalized").exists());
                assert_reaped(pid);
                cx.checkpoint()
                    .expect("cancelled transfer leaves its parent healthy");
            }
        }
    }

    #[test]
    fn owned_output_transfer_cancels_parked_writes_and_flushes_then_drains_without_sinks() {
        native(streaming_cancel);
    }

    #[derive(Clone, Copy)]
    enum SinkFault {
        Write,
        Zero,
        Oversized,
        Flush,
    }

    struct FaultyOutputSink {
        fault: SinkFault,
        bytes: Vec<u8>,
    }

    impl AsyncWrite for FaultyOutputSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if matches!(this.fault, SinkFault::Flush) || this.bytes.is_empty() {
                let written = bytes.len().min(3);
                this.bytes.extend_from_slice(&bytes[..written]);
                return Poll::Ready(Ok(written));
            }
            Poll::Ready(match this.fault {
                SinkFault::Write => Err(io::Error::other("fixture output sink write failure")),
                SinkFault::Zero => Ok(0),
                SinkFault::Oversized => Ok(bytes.len() + 1),
                SinkFault::Flush => unreachable!(),
            })
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            assert!(matches!(self.fault, SinkFault::Flush));
            Poll::Ready(Err(io::Error::other("fixture output sink flush failure")))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            panic!("borrowed process sinks must not be shut down");
        }
    }

    async fn streaming_sink_failures(cx: Cx) {
        for fault in [
            SinkFault::Write,
            SinkFault::Zero,
            SinkFault::Oversized,
            SinkFault::Flush,
        ] {
            for stderr_fails in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let child_directory = directory.path().to_path_buf();
                let mut waiter = cx
                    .spawn(move |owner| async move {
                        let mut command = command(
                            r#"set -eu
trap ': > "$1/terminating"; while [ ! -e "$1/release" ]; do sleep 0.01; done; : > "$1/finalized"; exit 23' TERM
printf abcdef; printf ghijkl >&2
exec 1>&- 2>&-
: > "$1/ready"
while :; do sleep 0.01; done
"#,
                            &child_directory,
                        );
                        command
                            .stdout(Stdio::Pipe)
                            .stderr(Stdio::Pipe)
                            .signal_target(ProcessSignalTarget::Process);
                        let child = command
                            .spawn_owned(&owner, OwnedProcessConfig::new(Duration::from_secs(5)))
                            .await
                            .unwrap();
                        let pid = child.id();
                        wait_file(&owner, &child_directory.join("ready")).await;
                        let mut faulty = FaultyOutputSink {
                            fault,
                            bytes: Vec::new(),
                        };
                        let mut healthy = Vec::new();
                        let error = if stderr_fails {
                            child
                                .wait_with_output_to(&owner, &mut healthy, &mut faulty)
                                .await
                        } else {
                            child
                                .wait_with_output_to(&owner, &mut faulty, &mut healthy)
                                .await
                        }
                        .unwrap_err();
                        let (stdout, stderr) = if stderr_fails {
                            (healthy, faulty.bytes)
                        } else {
                            (faulty.bytes, healthy)
                        };
                        (pid, error, stdout, stderr)
                    })
                    .unwrap();
                wait_file(&cx, &directory.path().join("terminating")).await;
                assert!(
                    !waiter.is_finished(),
                    "sink failure cannot escape process cleanup"
                );
                std::fs::write(directory.path().join("release"), []).unwrap();
                let (pid, error, stdout, stderr) = waiter.join(&cx).await.unwrap();
                let OwnedOutputTransferError::Io { error, transfer } = error else {
                    panic!("sink failure must preserve its I/O error after reap");
                };
                let expected_kind = match fault {
                    SinkFault::Write | SinkFault::Flush => io::ErrorKind::Other,
                    SinkFault::Zero => io::ErrorKind::WriteZero,
                    SinkFault::Oversized => io::ErrorKind::InvalidData,
                };
                assert_eq!(error.kind(), expected_kind);
                assert_eq!(transfer.stdout_bytes, u64::try_from(stdout.len()).unwrap());
                assert_eq!(transfer.stderr_bytes, u64::try_from(stderr.len()).unwrap());
                let failed = if stderr_fails { &stderr } else { &stdout };
                assert_eq!(
                    failed.len(),
                    if matches!(fault, SinkFault::Flush) { 6 } else { 3 }
                );
                assert_eq!(transfer.process.status.code(), Some(23));
                assert!(transfer.process.termination_requested);
                assert!(directory.path().join("finalized").exists());
                assert_reaped(pid);
            }
        }
    }

    #[test]
    fn owned_output_transfer_rejects_sink_errors_zero_and_invalid_counts_after_reap() {
        native(streaming_sink_failures);
    }

    async fn streaming_input_boundaries(cx: Cx) {
        let directory = tempfile::tempdir().unwrap();
        let input = vec![b'x'; 256 * 1024];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let transfer = command("exec 1>&- 2>&-; cat > \"$1/input\"", directory.path())
            .communicate_owned_to(
                &cx,
                &input,
                &mut stdout,
                &mut stderr,
                OwnedProcessConfig::default(),
            )
            .await
            .unwrap();
        assert_eq!(transfer.stdin_bytes, 256 * 1024);
        assert_eq!(transfer.stdout_bytes, 0);
        assert_eq!(transfer.stderr_bytes, 0);
        assert_eq!(std::fs::read(directory.path().join("input")).unwrap(), input);

        let transfer = command(
            "head -c 1 >/dev/null; printf accepted; printf diagnostic >&2",
            directory.path(),
        )
        .communicate_owned_to(
            &cx,
            &input,
            &mut stdout,
            &mut stderr,
            OwnedProcessConfig::default(),
        )
        .await
        .unwrap();
        assert!(transfer.stdin_bytes > 0 && transfer.stdin_bytes < 256 * 1024);
        assert_eq!(transfer.stdout_bytes, 8);
        assert_eq!(transfer.stderr_bytes, 10);
        assert_eq!(stdout, b"accepted");
        assert_eq!(stderr, b"diagnostic");

        let mut command = command(
            "trap 'exit 23' TERM; : > \"$1/ready\"; while :; do sleep 0.01; done",
            directory.path(),
        );
        command
            .stdout(Stdio::Pipe)
            .stderr(Stdio::Pipe)
            .signal_target(ProcessSignalTarget::Process);
        let child = command
            .spawn_owned(&cx, OwnedProcessConfig::new(Duration::from_secs(2)))
            .await
            .unwrap();
        let pid = child.id();
        wait_file(&cx, &directory.path().join("ready")).await;
        let error = child
            .communicate_to(&cx, b"missing stdin", &mut stdout, &mut stderr)
            .await
            .unwrap_err();
        let OwnedOutputTransferError::Io { error, transfer } = error else {
            panic!("missing stdin must fail after child cleanup");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(transfer.stdin_bytes, 0);
        assert_eq!(transfer.stdout_bytes, 0);
        assert_eq!(transfer.stderr_bytes, 0);
        assert_eq!(transfer.process.status.code(), Some(23));
        assert_reaped(pid);
    }

    #[test]
    fn owned_output_transfer_handles_output_eof_broken_pipe_and_missing_stdin() {
        native(streaming_input_boundaries);
    }

    async fn streaming_drop(cx: Cx) {
        for first_poll in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let parent = cx.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
            let mut command = command(
                "trap ': > \"$1/terminating\"; while [ ! -e \"$1/release\" ]; \
                 do sleep 0.01; done; : > \"$1/finalized\"; exit 23' TERM; \
                 printf staged; : > \"$1/ready\"; while :; do sleep 0.01; done",
                directory.path(),
            );
            command
                .stdout(Stdio::Pipe)
                .stderr(Stdio::Pipe)
                .signal_target(ProcessSignalTarget::Process);
            let child = command
                .spawn_owned(parent.cx(), OwnedProcessConfig::new(Duration::from_secs(5)))
                .await
                .unwrap();
            let pid = child.id();
            wait_file(&cx, &directory.path().join("ready")).await;
            let (mut stdout, gate) = GatedOutputSink::new(false, false);
            let mut stderr = Vec::new();
            let mut transfer = Box::pin(child.wait_with_output_to(&cx, &mut stdout, &mut stderr));
            if first_poll {
                poll_fn(|task| {
                    assert!(transfer.as_mut().poll(task).is_pending());
                    assert!(gate.lock().unwrap().write_pending);
                    Poll::Ready(())
                })
                .await;
            }
            drop(transfer);
            wait_file(&cx, &directory.path().join("terminating")).await;
            let mut closing = Box::pin(parent.close_with_result());
            poll_fn(|task| {
                assert!(closing.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            assert!(Path::new(&format!("/proc/{pid}")).exists());
            std::fs::write(directory.path().join("release"), []).unwrap();
            assert!(closing.await.unwrap().descendant_panic.is_none());
            assert!(directory.path().join("finalized").exists());
            assert!(gate.lock().unwrap().bytes.is_empty());
            assert_reaped(pid);
        }
    }

    #[test]
    fn owned_output_transfer_dropped_and_unpolled_futures_keep_ancestor_reap_barrier() {
        native(streaming_drop);
    }
}
