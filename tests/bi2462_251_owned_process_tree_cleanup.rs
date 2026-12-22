//! Regression and stress tests for `asupersync-bi2462.251`:
//! region-owned Unix process groups must not leave stubborn grandchildren
//! (that ignore `SIGTERM`) alive after cancellation/region close, must preserve
//! intentional helpers on normal exit by default while reporting them, and
//! must terminate them when `terminate_group_on_exit` is enabled.

#![cfg(unix)]
#![recursion_limit = "256"]

use asupersync::Cx;
use asupersync::io::AsyncReadExt;
use asupersync::process::{
    Command, OwnedProcessConfig, OwnedProcessError, ProcessGroupMode, ProcessSignalTarget, Stdio,
};
use asupersync::runtime::{RootDrainOutcome, RuntimeBuilder};
use std::path::Path;
use std::time::{Duration, Instant};

struct CleanupGuard(Vec<u32>);

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        for &pid in &self.0 {
            let _ = std::process::Command::new("kill")
                .args(["-9", &pid.to_string()])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

#[cfg(target_os = "linux")]
fn is_pid_alive(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let state = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().next());
    !matches!(state, None | Some("Z" | "X" | "x"))
}

#[cfg(not(target_os = "linux"))]
fn is_pid_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(target_os = "linux")]
fn live_pgrp_members(pgid: u32, exclude: Option<u32>) -> Vec<u32> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if exclude == Some(pid) {
            continue;
        }
        let Ok(stat) =
            std::fs::read_to_string(Path::new("/proc").join(pid.to_string()).join("stat"))
        else {
            continue;
        };
        let Some((_, rest)) = stat.rsplit_once(") ") else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let Some(state) = fields.next() else {
            continue;
        };
        if matches!(state, "Z" | "X" | "x") {
            continue;
        }
        let _ppid = fields.next();
        let Some(pgrp) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pgrp == pgid {
            out.push(pid);
        }
    }
    out.sort_unstable();
    out
}

#[cfg(not(target_os = "linux"))]
fn live_pgrp_members(pgid: u32, exclude: Option<u32>) -> Vec<u32> {
    let Ok(output) = std::process::Command::new("ps")
        .args(["-ax", "-o", "pid=,pgid=,stat="])
        .output()
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut fields = line.split_whitespace();
        let Some(pid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(member_pgid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(stat) = fields.next() else {
            continue;
        };
        if exclude == Some(pid) || stat.starts_with('Z') {
            continue;
        }
        if member_pgid == pgid {
            out.push(pid);
        }
    }
    out.sort_unstable();
    out
}

#[cfg(target_os = "linux")]
fn find_live_pids_with_env_marker(marker: &str) -> Vec<u32> {
    let needle = marker.as_bytes();
    let self_pid = std::process::id();
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return found;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == self_pid || !is_pid_alive(pid) {
            continue;
        }
        let Ok(env_bytes) = std::fs::read(format!("/proc/{pid}/environ")) else {
            continue;
        };
        if env_bytes.windows(needle.len()).any(|w| w == needle) {
            found.push(pid);
        }
    }
    found.sort_unstable();
    found
}

async fn read_until_marker(
    cx: &Cx,
    stdout: &mut asupersync::process::ChildStdout,
    marker: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 256];
    let deadline = Instant::now() + Duration::from_secs(10);
    while !buf.windows(marker.len()).any(|w| w == marker) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for marker {:?}; got {:?}",
            String::from_utf8_lossy(marker),
            String::from_utf8_lossy(&buf)
        );
        match asupersync::time::timeout(cx.now(), Duration::from_secs(5), stdout.read(&mut chunk))
            .await
        {
            Ok(Ok(0)) => panic!(
                "stdout EOF before marker {:?}; got {:?}",
                String::from_utf8_lossy(marker),
                String::from_utf8_lossy(&buf)
            ),
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
            }
            Ok(Err(e)) => panic!("read stdout failed: {e}"),
            Err(_) => panic!(
                "timed out waiting for stdout chunk; got {:?}",
                String::from_utf8_lossy(&buf)
            ),
        }
    }
    buf
}

fn group_shell_command(script: &str) -> Command {
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(script)
        .stdin(Stdio::Null)
        .stdout(Stdio::Pipe)
        .stderr(Stdio::Null)
        .process_group_mode(ProcessGroupMode::NewProcessGroup)
        .signal_target(ProcessSignalTarget::ProcessGroup);
    cmd
}

async fn wait_for_non_leader_members(cx: &Cx, pgid: u32) -> Vec<u32> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let found = live_pgrp_members(pgid, Some(pgid));
        if !found.is_empty() {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "descendant never appeared in pgid {pgid}"
        );
        asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
    }
}

#[test]
fn cancelled_owned_process_kills_stubborn_grandchild_before_region_closes() {
    let runtime = RuntimeBuilder::new().worker_threads(2).build().unwrap();
    let mut guard = CleanupGuard(Vec::new());

    runtime.block_on(async {
        let cx = Cx::current().expect("runtime root Cx");
        let mut child = group_shell_command(r#"(trap "" TERM; echo ready; exec sleep 600) & wait"#)
            .spawn_owned(&cx, OwnedProcessConfig::new(Duration::from_millis(100)))
            .await
            .expect("spawn_owned");
        let pgid = child.id();
        let mut stdout = child.take_stdout().expect("stdout pipe");
        let _ = read_until_marker(&cx, &mut stdout, b"ready\n").await;

        let members = wait_for_non_leader_members(&cx, pgid).await;
        guard.0.extend_from_slice(&members);
        let sleeper = members[0];
        assert!(is_pid_alive(sleeper), "sleeper {sleeper} must be alive");

        // Prove the sleeper ignores SIGTERM before cancelling the owned child.
        let term_status = std::process::Command::new("kill")
            .args(["-TERM", &sleeper.to_string()])
            .status()
            .expect("send direct SIGTERM to sleeper");
        assert!(term_status.success());
        asupersync::time::sleep(cx.now(), Duration::from_millis(50)).await;
        assert!(
            is_pid_alive(sleeper),
            "sleeper {sleeper} must ignore SIGTERM (control failed)"
        );

        let cancel_started = Instant::now();
        child.cancel().expect("cancel owned process");
        let report = child.join(&cx).await.expect("join cancelled owned process");
        let elapsed_ms = cancel_started.elapsed().as_millis();
        let still_alive: Vec<u32> = members.iter().copied().filter(|&p| is_pid_alive(p)).collect();
        eprintln!(
            "bi2462_251_stubborn pgid={pgid} members={members:?} elapsed_ms={elapsed_ms} \
             status={:?} term_req={} sigkilled={} survivors={:?} escape_possible={} still_alive={still_alive:?}",
            report.status,
            report.termination_requested,
            report.group_sigkill_count,
            report.surviving_group_members,
            report.descendant_escape_possible
        );

        assert!(report.termination_requested);
        assert!(
            report.group_sigkill_count >= 1,
            "expected >= 1 group member to require SIGKILL, got {}",
            report.group_sigkill_count
        );
        assert!(
            report.surviving_group_members.is_empty(),
            "expected no surviving group members in report, got {:?}",
            report.surviving_group_members
        );
        assert!(report.descendant_escape_possible);
        assert!(
            still_alive.is_empty(),
            "stubborn grandchild(ren) {still_alive:?} survived region close after cancellation (pgid={pgid})"
        );
    });

    let drained = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(drained.outcome, RootDrainOutcome::Quiescent, "{drained:?}");
}

#[test]
fn cancelled_owned_process_polite_tree_exits_on_sigterm_without_sigkill() {
    let runtime = RuntimeBuilder::new().worker_threads(2).build().unwrap();
    let mut guard = CleanupGuard(Vec::new());

    runtime.block_on(async {
        let cx = Cx::current().expect("runtime root Cx");
        let mut child = group_shell_command(r#"(echo ready; exec sleep 600) & wait"#)
            .spawn_owned(&cx, OwnedProcessConfig::new(Duration::from_secs(5)))
            .await
            .expect("spawn_owned");
        let pgid = child.id();
        let mut stdout = child.take_stdout().expect("stdout pipe");
        let _ = read_until_marker(&cx, &mut stdout, b"ready\n").await;

        let members = wait_for_non_leader_members(&cx, pgid).await;
        guard.0.extend_from_slice(&members);

        let started = Instant::now();
        child.cancel().expect("cancel polite tree");
        let report = child.join(&cx).await.expect("join polite tree");
        let elapsed = started.elapsed();
        let still_alive: Vec<u32> = members
            .iter()
            .copied()
            .filter(|&p| is_pid_alive(p))
            .collect();
        eprintln!(
            "bi2462_251_polite pgid={pgid} members={members:?} elapsed_ms={} \
             sigkilled={} survivors={:?} still_alive={still_alive:?}",
            elapsed.as_millis(),
            report.group_sigkill_count,
            report.surviving_group_members
        );

        assert!(report.termination_requested);
        assert_eq!(
            report.group_sigkill_count, 0,
            "polite tree must exit on SIGTERM without SIGKILL"
        );
        assert!(report.surviving_group_members.is_empty());
        assert!(still_alive.is_empty());
        assert!(
            elapsed < Duration::from_secs(3),
            "polite tree must exit well before 5s grace, took {elapsed:?}"
        );
    });

    let drained = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(drained.outcome, RootDrainOutcome::Quiescent, "{drained:?}");
}

#[test]
fn normal_exit_reports_survivor_by_default_and_kills_when_terminate_group_on_exit_is_enabled() {
    let runtime = RuntimeBuilder::new().worker_threads(2).build().unwrap();
    let mut guard = CleanupGuard(Vec::new());

    runtime.block_on(async {
        let cx = Cx::current().expect("runtime root Cx");

        // Subcase A: default `terminate_group_on_exit = false` leaves the
        // intentional helper running after the leader exits normally and
        // reports its PID in `surviving_group_members`.
        let mut child_default = group_shell_command(
            r#"sh -c 'trap "" TERM; echo "HELPER_PID=$$"; exec sleep 600' & exit 0"#,
        )
        .spawn_owned(&cx, OwnedProcessConfig::new(Duration::from_millis(100)))
        .await
        .expect("spawn default normal-exit leader");
        let pgid_default = child_default.id();
        let mut stdout_default = child_default.take_stdout().expect("stdout pipe");
        let line = read_until_marker(&cx, &mut stdout_default, b"\n").await;
        let text = String::from_utf8_lossy(&line);
        let helper_pid: u32 = text
            .lines()
            .find_map(|l| l.strip_prefix("HELPER_PID=")?.trim().parse().ok())
            .unwrap_or_else(|| panic!("missing HELPER_PID in {text:?}"));
        assert_ne!(
            helper_pid, pgid_default,
            "HELPER_PID must identify the grandchild, not the leader shell"
        );
        guard.0.push(helper_pid);

        let report_default = child_default
            .join(&cx)
            .await
            .expect("join normal-exit leader (default)");
        guard
            .0
            .extend_from_slice(&report_default.surviving_group_members);
        eprintln!(
            "bi2462_251_leader_exit_default pgid={pgid_default} helper={helper_pid} \
             status={:?} term_req={} sigkilled={} survivors={:?}",
            report_default.status,
            report_default.termination_requested,
            report_default.group_sigkill_count,
            report_default.surviving_group_members
        );
        assert_eq!(report_default.status.code(), Some(0));
        assert!(!report_default.termination_requested);
        assert_eq!(report_default.group_sigkill_count, 0);
        assert!(
            is_pid_alive(helper_pid),
            "default normal exit must leave intentional helper {helper_pid} running"
        );
        assert!(
            report_default.surviving_group_members.contains(&helper_pid),
            "report must name surviving helper {helper_pid}, got {:?}",
            report_default.surviving_group_members
        );

        // Clean up subcase A's intentional helper before subcase B.
        let _ = std::process::Command::new("kill")
            .args(["-9", &helper_pid.to_string()])
            .status();

        // Subcase B: `terminate_group_on_exit = true` kills the stubborn
        // grandchild after normal leader exit before the region closes.
        let mut child_term = group_shell_command(
            r#"sh -c 'trap "" TERM; echo "HELPER_PID=$$"; exec sleep 600' & exit 0"#,
        )
        .spawn_owned(
            &cx,
            OwnedProcessConfig::new(Duration::from_millis(80)).with_terminate_group_on_exit(true),
        )
        .await
        .expect("spawn terminate_group_on_exit leader");
        let pgid_term = child_term.id();
        let mut stdout_term = child_term.take_stdout().expect("stdout pipe");
        let line_term = read_until_marker(&cx, &mut stdout_term, b"\n").await;
        let text_term = String::from_utf8_lossy(&line_term);
        let helper_pid_term: u32 = text_term
            .lines()
            .find_map(|l| l.strip_prefix("HELPER_PID=")?.trim().parse().ok())
            .unwrap_or_else(|| panic!("missing HELPER_PID in {text_term:?}"));
        assert_ne!(
            helper_pid_term, pgid_term,
            "HELPER_PID must identify the grandchild, not the leader shell"
        );
        guard.0.push(helper_pid_term);

        let report_term = child_term
            .join(&cx)
            .await
            .expect("join normal-exit leader (terminate_group_on_exit)");
        eprintln!(
            "bi2462_251_leader_exit_terminate pgid={pgid_term} helper={helper_pid_term} \
             status={:?} term_req={} sigkilled={} survivors={:?}",
            report_term.status,
            report_term.termination_requested,
            report_term.group_sigkill_count,
            report_term.surviving_group_members
        );
        assert_eq!(report_term.status.code(), Some(0));
        assert!(!report_term.termination_requested);
        assert!(
            report_term.group_sigkill_count >= 1,
            "expected stubborn helper to require SIGKILL, got {}",
            report_term.group_sigkill_count
        );
        assert!(report_term.surviving_group_members.is_empty());
        assert!(
            !is_pid_alive(helper_pid_term),
            "helper {helper_pid_term} must be dead when terminate_group_on_exit is true"
        );
    });

    let drained = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(drained.outcome, RootDrainOutcome::Quiescent, "{drained:?}");
}

#[test]
fn cancelled_owned_process_kills_double_forked_stubborn_descendant() {
    let runtime = RuntimeBuilder::new().worker_threads(2).build().unwrap();
    let mut guard = CleanupGuard(Vec::new());

    runtime.block_on(async {
        let cx = Cx::current().expect("runtime root Cx");
        // Double fork: middle subshell spawns stubborn great-grandchild and
        // immediately exits 0 so the great-grandchild is reparented to PID 1
        // while remaining in the managed process group.
        let mut child = group_shell_command(
            r#"sh -c 'sh -c "trap \"\" TERM; echo GG_PID=\$\$; exec sleep 600" & exit 0' && sleep 600"#,
        )
        .spawn_owned(&cx, OwnedProcessConfig::new(Duration::from_millis(80)))
        .await
        .expect("spawn double-fork leader");
        let pgid = child.id();
        let mut stdout = child.take_stdout().expect("stdout pipe");
        let line = read_until_marker(&cx, &mut stdout, b"\n").await;
        let text = String::from_utf8_lossy(&line);
        let gg_pid: u32 = text
            .lines()
            .find_map(|l| l.strip_prefix("GG_PID=")?.trim().parse().ok())
            .unwrap_or_else(|| panic!("missing GG_PID in {text:?}"));
        assert_ne!(
            gg_pid, pgid,
            "GG_PID must identify the great-grandchild, not the leader shell"
        );
        guard.0.push(gg_pid);
        assert!(is_pid_alive(gg_pid), "double-forked {gg_pid} must be alive");

        child.cancel().expect("cancel double-fork leader");
        let report = child.join(&cx).await.expect("join double-fork leader");
        eprintln!(
            "bi2462_251_double_fork pgid={pgid} gg_pid={gg_pid} status={:?} \
             sigkilled={} survivors={:?}",
            report.status, report.group_sigkill_count, report.surviving_group_members
        );

        assert!(report.termination_requested);
        assert!(report.group_sigkill_count >= 1);
        assert!(report.surviving_group_members.is_empty());
        assert!(
            !is_pid_alive(gg_pid),
            "double-forked stubborn descendant {gg_pid} survived cancellation"
        );
    });

    let drained = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(drained.outcome, RootDrainOutcome::Quiescent, "{drained:?}");
}

#[test]
fn one_hundred_parallel_owned_spawns_leave_zero_survivors() {
    let runtime = RuntimeBuilder::new().worker_threads(4).build().unwrap();
    let marker = format!("ASUPERSYNC_BI2462_251_PAR100_{}", std::process::id());
    let mut guard = CleanupGuard(Vec::new());

    runtime.block_on(async {
        let cx = Cx::current().expect("runtime root Cx");
        let mut handles = Vec::with_capacity(100);
        for idx in 0..100_u32 {
            let marker_val = marker.clone();
            handles.push(
                cx.spawn(move |task_cx| async move {
                    let mut cmd = group_shell_command(
                        r#"sh -c 'trap "" TERM; echo "PID=$$"; exec sleep 600' & wait"#,
                    );
                    cmd.env("ASUPERSYNC_BI2462_251_MARKER", marker_val);
                    let mut child = cmd
                        .spawn_owned(&task_cx, OwnedProcessConfig::new(Duration::from_millis(40)))
                        .await
                        .unwrap_or_else(|e| panic!("spawn {idx} failed: {e}"));
                    let pgid = child.id();
                    let mut stdout = child.take_stdout().expect("stdout");
                    let line = read_until_marker(&task_cx, &mut stdout, b"\n").await;
                    let text = String::from_utf8_lossy(&line);
                    let sleeper: u32 = text
                        .lines()
                        .find_map(|l| l.strip_prefix("PID=")?.trim().parse().ok())
                        .unwrap_or_else(|| panic!("spawn {idx} missing PID in {text:?}"));
                    assert_ne!(sleeper, pgid, "PID must identify grandchild, not leader");
                    child.cancel().expect("cancel parallel child");
                    let report = child.join(&task_cx).await.expect("join parallel child");
                    (pgid, sleeper, report)
                })
                .expect("spawn task"),
            );
        }

        let mut sleepers = Vec::with_capacity(100);
        for mut h in handles {
            let (pgid, sleeper, report) = h.join(&cx).await.expect("join worker task");
            guard.0.push(sleeper);
            sleepers.push((pgid, sleeper));
            assert!(report.termination_requested);
            assert!(
                report.surviving_group_members.is_empty(),
                "pgid {pgid} reported survivors {:?}",
                report.surviving_group_members
            );
            assert!(
                !is_pid_alive(sleeper),
                "parallel stubborn sleeper {sleeper} (pgid={pgid}) survived cancellation"
            );
        }

        #[cfg(target_os = "linux")]
        {
            let marker_survivors = find_live_pids_with_env_marker(&marker);
            guard.0.extend_from_slice(&marker_survivors);
            assert!(
                marker_survivors.is_empty(),
                "processes with marker {marker} survived 100 parallel cancellations: {marker_survivors:?}"
            );
        }
        eprintln!(
            "bi2462_251_parallel_100 completed=100 marker={marker} survivors=0"
        );
    });

    let drained = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(drained.outcome, RootDrainOutcome::Quiescent, "{drained:?}");
}

#[test]
fn stubborn_grandchild_dead_in_200_of_200_cancellations() {
    const TOTAL_RUNS: usize = 200;
    const CONCURRENCY: usize = 10;

    let runtime = RuntimeBuilder::new().worker_threads(4).build().unwrap();
    let marker = format!("ASUPERSYNC_BI2462_251_200X_{}", std::process::id());
    let mut guard = CleanupGuard(Vec::new());

    runtime.block_on(async {
        let cx = Cx::current().expect("runtime root Cx");
        let started = Instant::now();
        let mut completed = 0_usize;

        for batch in 0..(TOTAL_RUNS / CONCURRENCY) {
            let mut handles = Vec::with_capacity(CONCURRENCY);
            for slot in 0..CONCURRENCY {
                let run_idx = batch * CONCURRENCY + slot;
                let marker_val = marker.clone();
                handles.push(
                    cx.spawn(move |task_cx| async move {
                        let mut cmd = group_shell_command(
                            r#"sh -c 'trap "" TERM; echo "PID=$$"; exec sleep 600' & wait"#,
                        );
                        cmd.env("ASUPERSYNC_BI2462_251_MARKER", marker_val);
                        let mut child = cmd
                            .spawn_owned(
                                &task_cx,
                                OwnedProcessConfig::new(Duration::from_millis(25)),
                            )
                            .await
                            .unwrap_or_else(|e| panic!("run {run_idx} spawn failed: {e}"));
                        let pgid = child.id();
                        let mut stdout = child.take_stdout().expect("stdout");
                        let line = read_until_marker(&task_cx, &mut stdout, b"\n").await;
                        let text = String::from_utf8_lossy(&line);
                        let sleeper: u32 = text
                            .lines()
                            .find_map(|l| l.strip_prefix("PID=")?.trim().parse().ok())
                            .unwrap_or_else(|| panic!("run {run_idx} missing PID in {text:?}"));
                        assert_ne!(sleeper, pgid, "PID must identify grandchild, not leader");
                        child.cancel().expect("cancel");
                        let report = child.join(&task_cx).await.expect("join");
                        (run_idx, pgid, sleeper, report)
                    })
                    .expect("spawn task"),
                );
            }
            for mut h in handles {
                let (run_idx, pgid, sleeper, report) = h.join(&cx).await.expect("join task");
                guard.0.push(sleeper);
                assert!(
                    !is_pid_alive(sleeper),
                    "run {run_idx}/200: stubborn sleeper {sleeper} (pgid={pgid}) survived region close"
                );
                assert!(
                    report.surviving_group_members.is_empty(),
                    "run {run_idx}/200: pgid {pgid} reported survivors {:?}",
                    report.surviving_group_members
                );
                completed += 1;
            }
        }

        #[cfg(target_os = "linux")]
        {
            let marker_survivors = find_live_pids_with_env_marker(&marker);
            guard.0.extend_from_slice(&marker_survivors);
            assert!(
                marker_survivors.is_empty(),
                "processes with marker {marker} survived 200/200 runs: {marker_survivors:?}"
            );
        }

        eprintln!(
            "bi2462_251_200_runs completed={completed}/{TOTAL_RUNS} elapsed_ms={} survivors=0",
            started.elapsed().as_millis()
        );
        assert_eq!(completed, TOTAL_RUNS);
    });

    let drained = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(drained.outcome, RootDrainOutcome::Quiescent, "{drained:?}");
}

#[test]
fn linux_cgroup_validation_refuses_missing_directory_before_spawning() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    runtime.block_on(async {
        let cx = Cx::current().expect("root Cx");
        let err = Command::new("true")
            .spawn_owned(
                &cx,
                OwnedProcessConfig::default()
                    .with_linux_cgroup("/nonexistent/asupersync-bi2462-251-cgroup"),
            )
            .await
            .expect_err("nonexistent cgroup directory must fail closed");
        assert!(
            matches!(err, OwnedProcessError::Process(_)),
            "expected OwnedProcessError::Process, got {err:?}"
        );
    });
    let drained = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(drained.outcome, RootDrainOutcome::Quiescent, "{drained:?}");
}
