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

/// One line for the companion suite of `asupersync-bi2462.294.7`. `fields` is more JSON, each field
/// with its comma.
fn row(scenario: &str, step: &str, expected: &str, observed: &str, fields: &str, started: Instant) {
    let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    println!(
        "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.251\",\
         \"scenario_id\":\"{scenario}\",\"step\":\"{step}\",\"commit\":\"{commit}\",{fields}\
         \"expected_outcome\":\"{expected}\",\"observed_outcome\":\"{observed}\",\
         \"duration_ms\":{}}}",
        started.elapsed().as_millis()
    );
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
    let started = Instant::now();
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
    let step = "the leader ends: its helper lives and is named, or the option ends it";
    row("E2E-PROC-02", step, "both", "both", "", started);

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
        let step = "a grandchild that ignores SIGTERM is gone when the region is closed";
        let observed = format!("{completed} of 200");
        row("E2E-PROC-01", step, "200 of 200", &observed, "", started);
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

/// `setsid()` leaves a process group. It does not leave a cgroup (`E2E-PROC-03`).
#[cfg(target_os = "linux")]
mod linux_containment {
    use super::{
        CleanupGuard, group_shell_command, is_pid_alive, live_pgrp_members, read_until_marker, row,
    };
    use asupersync::Cx;
    use asupersync::process::{OwnedChild, OwnedProcessConfig};
    use asupersync::runtime::{RootDrainOutcome, RuntimeBuilder};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    const SCENARIO: &str = "E2E-PROC-03";
    const ROUNDS: usize = 50;
    /// The shell forks at once. The descendant takes a session of its own, says who it is and in
    /// which cgroup it was born, ignores SIGTERM and stays.
    const ESCAPE: &str = r#"setsid sh -c 'trap "" TERM; echo "PID=$$ $(grep ^0:: /proc/self/cgroup)"; exec sleep 600' & wait"#;

    /// A cgroup below the one of this process, removed at the end. It limits nothing.
    struct OwnCgroup(PathBuf);

    impl OwnCgroup {
        /// The error says why this machine or this user has none to give.
        fn new() -> Result<Self, String> {
            let read = |path: &str| {
                std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))
            };
            let mounts = read("/proc/self/mountinfo")?;
            let mount = mounts
                .lines()
                .filter_map(|line| line.split_once(" - "))
                .find(|(_, kind)| kind.starts_with("cgroup2 "))
                .and_then(|(place, _)| place.split(' ').nth(4))
                .ok_or("no cgroup v2 is mounted")?;
            let cgroups = read("/proc/self/cgroup")?;
            let own = cgroups
                .lines()
                .find_map(|line| line.strip_prefix("0::/"))
                .ok_or("this process is in no cgroup v2")?;
            let name = format!("asupersync-bi2462-251-{}", std::process::id());
            let path = Path::new(mount).join(own).join(name);
            std::fs::create_dir(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            Ok(Self(path))
        }
    }

    impl Drop for OwnCgroup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir(&self.0);
        }
    }

    fn native(scenario: impl AsyncFnOnce(Cx)) {
        let runtime = RuntimeBuilder::new().worker_threads(2).build().unwrap();
        runtime.block_on(async { scenario(Cx::current().expect("runtime root Cx")).await });
        let drained = runtime.shutdown_drained(Duration::from_secs(5));
        assert_eq!(drained.outcome, RootDrainOutcome::Quiescent, "{drained:?}");
    }

    /// Starts the tree. Returns its owner, the pid of the descendant and the cgroup of its birth.
    async fn escaping(cx: &Cx, config: OwnedProcessConfig) -> (OwnedChild, u32, String) {
        let mut child = group_shell_command(ESCAPE)
            .spawn_owned(cx, config)
            .await
            .expect("spawn the tree");
        let mut stdout = child.take_stdout().expect("stdout pipe");
        let line = read_until_marker(cx, &mut stdout, b"\n").await;
        let text = String::from_utf8_lossy(&line).into_owned();
        let (pid, cgroup) = text
            .trim_end()
            .strip_prefix("PID=")
            .and_then(|rest| rest.split_once(' '))
            .unwrap_or_else(|| panic!("no pid and cgroup in {text:?}"));
        let pid = pid.parse().expect("a pid");
        (child, pid, cgroup.to_owned())
    }

    /// What `/proc` says about a process that is not a zombie yet, and whether the kernel is
    /// ending it. Such a process has left its cgroup and runs no instruction of its program.
    fn left_over(pid: u32) -> Option<(String, bool)> {
        const PF_EXITING: u64 = 0x4;
        if !is_pid_alive(pid) {
            return None;
        }
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (_, fields) = stat.rsplit_once(") ")?;
        let flags: u64 = fields.split(' ').nth(6)?.parse().ok()?;
        Some((fields.trim_end().to_owned(), flags & PF_EXITING != 0))
    }

    #[test]
    fn e2e_proc03_a_descendant_with_its_own_session_outlives_a_process_group() {
        let started = Instant::now();
        let mut guard = CleanupGuard(Vec::new());
        native(async |cx| {
            let config = OwnedProcessConfig::new(Duration::from_millis(100));
            let (mut child, pid, _) = escaping(&cx, config).await;
            guard.0.push(pid);
            let pgid = child.id();
            assert!(
                !live_pgrp_members(pgid, None).contains(&pid),
                "the descendant never left the group"
            );
            child.cancel().expect("cancel the tree");
            let report = child.join(&cx).await.expect("join the tree");
            let alive = is_pid_alive(pid);
            row(
                SCENARIO,
                "process group only: the report says that a descendant could escape",
                "alive, escape possible: true",
                &format!(
                    "{}, escape possible: {}",
                    if alive { "alive" } else { "gone" },
                    report.descendant_escape_possible
                ),
                &format!("\"pid\":{pid},\"pgid\":{pgid},"),
                started,
            );
            assert!(alive, "nothing should have reached {pid}");
            assert!(report.descendant_escape_possible);
            assert!(report.surviving_group_members.is_empty(), "{report:?}");
        });
    }

    #[test]
    fn e2e_proc03_a_cgroup_holds_descendants_from_their_birth() {
        let started = Instant::now();
        let step = "cgroup: every descendant is born inside and gone after the cancellation";
        let expected = format!("{ROUNDS} inside, 0 alive, 0 reported as escapable");
        let cgroup = match OwnCgroup::new() {
            Ok(cgroup) => cgroup,
            Err(reason) => {
                let fields = format!(
                    "\"reason\":{reason:?},\"waits_for\":\"a worker whose user may create a cgroup\","
                );
                row(SCENARIO, step, &expected, "not_run", &fields, started);
                return;
            }
        };
        let mut guard = CleanupGuard(Vec::new());
        native(async |cx| {
            let (mut inside, mut alive, mut ending, mut escapable) = (0, 0, 0, 0);
            let mut seen = Vec::new();
            for _ in 0..ROUNDS {
                let config = OwnedProcessConfig::new(Duration::from_millis(20))
                    .with_linux_cgroup(cgroup.0.as_path());
                let (mut child, pid, born) = escaping(&cx, config).await;
                guard.0.push(pid);
                inside += usize::from(Path::new(&born).file_name() == cgroup.0.file_name());
                child.cancel().expect("cancel the tree");
                let report = child.join(&cx).await.expect("join the tree");
                if let Some((stat, is_ending)) = left_over(pid) {
                    alive += usize::from(!is_ending);
                    ending += usize::from(is_ending);
                    seen.push(stat);
                }
                escapable += usize::from(report.descendant_escape_possible);
            }
            let observed =
                format!("{inside} inside, {alive} alive, {escapable} reported as escapable");
            let fields = format!("\"ending\":{ending},\"seen\":{seen:?},");
            row(SCENARIO, step, &expected, &observed, &fields, started);
            assert_eq!(observed, expected, "{seen:?}");
        });
    }

    /// The order, without a kernel cgroup: the program reads the file that the child has to write
    /// before it is executed. Written after the spawn, it would hold a pid or still be empty.
    #[test]
    fn a_child_enters_its_cgroup_before_its_program_runs() {
        let directory = tempfile::tempdir().unwrap();
        let entries = directory.path().join("cgroup.procs");
        std::fs::write(&entries, "").unwrap();
        native(async |cx| {
            let mut command = group_shell_command(r#"cat "$0""#);
            let config = OwnedProcessConfig::default().with_linux_cgroup(directory.path());
            let mut child = command
                .arg(&entries)
                .spawn_owned(&cx, config)
                .await
                .expect("spawn the reader");
            let mut stdout = child.take_stdout().expect("stdout pipe");
            let line = read_until_marker(&cx, &mut stdout, b"\n").await;
            assert_eq!(String::from_utf8_lossy(&line), "0\n");
            let report = child.join(&cx).await.expect("join the reader");
            assert!(report.status.success());
            assert!(!report.descendant_escape_possible);
        });
    }

    #[test]
    fn a_refused_cgroup_entry_fails_the_spawn_before_the_program_runs() {
        let directory = tempfile::tempdir().unwrap();
        let ran = directory.path().join("ran");
        // It opens like the kernel's file and refuses every write.
        std::os::unix::fs::symlink("/dev/full", directory.path().join("cgroup.procs")).unwrap();
        native(async |cx| {
            let config = OwnedProcessConfig::default().with_linux_cgroup(directory.path());
            let refused = group_shell_command(r#": > "$0""#)
                .arg(&ran)
                .spawn_owned(&cx, config)
                .await;
            assert!(refused.is_err(), "the child runs outside its cgroup");
            assert!(!ran.exists(), "the program ran");
        });
    }
}
