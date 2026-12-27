//! End-to-end thread-retirement verification for `AtpTransferService::shutdown`
//! and `LiveSwarmDonorService::stop` (asupersync-bi2462.194).
//!
//! Runs each scenario inside an isolated single-threaded child process on Linux
//! so `/proc/self/status` `Threads:` reflects only the threads of the service.
//! Its connections are tasks and have no thread each, so a silent client knows
//! from the greeting that the service holds its connection.

#![cfg(not(target_arch = "wasm32"))]
#![forbid(unsafe_code)]
// Other systems only log "not_run" and use nothing else of this file.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use asupersync::atp::remote_transfer_service::{LiveSwarmDonorService, RemotePeerAccount};
use asupersync::atp::transfer_service::{
    AtpTransferService, CallerCredential, TransferServiceConfig,
};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::tempdir;

const CHILD_ENV: &str = "ASUPERSYNC_BI2462_194_CHILD";
const SILENT_CONNECTIONS: usize = 8;
const SHUTDOWN_BUDGET: Duration = Duration::from_secs(2);

fn log_step(
    scenario: &str,
    step: &str,
    port: u16,
    expected: &str,
    observed: &str,
    duration_ms: u128,
) {
    let commit = option_env!("GIT_SHA").unwrap_or("head");
    eprintln!(
        "{{\"scenario\":\"{scenario}\",\"step\":\"{step}\",\"commit\":\"{commit}\",\"port\":{port},\"expected\":\"{expected}\",\"observed\":\"{observed}\",\"duration_ms\":{duration_ms}}}"
    );
}

#[cfg(target_os = "linux")]
fn proc_self_thread_count() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Threads:") {
            return rest
                .trim()
                .parse::<usize>()
                .expect("parse /proc/self/status Threads count");
        }
    }
    panic!("missing Threads: line in /proc/self/status");
}

/// Connects clients that say nothing. The service has greeted each of them.
#[cfg(target_os = "linux")]
fn silent_clients(addr: SocketAddr) -> Vec<TcpStream> {
    let connect = |_| {
        let mut client = TcpStream::connect(addr).expect("connect a silent client");
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("a time limit");
        let mut greeting = [0; 8];
        client.read_exact(&mut greeting).expect("a greeting");
        assert_eq!(&greeting, b"ATPSVC/1");
        client
    };
    (0..SILENT_CONNECTIONS).map(connect).collect()
}

/// The service has closed every one of these connections.
#[cfg(target_os = "linux")]
fn assert_all_closed(clients: Vec<TcpStream>) {
    for mut client in clients {
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).expect("the end");
    }
}

/// The thread count as soon as it is down to `baseline`, or whatever is left after 500 ms.
///
/// Linux wakes the joiner of a thread a moment before it takes that thread off the `Threads:`
/// count, so a single read right after `join` can still include it. A thread that nobody stopped
/// is still counted when the 500 ms are over.
#[cfg(target_os = "linux")]
fn thread_count_after_join(baseline: usize) -> usize {
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        let count = proc_self_thread_count();
        if count <= baseline || Instant::now() >= deadline {
            return count;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(target_os = "linux")]
fn run_transfer_service_child() {
    let scenario = "atp_transfer_service_silent_connections_shutdown";
    let baseline = proc_self_thread_count();
    log_step(
        scenario,
        "baseline",
        0,
        "baseline_threads",
        &format!("threads={baseline}"),
        0,
    );

    let dir = tempdir().expect("create tempdir");
    let mut cfg = TransferServiceConfig::loopback_with_caller(
        dir.path(),
        CallerCredential::standard("alice", "alice-secret"),
    );
    cfg.control_listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.data_listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let svc = AtpTransferService::start(cfg).expect("start AtpTransferService");
    let data_addr = svc.data_addr();
    let port = data_addr.port();

    let t_open = Instant::now();
    let silent = silent_clients(data_addr);
    let greeted = silent.len();
    let threads = proc_self_thread_count();
    log_step(
        scenario,
        "connections_open",
        port,
        &format!("greeted={SILENT_CONNECTIONS}"),
        &format!("greeted={greeted},threads={threads}"),
        t_open.elapsed().as_millis(),
    );

    let t_stop = Instant::now();
    svc.shutdown();
    let stop_elapsed = t_stop.elapsed();
    let after = thread_count_after_join(baseline);
    log_step(
        scenario,
        "shutdown_returned",
        port,
        &format!("elapsed<2000ms,threads={baseline}"),
        &format!("elapsed={}ms,threads={after}", stop_elapsed.as_millis()),
        stop_elapsed.as_millis(),
    );

    assert!(
        stop_elapsed < SHUTDOWN_BUDGET,
        "AtpTransferService::shutdown took {:?} (>= {:?})",
        stop_elapsed,
        SHUTDOWN_BUDGET
    );
    assert_eq!(
        after, baseline,
        "AtpTransferService::shutdown returned with leaked connection threads (baseline={baseline}, after={after})"
    );
    assert_all_closed(silent);
}

#[cfg(target_os = "linux")]
fn run_swarm_donor_child() {
    let scenario = "live_swarm_donor_service_silent_connections_stop";
    let baseline = proc_self_thread_count();
    log_step(
        scenario,
        "baseline",
        0,
        "baseline_threads",
        &format!("threads={baseline}"),
        0,
    );

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let svc = LiveSwarmDonorService::start(
        addr,
        Vec::new(),
        vec![RemotePeerAccount {
            peer_id: "alice".to_owned(),
            auth_token: "alice-token".to_owned(),
        }],
    )
    .expect("start LiveSwarmDonorService");
    let listen_addr = svc.local_addr();
    let port = listen_addr.port();

    let t_open = Instant::now();
    let silent = silent_clients(listen_addr);
    let greeted = silent.len();
    let threads = proc_self_thread_count();
    log_step(
        scenario,
        "connections_open",
        port,
        &format!("greeted={SILENT_CONNECTIONS}"),
        &format!("greeted={greeted},threads={threads}"),
        t_open.elapsed().as_millis(),
    );

    let t_stop = Instant::now();
    svc.stop();
    let stop_elapsed = t_stop.elapsed();
    let after = thread_count_after_join(baseline);
    log_step(
        scenario,
        "stop_returned",
        port,
        &format!("elapsed<2000ms,threads={baseline}"),
        &format!("elapsed={}ms,threads={after}", stop_elapsed.as_millis()),
        stop_elapsed.as_millis(),
    );

    assert!(
        stop_elapsed < SHUTDOWN_BUDGET,
        "LiveSwarmDonorService::stop took {:?} (>= {:?})",
        stop_elapsed,
        SHUTDOWN_BUDGET
    );
    assert_eq!(
        after, baseline,
        "LiveSwarmDonorService::stop returned with leaked connection threads (baseline={baseline}, after={after})"
    );
    assert_all_closed(silent);
}

#[cfg(target_os = "linux")]
fn run_in_child_process(test_name: &str, mode: &str) {
    let exe = std::env::current_exe().expect("current test binary path");
    let out = Command::new(exe)
        .env(CHILD_ENV, mode)
        .args(["--exact", test_name, "--test-threads=1", "--nocapture"])
        .output()
        .expect("spawn child test process");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    eprint!("{stderr}");
    assert!(
        out.status.success(),
        "child {mode} failed (status={:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
}

#[test]
fn atp_transfer_service_shutdown_retires_silent_connection_threads() {
    #[cfg(not(target_os = "linux"))]
    {
        log_step(
            "atp_transfer_service_silent_connections_shutdown",
            "not_run_non_linux",
            0,
            "linux_proc_self_status",
            "not_run",
            0,
        );
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var(CHILD_ENV).as_deref() == Ok("transfer") {
            run_transfer_service_child();
        } else {
            run_in_child_process(
                "atp_transfer_service_shutdown_retires_silent_connection_threads",
                "transfer",
            );
        }
    }
}

#[test]
fn live_swarm_donor_service_stop_retires_silent_connection_threads() {
    #[cfg(not(target_os = "linux"))]
    {
        log_step(
            "live_swarm_donor_service_silent_connections_stop",
            "not_run_non_linux",
            0,
            "linux_proc_self_status",
            "not_run",
            0,
        );
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var(CHILD_ENV).as_deref() == Ok("donor") {
            run_swarm_donor_child();
        } else {
            run_in_child_process(
                "live_swarm_donor_service_stop_retires_silent_connection_threads",
                "donor",
            );
        }
    }
}
