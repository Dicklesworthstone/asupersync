//! Native runtime journeys across two processes.
//!
//! The runtime under test runs in a child process. The parent is a plain peer
//! and holds every time limit, so a runtime that stands still cannot also stop
//! the clock that would report it.
//!
//! Each scenario prints rows behind `E2E_ROW `, one JSON object per step.
//! Suite: asupersync-bi2462.294.1. Its other scenarios join this file together
//! with the repairs that they prove.

#![cfg(all(
    not(target_arch = "wasm32"),
    feature = "full-runtime",
    any(not(feature = "slim-runtime-profile"), feature = "service-protocols")
))]
// An integration test is its own crate and does not inherit `src/lib.rs`'s
// `recursion_limit`; see tests/websocket_heartbeat_native.rs.
#![recursion_limit = "256"]

use asupersync::Cx;
use asupersync::cx::ChildRegionSpec;
use asupersync::http::h1::server::{HostPolicy, Http1Config, Http1Server};
use asupersync::http::h1::types::{Request, Response};
use asupersync::net::TcpStream;
use asupersync::record::ObligationKind;
use asupersync::runtime::obligation_mailbox::ObligationAdmissionError;
use asupersync::runtime::{JoinError, RootDrainOutcome, RuntimeBuilder, yield_now};
use asupersync::types::{CancelKind, SystemPressure};
use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

const CHILD_PORT: &str = "ASUPERSYNC_NATIVE_RUNTIME_E2E_PORT";
const CHILD_RUN: &str = "ASUPERSYNC_NATIVE_RUNTIME_E2E_CHILD";
const CHILD_LIMIT: Duration = Duration::from_secs(20);
const WORKERS: [usize; 2] = [1, 4];
const PATHS: [&str; 2] = ["/first", "/second"];

/// One row of the suite and the bead whose repair it proves.
struct Scenario {
    id: &'static str,
    bead: &'static str,
}

const RT_03: Scenario = Scenario {
    id: "E2E-RT-03",
    bead: "asupersync-bi2462.271",
};
const RT_04: Scenario = Scenario {
    id: "E2E-RT-04",
    bead: "asupersync-bi2462.270",
};

impl Scenario {
    fn row(&self, step: &str, workers: usize, expected: &str, observed: &str, started: Instant) {
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        println!(
            "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"{}\",\
             \"scenario_id\":\"{}\",\"step\":\"{step}\",\"commit\":\"{commit}\",\
             \"pid\":{},\"workers\":{workers},\"expected_outcome\":\"{expected}\",\
             \"observed_outcome\":\"{observed}\",\"duration_ms\":{}}}",
            self.bead,
            self.id,
            std::process::id(),
            started.elapsed().as_millis()
        );
    }
}

/// Threads and open descriptors of this process, where the system lists them.
fn own_threads_and_descriptors() -> Option<(usize, usize)> {
    let threads = std::fs::read_dir("/proc/self/task").ok()?.count();
    let descriptors = std::fs::read_dir("/proc/self/fd").ok()?.count();
    Some((threads, descriptors))
}

fn admission(cx: &Cx) -> &'static str {
    match cx.try_register_obligation_checked(ObligationKind::Lease, cx.task_id()) {
        Err(ObligationAdmissionError::HolderNotLive) => "HolderNotLive",
        Err(ObligationAdmissionError::RegionClosed) => "RegionClosed",
        Err(ObligationAdmissionError::RuntimeUnavailable) => "RuntimeUnavailable",
        Err(_) => "another refusal",
        Ok(None) => "no runtime",
        Ok(Some(token)) => {
            let _ = token.commit();
            "admitted"
        }
    }
}

/// The child: serves one connection with two requests. Each handler keeps a
/// changed copy of its request context beyond the end of the connection.
fn serve_and_keep_contexts(port: u16, workers: usize) {
    let started = Instant::now();
    let before = own_threads_and_descriptors();
    let runtime = RuntimeBuilder::multi_thread()
        .worker_threads(workers)
        .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap();
    let copies = runtime.block_on(async {
        let root = Cx::current().unwrap();
        let region = root
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        let kept = Arc::new(Mutex::new(Vec::new()));
        let kept_by_handlers = Arc::clone(&kept);
        let mut connection = region
            .cx()
            .spawn(move |_cx| async move {
                let socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let config = Http1Config::default()
                    .host_policy(HostPolicy::allow_list(vec!["localhost".to_owned()]));
                let handler = move |request: Request| {
                    let kept = Arc::clone(&kept_by_handlers);
                    async move {
                        let cx = Cx::current().unwrap();
                        let copy = cx.clone().with_pressure(Arc::new(SystemPressure::new()));
                        let admitted = admission(&copy);
                        cx.set_request_id(request.uri);
                        yield_now().await;
                        let id = copy.request_id().unwrap_or_default();
                        kept.lock().unwrap().push(copy);
                        Response::new(200, "OK", format!("{id} {admitted}").into_bytes())
                    }
                };
                let server = Http1Server::with_config(handler, config);
                server.serve(socket).await.unwrap().requests_served
            })
            .unwrap();
        assert_eq!(connection.join(&root).await.unwrap(), 2);

        let copies = std::mem::take(&mut *kept.lock().unwrap());
        let ids: Vec<_> = copies.iter().map(|copy: &Cx| copy.request_id()).collect();
        assert_eq!(ids, PATHS.map(|path| Some(path.to_owned())));
        let refusals: Vec<_> = copies.iter().map(admission).collect();
        let observed = refusals.join(", ");
        let expected = "HolderNotLive, HolderNotLive";
        RT_04.row("connection ended", workers, expected, &observed, started);
        assert_eq!(observed, expected);

        region.close().await.unwrap();
        let refusals: Vec<_> = copies.iter().map(admission).collect();
        let observed = refusals.join(", ");
        let expected = "RegionClosed, RegionClosed";
        RT_04.row("region closed", workers, expected, &observed, started);
        assert_eq!(observed, expected);
        copies
    });
    let report = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
    assert_eq!(report.live_tasks, 0, "{report:?}");
    assert_eq!(report.pending_obligations, 0, "{report:?}");
    drop(runtime);
    let refusals: Vec<_> = copies.iter().map(admission).collect();
    let observed = refusals.join(", ");
    let expected = "RuntimeUnavailable, RuntimeUnavailable";
    RT_04.row("runtime gone", workers, expected, &observed, started);
    assert_eq!(observed, expected);
    drop(copies);

    // The system lists a thread for a moment after it was joined.
    let settled = Instant::now() + Duration::from_secs(2);
    while own_threads_and_descriptors() != before && Instant::now() < settled {
        std::thread::sleep(Duration::from_millis(5));
    }
    let after = own_threads_and_descriptors();
    RT_04.row(
        "threads and descriptors",
        workers,
        &format!("{before:?}"),
        &format!("{after:?}"),
        started,
    );
    assert_eq!(after, before);
}

/// Ends the child on every way out of the parent, also after a failed assertion.
struct Owned(Child);

impl Owned {
    /// Runs one test of this file again, as the child that `variable` marks.
    fn start(test: &str, variable: &str, value: &str) -> Self {
        Self(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture", "--test-threads=1"])
                .env(variable, value)
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }

    /// Waits for the child until `CHILD_LIMIT` after `started`.
    fn succeeds(&mut self, scenario: &Scenario, started: Instant) {
        let status = loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                break Some(status);
            }
            if started.elapsed() >= CHILD_LIMIT {
                break None;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let ended = status.map_or_else(
            || "still running, ended by the parent".to_owned(),
            |status| status.to_string(),
        );
        scenario.row("child exit", 0, "exit status: 0", &ended, started);
        assert!(
            status.is_some_and(|status| status.success()),
            "child: {ended}"
        );
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn accept(listener: &TcpListener, child: &mut Child, deadline: Instant) -> std::net::TcpStream {
    loop {
        match listener.accept() {
            Ok((peer, _)) => {
                peer.set_nonblocking(false).unwrap();
                peer.set_read_timeout(Some(CHILD_LIMIT)).unwrap();
                return peer;
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                let ended = child.try_wait().unwrap();
                assert!(ended.is_none(), "the child ended early: {ended:?}");
                assert!(Instant::now() < deadline, "the child never connected");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept: {error}"),
        }
    }
}

/// Reads one response with a `Content-Length` and returns its body.
fn read_body(peer: &mut std::net::TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0_u8; 1];
        peer.read_exact(&mut byte).expect("response head");
        head.push(byte[0]);
        assert!(head.len() < 8192, "response head is too long");
    }
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.trim().parse::<usize>().unwrap())
        .expect("Content-Length");
    let mut body = vec![0_u8; length];
    peer.read_exact(&mut body).expect("response body");
    String::from_utf8(body).unwrap()
}

/// E2E-RT-04. Before the repair, a changed copy of a request context had an
/// admission of its own: it did not see its request's id, and it could still
/// register an obligation after the connection's task had ended, which kept
/// the region from closing.
#[test]
fn request_contexts_end_with_their_connection() {
    if let Ok(port) = std::env::var(CHILD_PORT) {
        for workers in WORKERS {
            serve_and_keep_contexts(port.parse().unwrap(), workers);
        }
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let started = Instant::now();
    let mut child = Owned::start(
        "request_contexts_end_with_their_connection",
        CHILD_PORT,
        &port.to_string(),
    );
    for workers in WORKERS {
        let mut peer = accept(&listener, &mut child.0, started + CHILD_LIMIT);
        for path in PATHS {
            let sent = Instant::now();
            let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            peer.write_all(request.as_bytes()).unwrap();
            let observed = read_body(&mut peer);
            let expected = format!("{path} admitted");
            RT_04.row("response", workers, &expected, &observed, sent);
            assert_eq!(observed, expected);
        }
        // Dropping the socket ends the connection.
    }
    child.succeeds(&RT_04, started);
}

/// Parks once, keeps no waker and meets no checkpoint.
struct ParkOnceUnheard {
    parked: bool,
}

impl Future for ParkOnceUnheard {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<()> {
        if std::mem::replace(&mut self.parked, true) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// E2E-RT-03, first half. Before the repair, the runtime registered the cancel
/// waker of a task that was aborted before its first poll only after that poll,
/// so the wake owed at the end of the mask went nowhere and the join never
/// returned.
#[test]
fn cancel_before_the_first_poll_ends_the_join() {
    let started = Instant::now();
    if std::env::var_os(CHILD_RUN).is_none() {
        let mut child = Owned::start("cancel_before_the_first_poll_ends_the_join", CHILD_RUN, "1");
        child.succeeds(&RT_03, started);
        return;
    }
    let runtime = RuntimeBuilder::current_thread()
        .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap();
    let observed = runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let mut child = cx
            .spawn(|cx| async move {
                assert!(
                    cx.is_cancel_requested(),
                    "the abort must be published before the first poll"
                );
                cx.masked(|| assert!(cx.checkpoint().is_ok()));
                ParkOnceUnheard { parked: false }.await;
                assert!(cx.checkpoint().is_err());
            })
            .unwrap();
        // This task holds the only worker until it awaits.
        child.abort();
        match child.join(&cx).await {
            Err(JoinError::Cancelled(reason)) if reason.kind == CancelKind::User => {
                "cancelled by the abort".to_owned()
            }
            other => format!("{other:?}").replace('"', "'"),
        }
    }));
    let expected = "cancelled by the abort";
    RT_03.row("join after an early abort", 1, expected, &observed, started);
    assert_eq!(observed, expected);
    assert!(started.elapsed() < Duration::from_secs(1));
    let report = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
}

/// Spawns a batch whose first running task holds its worker until every other
/// one has started. Returns how many started meanwhile and the longest time
/// from the first spawn to a start.
async fn start_a_batch(cx: &Cx, tasks: usize, limit: Duration) -> (usize, Duration) {
    let running = Arc::new(AtomicUsize::new(0));
    let spawned = Instant::now();
    let children: Vec<_> = (0..tasks)
        .map(|_| {
            let running = Arc::clone(&running);
            cx.spawn(move |_cx| async move {
                let delay = spawned.elapsed();
                let first = running.fetch_add(1, Ordering::AcqRel) == 0;
                while first && running.load(Ordering::Acquire) < tasks && spawned.elapsed() < limit
                {
                    std::hint::spin_loop();
                }
                (delay, first.then(|| running.load(Ordering::Acquire)))
            })
            .unwrap()
        })
        .collect();
    let mut seen_by_first = 0;
    let mut slowest = Duration::ZERO;
    for mut child in children {
        let (delay, seen) = child.join(cx).await.unwrap();
        slowest = slowest.max(delay);
        seen_by_first = seen.unwrap_or(seen_by_first);
    }
    (seen_by_first, slowest)
}

/// E2E-RT-03, second half. One worker admits a batch of spawned tasks. The
/// others must not wait until it has time for the tasks behind the first one.
/// The measured delays back the fairness decision in
/// `docs/scheduler_join_batch_inventory.md`. A pass is no proof against the
/// old code, where a late wake of the producer could hide the missing one:
/// `batched_admission_wakes_a_worker_for_every_further_task` is that proof.
#[test]
fn batch_of_children_starts_while_the_first_holds_its_worker() {
    const TASKS: usize = 8;
    const ROUNDS: usize = 100;

    let started = Instant::now();
    if std::env::var_os(CHILD_RUN).is_none() {
        let mut child = Owned::start(
            "batch_of_children_starts_while_the_first_holds_its_worker",
            CHILD_RUN,
            "1",
        );
        child.succeeds(&RT_03, started);
        return;
    }
    for workers in [2, 4, 8] {
        let began = Instant::now();
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
            .build()
            .unwrap();
        let (fewest, mut delays) = runtime.block_on(runtime.handle().spawn(async {
            let cx = Cx::current().unwrap();
            let mut fewest = TASKS;
            let mut delays = Vec::with_capacity(ROUNDS);
            for _ in 0..ROUNDS {
                let (seen, slowest) = start_a_batch(&cx, TASKS, Duration::from_secs(1)).await;
                fewest = fewest.min(seen);
                delays.push(slowest);
                if seen < TASKS {
                    break;
                }
            }
            (fewest, delays)
        }));
        delays.sort_unstable();
        let at = |percent: usize| delays[(delays.len() - 1) * percent / 100].as_micros();
        let measured = format!(
            "slowest start of a batch over {} rounds: median {} us, p95 {} us, max {} us",
            delays.len(),
            at(50),
            at(95),
            at(100),
        );
        RT_03.row("start delay", workers, "a measurement", &measured, began);
        let expected = format!("{TASKS} of {TASKS} started");
        let observed = format!("{fewest} of {TASKS} started");
        RT_03.row(
            "the first holds its worker",
            workers,
            &expected,
            &observed,
            began,
        );
        assert_eq!(observed, expected);
        let report = runtime.shutdown_drained(Duration::from_secs(5));
        assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
    }
}
