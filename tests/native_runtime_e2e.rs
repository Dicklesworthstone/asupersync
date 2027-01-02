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
use asupersync::runtime::{
    CorePlacement, JoinError, PerCoreExecutor, PerCoreShutdownOutcome, RootDrainOutcome,
    RuntimeBuilder, yield_now,
};
use asupersync::types::{CancelKind, CancelReason, Outcome, SystemPressure};
use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
const RT_05: Scenario = Scenario {
    id: "E2E-RT-05",
    bead: "asupersync-bi2462.269",
};
const RT_06: Scenario = Scenario {
    id: "E2E-RT-06",
    bead: "asupersync-bi2462.178",
};
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    feature = "io-uring",
    feature = "test-internals"
))]
const RT_17: Scenario = Scenario {
    id: "E2E-RT-17",
    bead: "asupersync-bi2462.177",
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
        self.succeeds_within(CHILD_LIMIT, scenario, started);
    }

    fn succeeds_within(&mut self, limit: Duration, scenario: &Scenario, started: Instant) {
        let status = loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                break Some(status);
            }
            if started.elapsed() >= limit {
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
                assert!(
                    Instant::now() < deadline,
                    "no further connection of the child in time"
                );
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

/// CPU time of this process, where the system lists it in ticks of 10 ms.
fn own_cpu_time() -> Option<Duration> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let fields: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    let user: u64 = fields.get(11)?.parse().ok()?;
    let system: u64 = fields.get(12)?.parse().ok()?;
    Some(Duration::from_millis((user + system) * 10))
}

/// E2E-RT-06. Before the repair, the per-core executor queued a cancelled task
/// again after every poll and always ahead of ready tasks. While its cleanup
/// waited for another thread, the core was busy and a ready task did not start.
#[test]
fn masked_cleanup_leaves_the_core_to_a_ready_task() {
    const CLEANUP: Duration = Duration::from_secs(2);
    let started = Instant::now();
    if std::env::var_os(CHILD_RUN).is_none() {
        let test = "masked_cleanup_leaves_the_core_to_a_ready_task";
        let mut child = Owned::start(test, CHILD_RUN, "1");
        child.succeeds(&RT_06, started);
        return;
    }
    let executor = PerCoreExecutor::builder(CorePlacement::sequential(1))
        .build()
        .unwrap();
    let cpu_before = own_cpu_time();

    // The cleanup ignores the request. Another OS thread ends it.
    let (parked, is_parked) = std::sync::mpsc::channel();
    let released = Arc::new(AtomicBool::new(false));
    let task_released = Arc::clone(&released);
    let cleaning = executor
        .spawn_on(0, move |_cx| {
            std::future::poll_fn(move |task| {
                if task_released.load(Ordering::Acquire) {
                    return Poll::Ready(());
                }
                let _ = parked.send(task.waker().clone());
                Poll::Pending
            })
        })
        .unwrap();
    let waker = is_parked.recv_timeout(CHILD_LIMIT).unwrap();
    let _ = cleaning.cancel(CancelReason::user("stop"));
    let timer = std::thread::spawn(move || {
        std::thread::sleep(CLEANUP);
        released.store(true, Ordering::Release);
        waker.wake();
    });

    let spawned = Instant::now();
    let ready = executor.spawn_on(0, |_cx| async {}).unwrap();
    assert_eq!(ready.join_blocking(), Outcome::Ok(()));
    let took = spawned.elapsed().as_millis();
    let expected = "in 100 ms";
    let observed = if took <= 100 {
        expected.to_owned()
    } else {
        format!("after {took} ms")
    };
    RT_06.row("ready task ends", 1, expected, &observed, spawned);
    assert_eq!(observed, expected);

    let outcome = cleaning.join_blocking();
    assert!(matches!(outcome, Outcome::Cancelled(_)), "{outcome:?}");
    timer.join().unwrap();
    assert!(started.elapsed() >= CLEANUP);
    let report = executor.shutdown(Duration::from_secs(5));
    assert_eq!(report.outcome, PerCoreShutdownOutcome::Quiescent);
    if let (Some(before), Some(after)) = (cpu_before, own_cpu_time()) {
        let used = after.saturating_sub(before).as_millis();
        let expected = "under 500 ms";
        let observed = if used < 500 {
            expected.to_owned()
        } else {
            format!("{used} ms")
        };
        RT_06.row("CPU time", 1, expected, &observed, started);
        assert_eq!(observed, expected);
    }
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

/// E2E-RT-05. `Http2Session::close()` from another OS thread ends the driver of a
/// session that has nothing to do. The parent plays the server, byte by byte.
mod rt05_http2_close_e2e {
    use super::{CHILD_LIMIT, CHILD_PORT, Owned, RT_05, WORKERS, accept};
    use asupersync::Cx;
    use asupersync::http::h2::{
        Http2Client, Http2ClientError, Http2ClientIo, Http2Session, Http2SessionConfig,
        Http2SessionDriver,
    };
    use asupersync::runtime::{RuntimeBuilder, TaskHandle};
    use std::future::Future;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    /// Sessions for each number of workers.
    const ROUNDS: usize = 500;
    /// The time a driver may take to end after the close.
    const LIMIT: Duration = Duration::from_secs(1);
    /// The client's drain time. A driver that sleeps through the close ends then
    /// at the latest, which is far beyond `LIMIT`.
    const DRAIN: Duration = Duration::from_secs(5);
    const IN_TIME: &str = "ended in time";
    /// What the server sees of an orderly session: its requests and the error
    /// codes of all GOAWAY frames.
    const ORDERLY: (usize, &[u32]) = (1, &[0]);

    /// Plays the server until the connection ends: confirms the settings and
    /// answers each request with an empty 200. A failed read or write counts as
    /// the end, because the child tells better what went wrong.
    fn serve(peer: &mut TcpStream) -> (usize, Vec<u32>) {
        const HEADERS: u8 = 1;
        const SETTINGS: u8 = 4;
        const GOAWAY: u8 = 7;
        const ACK: u8 = 1;
        const END_STREAM_AND_HEADERS: u8 = 5;
        /// The entry `:status: 200` of the static HPACK table.
        const STATUS_200: u8 = 0x88;

        // Otherwise an answer waits up to 40 ms for the client's delayed ACK of the
        // frame before it, which makes 20 s of 500 rounds.
        peer.set_nodelay(true).unwrap();
        let mut requests = 0;
        let mut goaways = Vec::new();
        let mut preface = [0_u8; 24];
        if peer.read_exact(&mut preface).is_err() {
            return (requests, goaways);
        }
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let _ = peer.write_all(&[0, 0, 0, SETTINGS, 0, 0, 0, 0, 0]);
        let mut head = [0_u8; 9];
        while peer.read_exact(&mut head).is_ok() {
            let [high, middle, low, kind, flags, stream @ ..] = head;
            let mut payload = vec![0; u32::from_be_bytes([0, high, middle, low]) as usize];
            if peer.read_exact(&mut payload).is_err() {
                break;
            }
            match kind {
                SETTINGS if flags & ACK == 0 => {
                    let _ = peer.write_all(&[0, 0, 0, SETTINGS, ACK, 0, 0, 0, 0]);
                }
                HEADERS => {
                    requests += 1;
                    let mut answer = vec![0, 0, 1, HEADERS, END_STREAM_AND_HEADERS];
                    answer.extend(stream);
                    answer.push(STATUS_200);
                    let _ = peer.write_all(&answer);
                }
                GOAWAY => goaways.push(u32::from_be_bytes(payload[4..8].try_into().unwrap())),
                _ => {}
            }
        }
        (requests, goaways)
    }

    /// The driver in a task, and whether its last poll has left it waiting.
    struct Watched {
        driver: Http2SessionDriver<Http2ClientIo>,
        waiting: Arc<AtomicBool>,
    }

    /// When and how a driver ended.
    type End = (Instant, Result<(), Http2ClientError>);

    impl Future for Watched {
        type Output = End;

        fn poll(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<End> {
            self.waiting.store(false, Ordering::Release);
            let ended = Pin::new(&mut self.driver).poll(task);
            self.waiting.store(ended.is_pending(), Ordering::Release);
            ended.map(|ended| (Instant::now(), ended))
        }
    }

    async fn connect(cx: &Cx, origin: &str) -> (Http2Session, Http2SessionDriver<Http2ClientIo>) {
        Http2Client::new()
            .timeout(DRAIN)
            .connect_session(cx, origin, Http2SessionConfig::default())
            .await
            .unwrap()
    }

    /// Starts the driver and has one request answered, which proves that both
    /// sides have finished their setup.
    async fn first_request(
        cx: &Cx,
        origin: &str,
        session: &Http2Session,
        driver: Http2SessionDriver<Http2ClientIo>,
    ) -> (TaskHandle<End>, Arc<AtomicBool>) {
        let waiting = Arc::new(AtomicBool::new(false));
        let watched = Watched {
            driver,
            waiting: Arc::clone(&waiting),
        };
        let driving = cx.spawn(move |_cx| watched).unwrap();
        let response = session.get(origin).send(cx).await.unwrap();
        assert_eq!(response.status, 200);
        (driving, waiting)
    }

    fn verdict(closed: Instant, (ended, result): &End) -> (Duration, String) {
        let took = ended.duration_since(closed);
        let verdict = if result.is_ok() && took < LIMIT {
            IN_TIME.to_owned()
        } else {
            format!("ended after {} ms: {result:?}", took.as_millis()).replace('"', "'")
        };
        (took, verdict)
    }

    fn report(step: &str, workers: usize, slowest: Duration, observed: &str, started: Instant) {
        let measured = format!("slowest end {} us after the close", slowest.as_micros());
        RT_05.row(
            "time to the end",
            workers,
            "a measurement",
            &measured,
            started,
        );
        RT_05.row(step, workers, IN_TIME, observed, started);
        assert_eq!(observed, IN_TIME);
    }

    /// Closes sessions whose driver waits on its socket. Returns the slowest end.
    async fn close_waiting_drivers(origin: String) -> (Duration, String) {
        let cx = Cx::current().unwrap();
        let mut slowest = Duration::ZERO;
        for _ in 0..ROUNDS {
            let (session, driver) = connect(&cx, &origin).await;
            let (mut driving, waiting) = first_request(&cx, &origin, &session, driver).await;
            // `session` lives until the driver has ended: dropping the last handle
            // would wake the driver too and hide a close that does not.
            let closing = session.clone();
            let closer = std::thread::spawn(move || {
                while !waiting.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
                let closed = Instant::now();
                closing.close();
                closed
            });
            let end = driving.join(&cx).await.unwrap();
            let (took, verdict) = verdict(closer.join().unwrap(), &end);
            slowest = slowest.max(took);
            if verdict != IN_TIME {
                return (slowest, verdict);
            }
            drop(session);
        }
        (slowest, IN_TIME.to_owned())
    }

    /// A race: where the close meets the driver differs from round to round, so a
    /// pass is no proof against a gap. The scenario below holds the close in it.
    #[test]
    fn e2e_rt05_close_from_another_thread_ends_the_waiting_driver() {
        if let Ok(value) = std::env::var(CHILD_PORT) {
            let started = Instant::now();
            let (workers, port) = value.split_once(' ').unwrap();
            let workers = workers.parse().unwrap();
            let runtime = RuntimeBuilder::multi_thread()
                .worker_threads(workers)
                .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
                .build()
                .unwrap();
            let sessions = close_waiting_drivers(format!("http://127.0.0.1:{port}/"));
            let (slowest, observed) = runtime.block_on(runtime.handle().spawn(sessions));
            report(
                "close of a waiting driver",
                workers,
                slowest,
                &observed,
                started,
            );
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        for workers in WORKERS {
            let started = Instant::now();
            let mut child = Owned::start(
                "rt05_http2_close_e2e::e2e_rt05_close_from_another_thread_ends_the_waiting_driver",
                CHILD_PORT,
                &format!("{workers} {port}"),
            );
            let orderly = (0..ROUNDS)
                .take_while(|_| {
                    let mut peer = accept(&listener, &mut child.0, started + CHILD_LIMIT);
                    let (requests, goaways) = serve(&mut peer);
                    (requests, goaways.as_slice()) == ORDERLY
                })
                .count();
            child.succeeds(&RT_05, started);
            let expected = format!("{ROUNDS} orderly ends");
            let observed = format!("{orderly} orderly ends");
            RT_05.row("the server's view", workers, &expected, &observed, started);
            assert_eq!(observed, expected);
        }
    }

    /// Closes a session while its driver is between its look at the session and
    /// its look at the queue. In the pass before, the driver threw away a request
    /// whose caller was gone, so no stream and no frame will wake it again.
    #[cfg(feature = "test-internals")]
    async fn close_in_the_gap(origin: String) -> (Duration, String) {
        use std::sync::OnceLock;

        let cx = Cx::current().unwrap();
        let (session, mut driver) = connect(&cx, &origin).await;
        let armed = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(OnceLock::new());
        driver.set_between_seal_and_poll_recv_hook({
            let armed = Arc::clone(&armed);
            let closed = Arc::clone(&closed);
            let session = session.clone();
            let mut passes = 0;
            move || {
                passes += usize::from(armed.load(Ordering::Acquire));
                // The first pass takes the request, the second finds the queue empty.
                if passes == 2 {
                    let session = session.clone();
                    closed.set(Instant::now()).unwrap();
                    std::thread::spawn(move || session.close()).join().unwrap();
                }
            }
        });
        let (mut driving, waiting) = first_request(&cx, &origin, &session, driver).await;
        while !waiting.load(Ordering::Acquire) {
            asupersync::runtime::yield_now().await;
        }
        {
            // This task holds the only worker, so the driver finds the request
            // after its future is gone.
            let mut sending = std::pin::pin!(session.get(origin.as_str()).send(&cx));
            std::future::poll_fn(|task| {
                assert!(sending.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        armed.store(true, Ordering::Release);
        let end = driving.join(&cx).await.unwrap();
        let closed = closed.get().expect("no second pass after the request");
        verdict(*closed, &end)
    }

    /// Before the repair, the driver missed this close. Half a repair started the
    /// drain but went to sleep before it queued the GOAWAY.
    #[cfg(feature = "test-internals")]
    #[test]
    fn e2e_rt05_close_in_the_gap_before_the_receive_ends_the_driver() {
        let started = Instant::now();
        if let Ok(port) = std::env::var(CHILD_PORT) {
            let runtime = RuntimeBuilder::current_thread()
                .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
                .build()
                .unwrap();
            let session = close_in_the_gap(format!("http://127.0.0.1:{port}/"));
            let (took, observed) = runtime.block_on(runtime.handle().spawn(session));
            report("close in the gap", 1, took, &observed, started);
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut child = Owned::start(
            "rt05_http2_close_e2e::e2e_rt05_close_in_the_gap_before_the_receive_ends_the_driver",
            CHILD_PORT,
            &listener.local_addr().unwrap().port().to_string(),
        );
        let mut peer = accept(&listener, &mut child.0, started + CHILD_LIMIT);
        let (requests, goaways) = serve(&mut peer);
        child.succeeds(&RT_05, started);
        // One request: the abandoned one never opened a stream.
        let expected = format!("{ORDERLY:?}");
        let observed = format!("{:?}", (requests, goaways.as_slice()));
        RT_05.row("the server's view", 1, &expected, &observed, started);
        assert_eq!(observed, expected);
    }
}

/// E2E-RT-09. A program closes its descriptors in bulk, as a daemon does when it
/// starts, while its tasks wait for signals. The pipe of the signal dispatcher
/// goes with them. Before the repair no waiter was woken, and the process stayed
/// deaf to Ctrl+C and SIGTERM.
#[cfg(unix)]
mod rt09_dead_signal_dispatcher_e2e {
    use super::{CHILD_LIMIT, CHILD_PORT, Owned, Scenario, WORKERS, accept};
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::signal::{SignalKind, ctrl_c, signal};
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    use std::future::Future;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::process::ExitStatusExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};

    const RT_09: Scenario = Scenario {
        id: "E2E-RT-09",
        bead: "asupersync-bi2462.180",
    };
    /// The time a waiter may take to learn that no signal will come.
    const LIMIT: Duration = Duration::from_secs(5);
    /// Two tasks in `ctrl_c()` and one on a stream for SIGTERM.
    const WAITERS: [&str; 3] = ["ctrl_c 1", "ctrl_c 2", "SIGTERM stream"];

    fn open_descriptors() -> Vec<i32> {
        let listed: Vec<i32> = std::fs::read_dir("/dev/fd")
            .unwrap()
            .map(|entry| {
                let name = entry.unwrap().file_name();
                name.to_str().unwrap().parse().unwrap()
            })
            .collect();
        // The listing itself had a descriptor, which is closed by now.
        listed
            .into_iter()
            .filter(|number| std::fs::symlink_metadata(format!("/dev/fd/{number}")).is_ok())
            .collect()
    }

    /// Counts the future once it waits.
    async fn counted<F: Future>(wait: F, parked: Arc<AtomicUsize>) -> F::Output {
        let mut wait = std::pin::pin!(wait);
        let mut waits = false;
        std::future::poll_fn(|task| {
            let polled = wait.as_mut().poll(task);
            if polled.is_pending() && !std::mem::replace(&mut waits, true) {
                parked.fetch_add(1, Ordering::SeqCst);
            }
            polled
        })
        .await
    }

    /// The child. It tells the parent when its tasks are parked, and then what
    /// each of them got. After that it lives on until a signal ends it.
    fn wait_for_signals(port: u16, workers: usize, fault: bool) {
        let mut parent = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let before = open_descriptors();
        let mut stream = signal(SignalKind::Terminate).unwrap();
        let own: Vec<i32> = open_descriptors()
            .into_iter()
            .filter(|number| !before.contains(number))
            .collect();
        assert_eq!(own.len(), 2, "the pipe of the dispatcher: {own:?}");

        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
            .build()
            .unwrap();
        let parked = Arc::new(AtomicUsize::new(0));
        let (tell, told) = mpsc::channel();
        for index in 0..2 {
            let (tell, parked) = (tell.clone(), Arc::clone(&parked));
            let _task = runtime.handle().spawn(async move {
                let got = match counted(ctrl_c(), parked).await {
                    Ok(()) => "a Ctrl+C".to_owned(),
                    Err(error) => format!("the error {error:?}"),
                };
                tell.send((index, got)).unwrap();
            });
        }
        let waiting = Arc::clone(&parked);
        let _task = runtime.handle().spawn(async move {
            let got = match counted(stream.recv(), waiting).await {
                Some(()) => "the signal",
                None => "the end of the stream",
            };
            tell.send((2, got.to_owned())).unwrap();
        });
        let until = Instant::now() + LIMIT;
        while parked.load(Ordering::SeqCst) < WAITERS.len() {
            assert!(Instant::now() < until, "the tasks do not wait");
            std::thread::sleep(Duration::from_millis(2));
        }
        if fault {
            for number in own {
                nix::unistd::close(number).unwrap();
            }
        } else {
            writeln!(parent, "parked").unwrap();
        }

        let until = Instant::now() + LIMIT;
        let mut got = [const { None }; WAITERS.len()];
        // Without the fault only the stream gets something.
        let expected = if fault { WAITERS.len() } else { 1 };
        for _ in 0..expected {
            let left = until.saturating_duration_since(Instant::now());
            if let Ok((index, text)) = told.recv_timeout(left) {
                got[index] = Some(text);
            }
        }
        for text in got {
            writeln!(parent, "{}", text.as_deref().unwrap_or("nothing")).unwrap();
        }
        if fault {
            std::thread::sleep(CHILD_LIMIT);
            panic!("still alive");
        }
    }

    fn journey(workers: usize, fault: bool, wrong: &mut Vec<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let started = Instant::now();
        let mut child = Owned::start(
            "rt09_dead_signal_dispatcher_e2e::\
             e2e_rt09_a_dead_signal_dispatcher_gives_the_signals_back",
            CHILD_PORT,
            &format!("{port} {workers} {fault}"),
        );
        let peer = accept(&listener, &mut child.0, started + CHILD_LIMIT);
        let mut lines = BufReader::new(peer).lines();
        let mut line = || lines.next().expect("a line of the child").unwrap();
        let mut check = |step: &str, expected: &str, observed: &str| {
            let step = format!("{step}, {}", if fault { "pipe closed" } else { "control" });
            RT_09.row(&step, workers, expected, observed, started);
            if observed != expected {
                wrong.push(format!("{workers} workers, {step}: {observed}"));
            }
        };
        let target = Pid::from_raw(i32::try_from(child.0.id()).unwrap());
        if !fault {
            assert_eq!(line(), "parked");
            kill(target, Signal::SIGTERM).unwrap();
        }
        for (index, waiter) in WAITERS.into_iter().enumerate() {
            let observed = line();
            if index < 2 && fault {
                // Linux reports the end of the pipe here, macOS a bad descriptor.
                let named = observed.contains("signal dispatcher is closed after self-pipe");
                let observed = if named {
                    "an error that names the lost pipe".to_owned()
                } else {
                    observed.replace('"', "'")
                };
                check(waiter, "an error that names the lost pipe", &observed);
            } else {
                let expected = match (index, fault) {
                    (2, true) => "the end of the stream",
                    (2, false) => "the signal",
                    _ => "nothing",
                };
                check(waiter, expected, &observed);
            }
        }
        if fault {
            kill(target, Signal::SIGTERM).unwrap();
        }
        let sent = Instant::now();
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break Some(status);
            }
            if sent.elapsed() >= LIMIT {
                break None;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let ended = match status {
            None => "alive 5 s after SIGTERM".to_owned(),
            Some(status) => match status.signal() {
                Some(number) => format!("ended by signal {number}"),
                None => status.to_string(),
            },
        };
        let expected = if fault {
            "ended by signal 15"
        } else {
            "exit status: 0"
        };
        check("the process", expected, &ended);
    }

    #[test]
    fn e2e_rt09_a_dead_signal_dispatcher_gives_the_signals_back() {
        if let Ok(value) = std::env::var(CHILD_PORT) {
            let mut parts = value.split(' ');
            let mut part = || parts.next().unwrap();
            let port = part().parse().unwrap();
            let workers = part().parse().unwrap();
            wait_for_signals(port, workers, part() == "true");
            return;
        }
        let mut wrong = Vec::new();
        for workers in WORKERS {
            for fault in [false, true] {
                journey(workers, fault, &mut wrong);
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    feature = "io-uring",
    feature = "test-internals"
))]
mod rt17_io_uring_completion_e2e {
    use super::{CHILD_RUN, Owned, RT_17};
    use asupersync::runtime::reactor::{
        CompletionBuffer, CompletionCancelOutcome, CompletionOp, CompletionOutcome,
        CompletionReactor, IoUringCompletionReactor, leaked_completion_buffers,
    };
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    const RT17_CHILD_LIMIT: Duration = Duration::from_secs(8);

    fn wait_child_bounded(child: &mut Owned, started: Instant) {
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break Some(status);
            }
            if started.elapsed() >= RT17_CHILD_LIMIT {
                break None;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let ended = status.map_or_else(
            || "still running, ended by the parent".to_owned(),
            |status| status.to_string(),
        );
        RT_17.row("child exit", 1, "exit status: 0", &ended, started);
        assert!(
            status.is_some_and(|status| status.success()),
            "child: {ended}"
        );
    }

    fn kernel_release() -> String {
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_owned())
            .unwrap_or_else(|_| "unknown".to_owned())
    }

    /// E2E-RT-17 (defect 1): injected `ring.submit()` failure after SQE push
    /// must NOT return the buffer or recycle the slot while the SQE remains
    /// queued in the ring.
    #[test]
    fn e2e_rt17_io_uring_submit_failure_buffer_ownership() {
        let started = Instant::now();
        if std::env::var_os(CHILD_RUN).is_none() {
            let mut child = Owned::start(
                "rt17_io_uring_completion_e2e::e2e_rt17_io_uring_submit_failure_buffer_ownership",
                CHILD_RUN,
                "1",
            );
            wait_child_bounded(&mut child, started);
            return;
        }
        let release = kernel_release();
        let reactor = IoUringCompletionReactor::new(4)
            .unwrap_or_else(|err| panic!("io_uring unavailable on kernel {release}: {err}"));

        let (sock_a_rd, mut sock_a_wr) = UnixStream::pair().expect("pair A");
        let (sock_b_rd, mut sock_b_wr) = UnixStream::pair().expect("pair B");

        // Buffer A filled with sentinel 0xAA.
        let buf_a = CompletionBuffer::from_vec(vec![0xAA; 64]);
        let buf_a_id = buf_a.id();
        reactor.set_inject_next_submit_error_for_test(Some(libc::EAGAIN));
        let first = reactor.submit(CompletionOp::FileReadAt {
            fd: sock_a_rd.as_raw_fd() as i64,
            offset: u64::MAX,
            buffer: buf_a,
        });
        let op_a = match first {
            Ok(id) => id,
            Err(err) => {
                // Buffer-ownership oracle: if the reactor wrongly returned buf_a
                // synchronously while leaving its SQE in the ring, submitting a
                // second op flushes the stale SQE and writing to sock_a_wr lets
                // the kernel overwrite our returned buffer!
                let returned_a = err.buffer.expect("buffer returned on Err");
                let buf_b = CompletionBuffer::from_vec(vec![0xBB; 64]);
                let _ = reactor.submit(CompletionOp::FileReadAt {
                    fd: sock_b_rd.as_raw_fd() as i64,
                    offset: u64::MAX,
                    buffer: buf_b,
                });
                let _ = sock_a_wr.write_all(b"KERNEL-UAF-OVERWRITE-SENTINEL!!!");
                let _ = sock_b_wr.write_all(b"B-PAYLOAD");
                std::thread::sleep(Duration::from_millis(50));
                let corrupted = returned_a.as_slice().iter().any(|&b| b != 0xAA);
                RT_17.row(
                    "submit_failure_ownership",
                    1,
                    "Queued Ok(id) without returning buffer",
                    &format!("Err({:?}), returned_buf_corrupted={corrupted}", err.kind),
                    started,
                );
                panic!(
                    "failed ring.submit() returned buffer synchronously (UAF risk; corrupted={corrupted}, kernel={release})"
                );
            }
        };

        // Submit op B cleanly: this also flushes queued op A into the kernel.
        let buf_b = CompletionBuffer::from_vec(vec![0xBB; 64]);
        let buf_b_id = buf_b.id();
        let op_b = reactor
            .submit(CompletionOp::FileReadAt {
                fd: sock_b_rd.as_raw_fd() as i64,
                offset: u64::MAX,
                buffer: buf_b,
            })
            .expect("submit op B");
        assert_ne!(op_a, op_b, "slot must not be reused while op A is queued");
        assert_ne!(
            op_a.slot(),
            op_b.slot(),
            "op B must occupy a distinct slot while op A is queued"
        );

        sock_a_wr.write_all(b"PAYLOAD-A").expect("write A");
        sock_b_wr.write_all(b"PAYLOAD-B").expect("write B");

        let mut events = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while events.len() < 2 && Instant::now() < deadline {
            reactor
                .reap(&mut events, 4, Some(Duration::from_millis(100)))
                .expect("reap A and B");
        }
        assert_eq!(events.len(), 2, "both A and B must complete cleanly");
        let ev_a = events.iter().find(|e| e.id == op_a).expect("event A");
        let ev_b = events.iter().find(|e| e.id == op_b).expect("event B");
        assert_eq!(
            ev_a.buffer.as_ref().unwrap().id(),
            buf_a_id,
            "event A must return buffer A"
        );
        assert_eq!(ev_a.buffer.as_ref().unwrap().as_slice(), b"PAYLOAD-A");
        assert_eq!(
            ev_b.buffer.as_ref().unwrap().id(),
            buf_b_id,
            "event B must return buffer B"
        );
        assert_eq!(ev_b.buffer.as_ref().unwrap().as_slice(), b"PAYLOAD-B");

        let report = reactor.shutdown().expect("shutdown");
        assert_eq!(report.outstanding_operations, 0);
        assert_eq!(report.outstanding_buffers, 0);
        RT_17.row(
            "submit_failure_ownership",
            1,
            "both A and B completed with disjoint slots and intact buffers",
            &format!("kernel={release} op_a={op_a} op_b={op_b}"),
            started,
        );
    }

    /// E2E-RT-17 (defect 2): `Drop` with an uncancellable in-flight op returns
    /// within its bounded deadline, leaks the buffer safely, and increments
    /// `leaked_completion_buffers()`.
    #[test]
    fn e2e_rt17_io_uring_drop_bounded_with_uncancellable_op() {
        let started = Instant::now();
        if std::env::var_os(CHILD_RUN).is_none() {
            let mut child = Owned::start(
                "rt17_io_uring_completion_e2e::e2e_rt17_io_uring_drop_bounded_with_uncancellable_op",
                CHILD_RUN,
                "1",
            );
            wait_child_bounded(&mut child, started);
            return;
        }
        let release = kernel_release();
        let before_leaks = leaked_completion_buffers();
        let (sock_rd, _sock_wr) = UnixStream::pair().expect("pair");
        let drop_elapsed = {
            let reactor = IoUringCompletionReactor::new(4)
                .unwrap_or_else(|err| panic!("io_uring unavailable on kernel {release}: {err}"));
            reactor.set_withhold_teardown_cancel_for_test(true);
            let buf = CompletionBuffer::from_vec(vec![0xCC; 128]);
            let _op = reactor
                .submit(CompletionOp::FileReadAt {
                    fd: sock_rd.as_raw_fd() as i64,
                    offset: u64::MAX,
                    buffer: buf,
                })
                .expect("submit blocking read");
            let drop_started = Instant::now();
            drop(reactor);
            drop_started.elapsed()
        };
        let after_leaks = leaked_completion_buffers();
        let leaked_delta = after_leaks.saturating_sub(before_leaks);
        RT_17.row(
            "drop_bounded_leak",
            1,
            "drop < 4s and leaked_delta == 1",
            &format!(
                "kernel={release} drop_ms={} leaked_delta={leaked_delta}",
                drop_elapsed.as_millis()
            ),
            started,
        );
        assert!(
            drop_elapsed < Duration::from_secs(4),
            "Drop must respect its timeout bound, took {drop_elapsed:?}"
        );
        assert_eq!(
            leaked_delta, 1,
            "in-flight buffer surviving drop deadline must be leaked and counted once"
        );
    }

    /// E2E-RT-17 (defect 3): a second thread can `submit` and `cancel` while a
    /// first thread is blocked in `reap(None)` (and `reap(Some(d))`).
    #[test]
    fn e2e_rt17_io_uring_concurrent_submit_and_cancel_during_blocking_reap() {
        let started = Instant::now();
        if std::env::var_os(CHILD_RUN).is_none() {
            let mut child = Owned::start(
                "rt17_io_uring_completion_e2e::e2e_rt17_io_uring_concurrent_submit_and_cancel_during_blocking_reap",
                CHILD_RUN,
                "1",
            );
            wait_child_bounded(&mut child, started);
            return;
        }
        let release = kernel_release();
        let reactor = Arc::new(
            IoUringCompletionReactor::new(8)
                .unwrap_or_else(|err| panic!("io_uring unavailable on kernel {release}: {err}")),
        );
        let (sock_rd, _sock_wr) = UnixStream::pair().expect("pair");
        let blocking_op = reactor
            .submit(CompletionOp::FileReadAt {
                fd: sock_rd.as_raw_fd() as i64,
                offset: u64::MAX,
                buffer: CompletionBuffer::new(32),
            })
            .expect("submit blocking read");

        let reaper_entered = Arc::new(AtomicBool::new(false));
        let r1 = Arc::clone(&reactor);
        let entered1 = Arc::clone(&reaper_entered);
        let reaper = std::thread::spawn(move || {
            entered1.store(true, Ordering::Release);
            let mut events = Vec::new();
            let mut deadline = Instant::now() + Duration::from_secs(4);
            while events.len() < 2 && Instant::now() < deadline {
                r1.reap(&mut events, 8, None).expect("reap(None)");
                deadline = deadline.max(Instant::now());
            }
            events
        });

        while !reaper_entered.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        // Let reaper park inside `reap(None)`.
        std::thread::sleep(Duration::from_millis(60));

        let nop_op = reactor
            .submit(CompletionOp::Nop)
            .expect("concurrent submit");
        let cancel_outcome = reactor.cancel(blocking_op);
        assert_eq!(cancel_outcome, CompletionCancelOutcome::CancelRequested);

        let events = reaper.join().expect("reaper join");
        assert!(
            events.iter().any(|e| e.id == nop_op && e.is_completed()),
            "concurrent Nop must complete: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|e| e.id == blocking_op && e.is_cancelled()),
            "concurrent cancel must terminate blocking_op: {events:?}"
        );
        let report = reactor.shutdown().expect("shutdown");
        assert_eq!(report.outstanding_operations, 0);
        assert_eq!(report.outstanding_buffers, 0);
        RT_17.row(
            "concurrent_reap_submit_cancel",
            2,
            "nop completed and blocking_op cancelled without deadlock",
            &format!("kernel={release} events={}", events.len()),
            started,
        );
    }

    /// E2E-RT-17 (defect 4): a kernel completion arriving while NO thread is
    /// inside the reactor fires the attached pump waker autonomously, and
    /// completions harvested by `cancel`, `accounting`, and `shutdown` fire the
    /// waker outside the lock.
    #[test]
    fn e2e_rt17_io_uring_autonomous_pump_waker_and_auxiliary_drain() {
        let started = Instant::now();
        if std::env::var_os(CHILD_RUN).is_none() {
            let mut child = Owned::start(
                "rt17_io_uring_completion_e2e::e2e_rt17_io_uring_autonomous_pump_waker_and_auxiliary_drain",
                CHILD_RUN,
                "1",
            );
            wait_child_bounded(&mut child, started);
            return;
        }
        let release = kernel_release();
        let reactor = Arc::new(
            IoUringCompletionReactor::new(8)
                .unwrap_or_else(|err| panic!("io_uring unavailable on kernel {release}: {err}")),
        );
        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_cb = Arc::clone(&wakes);
        let reactor_for_cb = Arc::clone(&reactor);
        reactor.attach_pump_waker(Arc::new(move || {
            wakes_cb.fetch_add(1, Ordering::AcqRel);
            // Re-entering `accounting()` from the waker proves the reactor
            // invoked the callback AFTER releasing its internal lock.
            let _ = reactor_for_cb.accounting();
        }));

        // Part A: autonomous wake while NO thread calls into the reactor.
        let (sock_rd, mut sock_wr) = UnixStream::pair().expect("pair");
        let rd_op = reactor
            .submit(CompletionOp::FileReadAt {
                fd: sock_rd.as_raw_fd() as i64,
                offset: u64::MAX,
                buffer: CompletionBuffer::new(16),
            })
            .expect("submit read");
        assert_eq!(wakes.load(Ordering::Acquire), 0);
        sock_wr.write_all(b"WAKE").expect("trigger CQE");

        let wait_deadline = Instant::now() + Duration::from_secs(1);
        while wakes.load(Ordering::Acquire) == 0 && Instant::now() < wait_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let auto_wakes = wakes.load(Ordering::Acquire);
        assert!(
            auto_wakes >= 1,
            "pump waker must fire autonomously on kernel CQE while no thread is inside reactor (kernel={release})"
        );
        let mut events = Vec::new();
        reactor
            .reap(&mut events, 4, Some(Duration::from_millis(200)))
            .expect("reap rd_op");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, rd_op);

        // Part B: completions collected during `accounting()`, `cancel()`, and
        // `shutdown()` fire the pump waker outside the lock.
        let before_aux = wakes.load(Ordering::Acquire);
        let nop1 = reactor.submit(CompletionOp::Nop).expect("submit nop1");
        std::thread::sleep(Duration::from_millis(20));
        let _ = reactor.accounting();
        let after_acct = wakes.load(Ordering::Acquire);
        assert!(
            after_acct > before_aux,
            "waker must fire for nop1 collected via eventfd/accounting"
        );
        events.clear();
        reactor
            .reap(&mut events, 4, Some(Duration::ZERO))
            .expect("reap nop1");
        assert_eq!(events[0].id, nop1);

        let before_cancel = wakes.load(Ordering::Acquire);
        let nop2 = reactor.submit(CompletionOp::Nop).expect("submit nop2");
        std::thread::sleep(Duration::from_millis(20));
        let _ = reactor.cancel(nop2);
        let after_cancel = wakes.load(Ordering::Acquire);
        assert!(
            after_cancel > before_cancel,
            "waker must fire for nop2 collected via eventfd/cancel"
        );
        events.clear();
        reactor
            .reap(&mut events, 4, Some(Duration::ZERO))
            .expect("reap nop2");
        assert_eq!(events[0].id, nop2);

        let before_shutdown = wakes.load(Ordering::Acquire);
        let _nop3 = reactor.submit(CompletionOp::Nop).expect("submit nop3");
        std::thread::sleep(Duration::from_millis(20));
        let report = reactor.shutdown().expect("shutdown");
        assert_eq!(report.drained_events.len(), 1);
        assert!(
            wakes.load(Ordering::Acquire) > before_shutdown,
            "waker must fire for nop3 collected during shutdown"
        );
        RT_17.row(
            "autonomous_pump_waker",
            1,
            "autonomous wake >= 1 and reentrant-safe auxiliary wakes",
            &format!(
                "kernel={release} auto_wakes={auto_wakes} total_wakes={}",
                wakes.load(Ordering::Acquire)
            ),
            started,
        );
    }

    /// Runs `test` again in a child with a time limit. True in the parent, which
    /// has nothing left to do then. A child that finds no such test would end
    /// with 0, so its name comes from the function itself.
    fn ran_in_child<T: Fn()>(_test: T, shell: &str) -> bool {
        if std::env::var_os(CHILD_RUN).is_some() {
            return false;
        }
        let started = Instant::now();
        let (_, name) = std::any::type_name::<T>().split_once("::").unwrap();
        let mut child = Owned(
            Command::new("sh")
                .args(["-c", &format!("{shell} exec \"$@\""), "sh"])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture", "--test-threads=1"])
                .env(CHILD_RUN, "1")
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
        );
        wait_child_bounded(&mut child, started);
        true
    }

    fn reactor(capacity: usize) -> Arc<IoUringCompletionReactor> {
        Arc::new(IoUringCompletionReactor::new(capacity).expect("io_uring is not available"))
    }

    fn within(limit: Duration, done: impl Fn() -> bool) -> bool {
        let end = Instant::now() + limit;
        while !done() {
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        true
    }

    fn read_from(file: &impl AsRawFd, len: usize) -> CompletionOp {
        CompletionOp::FileReadAt {
            fd: i64::from(file.as_raw_fd()),
            offset: 0,
            buffer: CompletionBuffer::new(len),
        }
    }

    /// E2E-RT-17 (wait 1): the kernel refuses a submission that the reactor has
    /// accepted. `reap(None)` tries again until the kernel takes it, and returns
    /// a refusal that stays, instead of waiting for a completion that nobody
    /// will ever send.
    #[test]
    fn e2e_rt17_io_uring_waiting_reap_hands_over_what_was_refused() {
        if ran_in_child(
            e2e_rt17_io_uring_waiting_reap_hands_over_what_was_refused,
            "",
        ) {
            return;
        }
        let started = Instant::now();
        let reactor = reactor(4);
        let mut events = Vec::new();

        reactor.set_inject_next_submit_error_for_test(Some(libc::EAGAIN));
        let passing = reactor.submit(CompletionOp::Nop).expect("accepted");
        for _ in 0..3 {
            reactor.set_inject_next_submit_error_for_test(Some(libc::EAGAIN));
        }
        assert_eq!(reactor.reap(&mut events, 4, None).unwrap(), 1);
        assert_eq!(events[0].id, passing);

        reactor.set_inject_next_submit_error_for_test(Some(libc::ENXIO));
        let staying = reactor.submit(CompletionOp::Nop).expect("accepted");
        reactor.set_inject_next_submit_error_for_test(Some(libc::ENXIO));
        let refusal = reactor.reap(&mut events, 4, None).unwrap_err();
        assert_eq!(refusal.raw_os_error(), Some(libc::ENXIO));
        // The operation is still there. No instant lies `Duration::MAX` ahead.
        let reaped = reactor.reap(&mut events, 4, Some(Duration::MAX));
        assert_eq!(reaped.unwrap(), 1);
        assert_eq!(events[1].id, staying);
        assert!(events.iter().all(|event| event.is_completed()));
        RT_17.row(
            "refused_submission_while_reap_waits",
            1,
            "both operations completed, the staying refusal returned once",
            "both operations completed, the staying refusal returned once",
            started,
        );
    }

    /// E2E-RT-17 (wait 2): the kernel refuses a submission, and no thread is
    /// inside the reactor afterwards. The pump waker still announces the
    /// completion, or that the refusal stays.
    #[test]
    fn e2e_rt17_io_uring_refused_submission_is_announced() {
        if ran_in_child(e2e_rt17_io_uring_refused_submission_is_announced, "") {
            return;
        }
        let started = Instant::now();
        let mut answered = Vec::new();
        for (errno, refusals) in [(libc::EAGAIN, 4), (libc::ENXIO, 2)] {
            let reactor = reactor(4);
            let wakes = Arc::new(AtomicUsize::new(0));
            let seen = Arc::clone(&wakes);
            reactor.attach_pump_waker(Arc::new(move || {
                seen.fetch_add(1, Ordering::AcqRel);
            }));
            for _ in 0..refusals {
                reactor.set_inject_next_submit_error_for_test(Some(errno));
            }
            let id = reactor.submit(CompletionOp::Nop).expect("accepted");
            let announced = within(Duration::from_secs(2), || wakes.load(Ordering::Acquire) > 0);
            answered.push(announced);
            if announced {
                let mut events = Vec::new();
                let reaped = reactor.reap(&mut events, 4, Some(Duration::ZERO));
                assert_eq!(reaped.unwrap(), 1, "errno {errno}");
                assert_eq!(events[0].id, id);
            }
        }
        RT_17.row(
            "refused_submission_is_announced",
            1,
            "[true, true]",
            &format!("{answered:?}"),
            started,
        );
        assert_eq!(answered, [true, true], "passing and staying refusal");
    }

    /// Threads of this process with the name `name` that are asleep.
    fn asleep(name: &str) -> usize {
        let state = format!("({name}) S ");
        std::fs::read_dir("/proc/self/task")
            .unwrap()
            .flatten()
            .filter_map(|task| std::fs::read_to_string(task.path().join("stat")).ok())
            .filter(|stat| stat.contains(&state))
            .count()
    }

    /// E2E-RT-17 (wait 3): several callers wait in `reap(None)` when the last
    /// operation ends. One of them gets it and all of them return.
    #[test]
    fn e2e_rt17_io_uring_every_waiting_caller_returns() {
        const CALLERS: usize = 8;
        if ran_in_child(e2e_rt17_io_uring_every_waiting_caller_returns, "") {
            return;
        }
        let started = Instant::now();
        for round in 0..20 {
            let reactor = reactor(4);
            let (reader, mut writer) = UnixStream::pair().expect("pair");
            reactor.submit(read_from(&reader, 8)).expect("submit");
            // Every caller has to wait before the first one is joined.
            #[allow(clippy::needless_collect)]
            let callers: Vec<_> = (0..CALLERS)
                .map(|_| {
                    let reactor = Arc::clone(&reactor);
                    std::thread::Builder::new()
                        .name("rt17-reap".to_owned())
                        .spawn(move || reactor.reap(&mut Vec::new(), 1, None).unwrap())
                        .unwrap()
                })
                .collect();
            for _ in 0..2 {
                let all = || asleep("rt17-reap") == CALLERS;
                assert!(within(Duration::from_secs(2), all), "round {round}");
                std::thread::sleep(Duration::from_millis(5));
            }
            let by_completion = round % 2 == 0;
            if by_completion {
                writer.write_all(b"last").expect("write");
            } else {
                let report = reactor.shutdown().expect("shutdown");
                assert_eq!(report.drained_events.len(), 1);
            }
            let reaped: usize = callers.into_iter().map(|call| call.join().unwrap()).sum();
            assert_eq!(reaped, usize::from(by_completion), "round {round}");
        }
        RT_17.row(
            "every_waiting_caller_returns",
            CALLERS,
            "20 rounds",
            "20 rounds",
            started,
        );
    }

    /// E2E-RT-17 (wait 4): a panic in the pump waker does not end the
    /// announcements, and `reap(None)` still sees later completions.
    #[test]
    fn e2e_rt17_io_uring_announcements_outlive_a_panicking_pump_waker() {
        if ran_in_child(
            e2e_rt17_io_uring_announcements_outlive_a_panicking_pump_waker,
            "",
        ) {
            return;
        }
        let started = Instant::now();
        let reactor = reactor(4);
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        reactor.attach_pump_waker(Arc::new(move || {
            let earlier = counted.fetch_add(1, Ordering::AcqRel);
            assert!(earlier > 0, "the first call panics on purpose");
        }));
        reactor.submit(CompletionOp::Nop).expect("submit");
        let count = || calls.load(Ordering::Acquire);
        assert!(within(Duration::from_secs(2), || count() > 0));
        let mut events = Vec::new();
        let reaped = reactor.reap(&mut events, 4, Some(Duration::ZERO));
        assert_eq!(reaped.unwrap(), 1);

        let (reader, mut writer) = UnixStream::pair().expect("pair");
        reactor.submit(read_from(&reader, 8)).expect("submit");
        let before = count();
        writer.write_all(b"later").expect("write");
        let announced = within(Duration::from_secs(2), || count() > before);
        RT_17.row(
            "announcements_after_a_panic",
            1,
            "announced: true",
            &format!("announced: {announced}"),
            started,
        );
        assert!(announced, "the watcher ended with the panic");
        assert_eq!(reactor.reap(&mut events, 4, None).unwrap(), 1);
    }

    /// E2E-RT-17 (wait 5): the pump waker holds the last reference to the
    /// reactor and drops it on the watcher's own thread, which must not wait for
    /// itself. Ring, descriptors and thread are gone afterwards.
    #[test]
    fn e2e_rt17_io_uring_pump_waker_drops_the_last_reference() {
        if ran_in_child(e2e_rt17_io_uring_pump_waker_drops_the_last_reference, "") {
            return;
        }
        let started = Instant::now();
        let before = super::own_threads_and_descriptors().expect("procfs");
        let (holding, held) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (dropped, gone) = std::sync::mpsc::channel();
        {
            let reactor = reactor(4);
            let weak = Arc::downgrade(&reactor);
            let released = std::sync::Mutex::new(released);
            reactor.attach_pump_waker(Arc::new(move || {
                let Some(reactor) = weak.upgrade() else {
                    return;
                };
                holding.send(()).unwrap();
                released.lock().unwrap().recv().unwrap();
                assert_eq!(Arc::strong_count(&reactor), 1, "the last reference");
                drop(reactor);
                dropped.send(()).unwrap();
            }));
            reactor.submit(CompletionOp::Nop).expect("submit");
            held.recv_timeout(Duration::from_secs(2)).expect("callback");
        }
        release.send(()).unwrap();
        let returned = gone.recv_timeout(Duration::from_secs(4)).is_ok();
        let clean = within(Duration::from_secs(2), || {
            super::own_threads_and_descriptors() == Some(before)
        });
        RT_17.row(
            "last_reference_dropped_by_the_pump_waker",
            1,
            "returned: true, nothing left: true",
            &format!("returned: {returned}, nothing left: {clean}"),
            started,
        );
        assert!(returned, "the drop did not come back");
        assert!(clean, "a thread or a descriptor is left");
    }

    /// E2E-RT-17 (descriptors 1): a drop that gives up on an operation leaks its
    /// buffer, which the kernel may still write to, but no descriptor.
    #[test]
    fn e2e_rt17_io_uring_given_up_operation_leaves_no_descriptor() {
        if ran_in_child(
            e2e_rt17_io_uring_given_up_operation_leaves_no_descriptor,
            "",
        ) {
            return;
        }
        let started = Instant::now();
        let (reader, _writer) = UnixStream::pair().expect("pair");
        let before = super::own_threads_and_descriptors().expect("procfs");
        let reactor = reactor(4);
        reactor.set_withhold_teardown_cancel_for_test(true);
        reactor.submit(read_from(&reader, 8)).expect("submit");
        drop(reactor);
        let after = super::own_threads_and_descriptors().expect("procfs");
        let leaked = leaked_completion_buffers();
        RT_17.row(
            "given_up_operation",
            1,
            "leaked buffers: 1, descriptors left: 0",
            &format!(
                "leaked buffers: {leaked}, descriptors left: {}",
                after.1 - before.1
            ),
            started,
        );
        assert_eq!((leaked, after), (1, before));
    }

    /// E2E-RT-17 (descriptors 2): without a free descriptor the reactor cannot
    /// keep the file of an operation open. It then refuses the operation: the
    /// kernel would otherwise read from the file that gets the number next.
    #[test]
    fn e2e_rt17_io_uring_operation_never_reaches_another_file() {
        if ran_in_child(
            e2e_rt17_io_uring_operation_never_reaches_another_file,
            "ulimit -n 64 &&",
        ) {
            return;
        }
        let started = Instant::now();
        let reactor = reactor(4);
        let mut own = tempfile::NamedTempFile::new().expect("own file");
        own.write_all(b"own").expect("write");
        let mut other = tempfile::NamedTempFile::new().expect("other file");
        other.write_all(b"other").expect("write");
        let opened = std::fs::File::open(own.path()).expect("open");
        let mut filler = Vec::new();
        while let Ok(file) = std::fs::File::open("/dev/null") {
            filler.push(file);
        }

        reactor.set_inject_next_submit_error_for_test(Some(libc::EAGAIN));
        let number = opened.as_raw_fd();
        let answer = reactor.submit(read_from(&opened, 5));
        drop(opened);
        let next = std::fs::File::open(other.path()).expect("the number that is free now");
        assert_eq!(next.as_raw_fd(), number);
        let observed = match answer {
            Err(refused) => {
                let back = refused.buffer.expect("the buffer comes back");
                let untouched = back.as_slice() == [0; 5];
                format!("{:?}, buffer untouched: {untouched}", refused.kind)
            }
            Ok(_) => {
                let mut events = Vec::new();
                let limit = Some(Duration::from_secs(2));
                reactor.reap(&mut events, 1, limit).expect("reap");
                let read = events.pop().and_then(|event| event.buffer);
                let read = read.expect("the buffer comes back").into_vec();
                format!("read '{}'", String::from_utf8_lossy(&read))
            }
        };
        RT_17.row(
            "operation_without_a_free_descriptor",
            1,
            "refused, buffer untouched: true",
            &observed,
            started,
        );
        assert!(observed.starts_with("Backend("), "{observed}");
        assert!(observed.ends_with("buffer untouched: true"), "{observed}");

        // Its slot is free again, and a number that nobody has open is reported.
        reactor.set_inject_next_submit_error_for_test(None);
        drop(filler);
        reactor
            .submit(CompletionOp::FileSync {
                fd: 1_000,
                datasync: false,
            })
            .expect("submit");
        let mut events = Vec::new();
        assert_eq!(reactor.reap(&mut events, 1, None).unwrap(), 1);
        let CompletionOutcome::Failed { raw_os_error, .. } = events[0].outcome else {
            panic!("{events:?}");
        };
        assert_eq!(raw_os_error, Some(libc::EBADF));
    }
}

/// E2E-RT-18. A read of a pipe stays in the kernel for as long as nobody writes. The task that
/// asked for it leaves first, because its time is over or because it is cancelled, and then its
/// region closes. The kernel may hold nothing of the read after that: it would write into memory
/// for which nobody answers, and would take the next message out of the pipe.
#[cfg(all(target_os = "linux", feature = "io-uring"))]
mod rt18_io_uring_region_close_e2e {
    use super::{CHILD_RUN, Owned, RootDrainOutcome, Scenario, WORKERS};
    use asupersync::Cx;
    use asupersync::cx::ChildRegionSpec;
    use asupersync::fs::IoUringFile;
    use asupersync::observability::{MetricsProvider, OutcomeKind};
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::time::{sleep, timeout};
    use asupersync::types::{CancelKind, RegionId, TaskId};
    use std::collections::BTreeSet;
    use std::future::{Future, poll_fn};
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::Poll;
    use std::time::{Duration, Instant};

    const RT_18: Scenario = Scenario {
        id: "E2E-RT-18",
        bead: "asupersync-bi2462.250.1",
    };
    const RUNS: usize = 1_000;
    /// Pipes in use at the same time. A read that is given up costs up to 20 ms.
    const PIPES: usize = 8;
    const LIMIT: Duration = Duration::from_secs(90);
    const POISON: u8 = 0xA5;

    /// How the task leaves its read behind.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Ending {
        TimeIsOver,
        Cancelled,
    }

    /// A named pipe, read through a ring. `peer` holds both ends open.
    struct Pipe {
        file: Arc<IoUringFile>,
        ring: String,
        peer: std::fs::File,
    }

    /// The rings of this process, by descriptor.
    fn rings() -> BTreeSet<String> {
        let open = std::fs::read_dir("/proc/self/fd").expect("procfs");
        open.filter_map(|entry| {
            let entry = entry.ok()?;
            let target = std::fs::read_link(entry.path()).ok()?;
            let is_ring = target.to_string_lossy().contains("io_uring");
            is_ring.then(|| entry.file_name().to_string_lossy().into_owned())
        })
        .collect()
    }

    impl Pipe {
        /// Nothing else may open a ring meanwhile.
        fn create(path: &Path) -> Self {
            nix::unistd::mkfifo(path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
            let peer = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
                .unwrap();
            let before = rings();
            let file = IoUringFile::open_with_flags(path, libc::O_RDWR, 0)
                .expect("io_uring is not available");
            let mut new = rings().difference(&before).cloned().collect::<Vec<_>>();
            assert_eq!(new.len(), 1, "{new:?}");
            Self {
                file: Arc::new(file),
                ring: new.remove(0),
                peer,
            }
        }

        /// How many requests of the ring the kernel has taken and not answered yet.
        fn in_the_kernel(&self) -> u32 {
            let started = Instant::now();
            loop {
                let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", self.ring));
                let text = text.expect("the ring is open");
                let field = |name: &str| {
                    text.lines()
                        .find_map(|line| line.strip_prefix(name)?.trim().parse::<u32>().ok())
                };
                // The kernel leaves them out while somebody else uses the ring.
                if let (Some(taken), Some(answered)) =
                    (field("CachedSqHead:"), field("CachedCqTail:"))
                {
                    return taken.wrapping_sub(answered);
                }
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "Linux describes its rings since 5.16: {text}"
                );
            }
        }

        /// Sends a message and says whether it is still there.
        fn keeps_a_message(&self) -> bool {
            (&self.peer).write_all(b"message").unwrap();
            let mut found = [0; 16];
            match (&self.peer).read(&mut found) {
                Ok(count) => &found[..count] == b"message",
                Err(error) if error.kind() == ErrorKind::WouldBlock => false,
                Err(error) => panic!("read the message back: {error}"),
            }
        }
    }

    #[derive(Default)]
    struct Tally {
        closed_after_the_kernel: AtomicUsize,
        messages_kept: AtomicUsize,
        buffers_untouched: AtomicUsize,
    }

    /// One read, one task and one region. False if the region does not close.
    async fn leave_a_read_behind(
        root: &Cx,
        pipe: &Arc<Pipe>,
        ending: Ending,
        tally: &Tally,
    ) -> bool {
        let opening = root.open_child_region(ChildRegionSpec::inherit());
        let region = opening.await.unwrap();
        let returned = Arc::new(Mutex::new(None));
        let (own_pipe, own_returned) = (Arc::clone(pipe), Arc::clone(&returned));
        let mut reader = region
            .cx()
            .spawn(move |cx| async move {
                let mut read = Box::pin(Arc::clone(&own_pipe.file).read_owned(vec![0; 16]));
                let waits = poll_fn(|task| Poll::Ready(read.as_mut().poll(task).is_pending()));
                assert!(waits.await, "nobody has written yet");
                if ending == Ending::TimeIsOver {
                    while own_pipe.in_the_kernel() == 0 {
                        sleep(cx.now(), Duration::from_millis(1)).await;
                    }
                    let result = timeout(cx.now(), Duration::from_millis(1), read).await;
                    assert!(result.is_err(), "nobody has written yet");
                } else {
                    let (result, mut buffer) = read.await;
                    assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ECANCELED));
                    buffer.fill(POISON);
                    *own_returned.lock().unwrap() = Some(buffer);
                }
            })
            .unwrap();
        if ending == Ending::Cancelled {
            while pipe.in_the_kernel() == 0 {
                sleep(root.now(), Duration::from_millis(1)).await;
            }
            reader.abort();
        } else {
            reader
                .join(root)
                .await
                .expect("a timeout is a normal ending");
        }

        let closing = timeout(root.now(), Duration::from_secs(10), region.close());
        let closed = closing.await.is_ok_and(|closed| closed.is_ok());
        if closed && pipe.in_the_kernel() == 0 {
            tally
                .closed_after_the_kernel
                .fetch_add(1, Ordering::Relaxed);
        }
        if pipe.keeps_a_message() {
            tally.messages_kept.fetch_add(1, Ordering::Relaxed);
        }
        if !closed {
            // Ends a read that nothing else ends, so that the rows below get printed.
            let _ = (&pipe.peer).write_all(b"release");
        }
        let buffer = returned.lock().unwrap().take();
        if buffer.is_some_and(|buffer| buffer == [POISON; 16]) {
            tally.buffers_untouched.fetch_add(1, Ordering::Relaxed);
        }
        closed
    }

    #[derive(Clone, Default)]
    struct Obligations(Arc<[AtomicUsize; 3]>);

    #[rustfmt::skip]
    impl MetricsProvider for Obligations {
        fn task_spawned(&self, _: RegionId, _: TaskId) {}
        fn task_completed(&self, _: TaskId, _: OutcomeKind, _: Duration) {}
        fn region_created(&self, _: RegionId, _: Option<RegionId>) {}
        fn region_closed(&self, _: RegionId, _: Duration) {}
        fn cancellation_requested(&self, _: RegionId, _: CancelKind) {}
        fn drain_completed(&self, _: RegionId, _: Duration) {}
        fn deadline_set(&self, _: RegionId, _: Duration) {}
        fn deadline_exceeded(&self, _: RegionId) {}
        fn deadline_warning(&self, _: &str, _: &'static str, _: Duration) {}
        fn deadline_violation(&self, _: &str, _: Duration) {}
        fn deadline_remaining(&self, _: &str, _: Duration) {}
        fn checkpoint_interval(&self, _: &str, _: Duration) {}
        fn task_stuck_detected(&self, _: &str) {}
        fn obligation_created(&self, _: RegionId) { self.0[0].fetch_add(1, Ordering::SeqCst); }
        fn obligation_discharged(&self, _: RegionId) { self.0[1].fetch_add(1, Ordering::SeqCst); }
        fn obligation_leaked(&self, _: RegionId) { self.0[2].fetch_add(1, Ordering::SeqCst); }
        fn scheduler_tick(&self, _: usize, _: Duration) {}
        fn wants_scheduler_ticks(&self) -> bool { false }
    }

    fn in_the_child(workers: usize) {
        let dir = tempfile::tempdir().unwrap();
        let pipes = (0..PIPES)
            .map(|index| Arc::new(Pipe::create(&dir.path().join(format!("pipe{index}")))))
            .collect::<Vec<_>>();
        let obligations = Obligations::default();
        let runtime = RuntimeBuilder::new()
            .worker_threads(workers)
            .blocking_threads(PIPES, PIPES)
            .metrics(obligations.clone())
            .build()
            .unwrap();
        let mut wrong = Vec::new();
        for ending in [Ending::TimeIsOver, Ending::Cancelled] {
            let started = Instant::now();
            let tally = Arc::new(Tally::default());
            runtime.block_on(async {
                let root = Cx::current().unwrap();
                let mut lanes = Vec::new();
                for pipe in &pipes {
                    let (pipe, tally) = (Arc::clone(pipe), Arc::clone(&tally));
                    let lane = root.spawn(move |cx| async move {
                        for _ in 0..RUNS / PIPES {
                            if !leave_a_read_behind(&cx, &pipe, ending, &tally).await {
                                break;
                            }
                        }
                    });
                    lanes.push(lane.unwrap());
                }
                for lane in &mut lanes {
                    lane.join(&root).await.unwrap();
                }
            });
            let account = |closed: usize, kept: usize, untouched: usize| {
                // Only a cancelled task lives to get its buffer back.
                let untouched = match ending {
                    Ending::TimeIsOver => String::new(),
                    Ending::Cancelled => format!(", {untouched} buffers untouched"),
                };
                format!(
                    "{closed} of {RUNS} regions closed after the kernel, {kept} messages kept{untouched}"
                )
            };
            let observed = account(
                tally.closed_after_the_kernel.load(Ordering::Relaxed),
                tally.messages_kept.load(Ordering::Relaxed),
                tally.buffers_untouched.load(Ordering::Relaxed),
            );
            let expected = account(RUNS, RUNS, RUNS);
            let step = match ending {
                Ending::TimeIsOver => "read_under_a_timeout",
                Ending::Cancelled => "cancelled_read",
            };
            RT_18.row(step, workers, &expected, &observed, started);
            if observed != expected {
                wrong.push(format!("{step}: {observed}"));
            }
        }

        let started = Instant::now();
        let report = runtime.shutdown_drained(Duration::from_secs(10));
        let [reserved, settled, leaked] = &*obligations.0;
        let reserved = reserved.load(Ordering::SeqCst);
        let observed = format!(
            "{:?}, {} reads answered for, {} open, {} leaked",
            report.outcome,
            reserved.min(2 * RUNS),
            reserved - settled.load(Ordering::SeqCst),
            leaked.load(Ordering::SeqCst),
        );
        let expected = format!(
            "{:?}, {} reads answered for, 0 open, 0 leaked",
            RootDrainOutcome::Quiescent,
            2 * RUNS
        );
        RT_18.row("obligations", workers, &expected, &observed, started);
        if observed != expected {
            wrong.push(observed);
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn e2e_rt18_a_region_closes_after_the_last_completion() {
        if let Ok(workers) = std::env::var(CHILD_RUN) {
            in_the_child(workers.parse().unwrap());
            return;
        }
        let test = "rt18_io_uring_region_close_e2e::\
                    e2e_rt18_a_region_closes_after_the_last_completion";
        for workers in WORKERS {
            let started = Instant::now();
            let mut child = Owned::start(test, CHILD_RUN, &workers.to_string());
            child.succeeds_within(LIMIT, &RT_18, started);
        }
    }
}

/// E2E-RT-15. A resource is a file. Its release waits for a timer and for a thread of the
/// blocking pool, and both stop at a cancellation that is not masked. `bracket_in` has to
/// remove the file on every path. The old `bracket` loses the same release on two of them;
/// those controls stay, because its behaviour stays.
mod rt15_bracket_in_e2e {
    use super::{CHILD_RUN, Owned, RootDrainOutcome, Scenario, WORKERS};
    use asupersync::Cx;
    use asupersync::channel::oneshot;
    use asupersync::combinator::{bracket, bracket_in};
    use asupersync::cx::ChildRegionSpec;
    use asupersync::cx::resource_bracket::{BracketConfig, BracketUseFuture};
    use asupersync::fs;
    use asupersync::runtime::{Runtime, RuntimeBuilder};
    use asupersync::time::sleep_cx;
    use asupersync::types::{CancelReason, Outcome};
    use std::future::{Future, poll_fn};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::path::PathBuf;
    use std::pin::pin;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const RT_15: Scenario = Scenario {
        id: "E2E-RT-15",
        bead: "asupersync-bi2462.250.3",
    };
    /// The polls of a release that `bracket_in` masks from cancellation.
    const MASKED: u32 = 64;
    const WAIT: Duration = Duration::from_millis(50);
    /// Far longer than the old `bracket` polls a release in its drop, on any machine.
    const NOT_IN_A_DROP: Duration = Duration::from_secs(60);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Way {
        Success,
        Error,
        Panic,
        CancelInUse,
        CancelInRelease,
        DropInUse,
    }

    #[derive(Clone)]
    struct Release {
        way: Way,
        file: PathBuf,
        wait: Duration,
        polls: Arc<AtomicU32>,
        ends: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Release {
        fn new(way: Way, file: PathBuf, wait: Duration) -> Self {
            Self {
                way,
                file,
                wait,
                polls: Arc::default(),
                ends: Arc::default(),
            }
        }

        /// Removes the file after a wait. In the case for it, the cancellation is there first.
        async fn run(self, cx: Cx, begun: Option<oneshot::Sender<()>>) -> Result<(), String> {
            let mut work = pin!(async {
                if let Some(begun) = begun {
                    begun.send_blocking(()).unwrap();
                }
                if self.way == Way::CancelInRelease {
                    cx.cancelled().await;
                }
                let waited = sleep_cx(&cx, self.wait).await;
                waited.map_err(|error| error.to_string())?;
                let removed = fs::remove_file(&self.file).await;
                removed.map_err(|error| error.to_string())
            });
            let result = poll_fn(|task| {
                self.polls.fetch_add(1, Ordering::SeqCst);
                work.as_mut().poll(task)
            })
            .await;
            let end = if result.is_ok() { "removed" } else { "stopped" };
            self.ends.lock().unwrap().push(end);
            result
        }

        fn account(&self) -> String {
            let ends = self.ends.lock().unwrap().join(" and ");
            let ends = if ends.is_empty() {
                "never ended"
            } else {
                &ends
            };
            let file = if self.file.exists() { "left" } else { "gone" };
            format!("release {ends}, file {file}")
        }
    }

    /// Runs one way through `bracket_in`, in a region of its own that then closes.
    async fn through_bracket_in(cx: Cx, release: Release) -> String {
        let way = release.way;
        let region = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        let (begun, mut reached) = oneshot::channel();
        let (use_begun, release_begun) = match way {
            Way::CancelInRelease => (None, Some(begun)),
            _ => (Some(begun), None),
        };
        let steps = release.clone();
        let held = release.file.clone();
        let work = move |cx: Cx| async move {
            bracket_in(
                &cx,
                BracketConfig::new(MASKED),
                move |_| async move {
                    match fs::write(&held, b"held").await {
                        Ok(()) => Outcome::Ok(held),
                        Err(error) => Outcome::Err(error.to_string()),
                    }
                },
                move |cx: Cx, file: &mut PathBuf| -> BracketUseFuture<'_, (), String> {
                    Box::pin(async move {
                        assert!(file.exists(), "the use holds the file");
                        if let Some(begun) = use_begun {
                            begun.send_blocking(()).unwrap();
                        }
                        match way {
                            Way::Success | Way::CancelInRelease => Outcome::Ok(()),
                            Way::Error => Outcome::Err("the use failed".to_owned()),
                            Way::Panic => panic!("the use panicked"),
                            Way::CancelInUse | Way::DropInUse => {
                                cx.cancelled().await;
                                assert!(cx.checkpoint().is_err());
                                Outcome::Cancelled(cx.cancel_reason().unwrap())
                            }
                        }
                    })
                },
                move |cx, _file| async move {
                    match steps.run(cx, release_begun).await {
                        Ok(()) => Outcome::Ok(()),
                        Err(error) => Outcome::Err(error),
                    }
                },
            )
            .await
        };

        let ended = if way == Way::DropInUse {
            let mut running = Box::pin(work(region.cx().clone()));
            let mut reached = pin!(reached.recv(&cx));
            poll_fn(|task| {
                assert!(running.as_mut().poll(task).is_pending());
                reached.as_mut().poll(task)
            })
            .await
            .unwrap();
            drop(running);
            "dropped".to_owned()
        } else {
            let mut caller = region.cx().spawn(work).unwrap();
            if matches!(way, Way::CancelInUse | Way::CancelInRelease) {
                reached.recv(&cx).await.unwrap();
                caller.abort_with_reason(CancelReason::user("the caller stops"));
            }
            let report = caller.join(&cx).await.unwrap().unwrap();
            let used = match report.usage.as_ref().map(|usage| &usage.outcome) {
                Some(Outcome::Ok(())) => "use ok",
                Some(Outcome::Err(_)) => "use failed",
                Some(Outcome::Cancelled(_)) => "use cancelled",
                Some(Outcome::Panicked(_)) => "use panicked",
                None => "no use",
            };
            let reason = report.cancellation.and_then(|reason| reason.message);
            reason.map_or_else(|| used.to_owned(), |reason| format!("{used}, {reason}"))
        };
        region.close().await.unwrap();
        format!("{ended}, {}", release.account())
    }

    /// The same resource and the same release in the old `bracket`.
    async fn through_bracket(cx: Cx, release: Release) -> String {
        let way = release.way;
        let (begun, mut reached) = oneshot::channel();
        let (use_begun, release_begun) = match way {
            Way::CancelInRelease => (None, Some(begun)),
            _ => (Some(begun), None),
        };
        let steps = release.clone();
        let held = release.file.clone();
        let work = move |cx: Cx| async move {
            let for_use = cx.clone();
            bracket(
                async move {
                    let written = fs::write(&held, b"held").await;
                    written.map(|()| held).map_err(|error| error.to_string())
                },
                move |_file| async move {
                    if let Some(begun) = use_begun {
                        begun.send_blocking(()).unwrap();
                        for_use.cancelled().await;
                    }
                    Ok::<(), String>(())
                },
                move |_file| async move {
                    // The old release cannot report a failure.
                    let _ = steps.run(cx, release_begun).await;
                },
            )
            .await
        };

        let ended = if way == Way::DropInUse {
            let mut running = Box::pin(work(cx.clone()));
            let mut reached = pin!(reached.recv(&cx));
            poll_fn(|task| {
                assert!(running.as_mut().poll(task).is_pending());
                reached.as_mut().poll(task)
            })
            .await
            .unwrap();
            let lost = catch_unwind(AssertUnwindSafe(|| drop(running))).unwrap_err();
            let lost = lost.downcast_ref::<&str>().unwrap();
            assert!(lost.contains("drop-time cleanup poll budget"), "{lost}");
            let polls = release.polls.load(Ordering::SeqCst);
            format!("panic in the drop after {polls} polls")
        } else {
            let mut caller = cx.spawn(work).unwrap();
            reached.recv(&cx).await.unwrap();
            caller.abort_with_reason(CancelReason::user("the caller stops"));
            // The caller is told that all went well.
            caller.join(&cx).await.unwrap().unwrap();
            "use ok".to_owned()
        };
        format!("{ended}, {}", release.account())
    }

    fn runtime(workers: usize) -> Runtime {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
            .build()
            .unwrap()
    }

    #[test]
    fn e2e_rt15_bracket_in_releases_once_on_every_path() {
        let started = Instant::now();
        if std::env::var_os(CHILD_RUN).is_none() {
            let name = "rt15_bracket_in_e2e::e2e_rt15_bracket_in_releases_once_on_every_path";
            Owned::start(name, CHILD_RUN, "1").succeeds(&RT_15, started);
            return;
        }
        let folder = tempfile::tempdir().unwrap();
        let mut wrong = Vec::new();
        for workers in WORKERS {
            let runtime = runtime(workers);
            for (way, step, ended) in [
                (Way::Success, "success", "use ok"),
                (Way::Error, "error of the use", "use failed"),
                (Way::Panic, "panic of the use", "use panicked"),
                (
                    Way::CancelInUse,
                    "cancel during the use",
                    "use cancelled, the caller stops",
                ),
                (
                    Way::CancelInRelease,
                    "cancel during the release",
                    "use ok, the caller stops",
                ),
                (Way::DropInUse, "drop during the use", "dropped"),
            ] {
                let began = Instant::now();
                let release = Release::new(way, folder.path().join(step), WAIT);
                let steps = release.clone();
                let observed =
                    runtime.block_on(runtime.handle().spawn(async move {
                        through_bracket_in(Cx::current().unwrap(), steps).await
                    }));
                let expected = format!("{ended}, release removed, file gone");
                RT_15.row(step, workers, &expected, &observed, began);
                let polls = release.polls.load(Ordering::SeqCst);
                println!("{step}, {workers} workers: {polls} polls of the release");
                if observed != expected || polls > MASKED {
                    wrong.push(format!(
                        "{step}, {workers} workers: {observed}, {polls} polls"
                    ));
                }
            }
            let report = runtime.shutdown_drained(Duration::from_secs(5));
            assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        let left: Vec<_> = std::fs::read_dir(folder.path()).unwrap().collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn e2e_rt15_control_the_old_bracket_loses_the_same_release() {
        let started = Instant::now();
        if std::env::var_os(CHILD_RUN).is_none() {
            let name =
                "rt15_bracket_in_e2e::e2e_rt15_control_the_old_bracket_loses_the_same_release";
            Owned::start(name, CHILD_RUN, "1").succeeds(&RT_15, started);
            return;
        }
        let folder = tempfile::tempdir().unwrap();
        let mut wrong = Vec::new();
        for workers in WORKERS {
            let runtime = runtime(workers);
            for (way, step, wait, expected) in [
                (
                    Way::CancelInRelease,
                    "control: cancel during the old release",
                    WAIT,
                    "use ok, release stopped, file left",
                ),
                (
                    Way::DropInUse,
                    "control: drop during the old use",
                    NOT_IN_A_DROP,
                    "panic in the drop after 10000 polls, release never ended, file left",
                ),
            ] {
                let began = Instant::now();
                let file = folder.path().join(format!("{way:?} {workers}"));
                let release = Release::new(way, file, wait);
                let observed =
                    runtime.block_on(runtime.handle().spawn(async move {
                        through_bracket(Cx::current().unwrap(), release).await
                    }));
                RT_15.row(step, workers, expected, &observed, began);
                if observed != expected {
                    wrong.push(format!("{step}, {workers} workers: {observed}"));
                }
            }
            let report = runtime.shutdown_drained(Duration::from_secs(5));
            assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}

/// E2E-RT-13. The code of a user may touch the object that calls it: a waker that
/// is cloned, woken or dropped, an observer, the destructor of a payload, a clock.
/// An object that still holds its own lock then waits for itself, and the user sees
/// a hang without a message. So no such code may run under a counted lock at all,
/// whether it touches the object or not.
// Each case drives its futures on one thread, so none of them has to be `Send`.
#[allow(clippy::future_not_send)]
mod rt13_callbacks_e2e {
    use super::{CHILD_RUN, Owned, Scenario};
    use asupersync::Cx;
    use asupersync::channel::{broadcast, mpsc, oneshot, watch};
    use asupersync::cx::{ChildRegionSpec, fiber};
    use asupersync::io::{AsyncRead, ReadBuf};
    use asupersync::net::{TcpListener, TcpStream, UdpSocket};
    use asupersync::observability::{MetricsProvider, OutcomeKind};
    use asupersync::record::ObligationKind;
    use asupersync::runtime::{Runtime, RuntimeBuilder, yield_now};
    use asupersync::security::AuthenticatedSymbol;
    use asupersync::security::tag::AuthenticationTag;
    use asupersync::service::{Buffer, BufferError, Service, Steer};
    use asupersync::stream::{Stream, StreamExt, iter, merge, partition};
    use asupersync::sync::{
        Barrier, GenericPool, Notify, OnceCell, Pool, PoolConfig, RwLock, Semaphore, held_locks,
    };
    use asupersync::time::{TimeSource, TimerDriver, TimerDriverHandle, sleep};
    use asupersync::transport::sink::ChannelSink;
    use asupersync::transport::{self, SymbolSink, SymbolStream};
    use asupersync::types::symbol::{ObjectId, Symbol, SymbolId, SymbolKind};
    use asupersync::types::{CancelKind, RegionId, TaskId, Time};
    use std::any::Any;
    use std::cell::Cell;
    use std::collections::BTreeSet;
    use std::convert::Infallible;
    use std::future::{Future, Ready, pending, poll_fn, ready};
    use std::io::Write;
    use std::mem::ManuallyDrop;
    use std::path::Path;
    use std::pin::{Pin, pin};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock, Weak};
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Wake, Waker};
    use std::time::{Duration, Instant};

    const RT_13: Scenario = Scenario {
        id: "E2E-RT-13",
        bead: "asupersync-bi2462.281",
    };
    const CASE_LIMIT: Duration = Duration::from_secs(10);
    const WAKE_LIMIT: Duration = Duration::from_secs(5);
    /// One message may wake its waiter twice, but not again and again.
    const MAX_WAKES: usize = 2;
    const LOCAL: &str = "127.0.0.1:0";

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Callback {
        WakerClone,
        WakerWake,
        WakerDrop,
        PayloadDrop,
        Observer,
        /// A reading of the clock that the user gave to the timers.
        Clock,
        /// The waker of `block_on`, which can own the last handle of its runtime.
        RootWaker,
    }

    use Callback::{Clock, Observer, PayloadDrop, RootWaker, WakerClone, WakerDrop, WakerWake};

    thread_local! {
        static INSIDE: Cell<bool> = const { Cell::new(false) };
    }

    type Touch = Box<dyn Fn() + Send + Sync>;

    /// Counts the callbacks of one case, and touches the object from one kind of them.
    struct Trap {
        armed: Callback,
        touch: OnceLock<Touch>,
        touched: AtomicUsize,
        wakes: AtomicUsize,
        /// The wakes among them that `touch` itself caused.
        echoes: AtomicUsize,
        seen: Mutex<BTreeSet<&'static str>>,
        /// The observer's hooks that have not returned yet.
        inside: Mutex<Vec<&'static str>>,
        /// The callbacks that ran while their thread held a counted lock.
        under_a_lock: Mutex<BTreeSet<String>>,
    }

    impl Trap {
        fn run(&self, callback: Callback) {
            if let Some(locks @ 1..) = held_locks() {
                let report = format!("{callback:?} under {locks}");
                self.under_a_lock.lock().unwrap().insert(report);
            }
            if callback == WakerWake {
                self.wakes.fetch_add(1, Ordering::AcqRel);
                if INSIDE.get() {
                    self.echoes.fetch_add(1, Ordering::AcqRel);
                }
            }
            let Some(touch) = self.touch.get() else {
                return;
            };
            if callback != self.armed || INSIDE.replace(true) {
                return;
            }
            touch();
            INSIDE.set(false);
            self.touched.fetch_add(1, Ordering::AcqRel);
        }

        fn wakes(&self) -> usize {
            self.wakes.load(Ordering::Acquire)
        }
    }

    /// The trap of every waker. The data pointer of a waker is its index here.
    static TRAPS: Mutex<Vec<Arc<Trap>>> = Mutex::new(Vec::new());
    static TABLE: RawWakerVTable =
        RawWakerVTable::new(clone_waker, wake_waker, wake_by_ref, drop_waker);

    fn run_trap(waker: *const (), callback: Callback) {
        let trap = Arc::clone(&TRAPS.lock().unwrap()[waker.addr()]);
        trap.run(callback);
    }

    fn clone_waker(waker: *const ()) -> RawWaker {
        run_trap(waker, WakerClone);
        RawWaker::new(waker, &TABLE)
    }

    fn wake_waker(waker: *const ()) {
        run_trap(waker, WakerWake);
        run_trap(waker, WakerDrop);
    }

    fn wake_by_ref(waker: *const ()) {
        run_trap(waker, WakerWake);
    }

    fn drop_waker(waker: *const ()) {
        run_trap(waker, WakerDrop);
    }

    /// A waker of its own, which no other one equals. It is never dropped here, so
    /// that every drop the trap sees is one that the runtime did.
    #[allow(unsafe_code)]
    fn waker(trap: &Arc<Trap>) -> ManuallyDrop<Waker> {
        let mut traps = TRAPS.lock().unwrap();
        let index = traps.len();
        traps.push(Arc::clone(trap));
        drop(traps);
        let raw = RawWaker::new(std::ptr::without_provenance(index), &TABLE);
        // SAFETY: the data pointer is an index that no callback dereferences. The
        // list that it points into only grows, and a mutex guards it, so every
        // callback may run on any thread and after every drop.
        ManuallyDrop::new(unsafe { Waker::from_raw(raw) })
    }

    #[derive(Clone)]
    struct Payload(Arc<Trap>);

    impl Drop for Payload {
        fn drop(&mut self) {
            self.0.run(PayloadDrop);
        }
    }

    struct Ground {
        runtime: Runtime,
        cx: Cx,
        trap: Arc<Trap>,
    }

    impl Ground {
        fn payload(&self) -> Payload {
            Payload(Arc::clone(&self.trap))
        }

        fn touches(&self, touch: impl Fn() + Send + Sync + 'static) {
            touches(&self.trap, &self.cx, touch);
        }

        /// Touches the runtime: its state, and a few times its spawn path.
        fn touches_the_runtime(&self) {
            let runtime = self.runtime.clone();
            let spawned = AtomicUsize::new(0);
            self.touches(move || {
                let _ = runtime.is_quiescent();
                if spawned.fetch_add(1, Ordering::AcqRel) < 8 {
                    drop(runtime.handle().try_spawn(async {}));
                }
            });
        }

        /// Touches the I/O driver: arms a second socket of the same runtime again.
        async fn touches_the_io_driver(&self) {
            let socket = Mutex::new(UdpSocket::bind(LOCAL).await.unwrap());
            let arm = move || {
                let mut socket = socket.lock().unwrap();
                let received =
                    socket.poll_recv_from(&Context::from_waker(Waker::noop()), &mut [0; 1]);
                received.is_pending()
            };
            assert!(arm(), "the second socket has to wait");
            self.touches(move || {
                let _ = arm();
            });
        }
    }

    /// What the armed callback does. It asks the context as well, because that holds
    /// a waker of each waiter, and it runs with that context as the current one.
    fn touches(trap: &Trap, cx: &Cx, touch: impl Fn() + Send + Sync + 'static) {
        let cx = cx.clone();
        let armed = trap.touch.set(Box::new(move || {
            let _current = Cx::set_current(Some(cx.clone()));
            let _ = cx.is_cancel_requested();
            let _ = cx.checkpoint();
            touch();
        }));
        assert!(armed.is_ok(), "a case arms its trap once");
    }

    /// Parks `future`, and drops it while it waits.
    fn abandoned<F: Future>(ground: &Ground, future: F) {
        let first = waker(&ground.trap);
        let mut future = pin!(future);
        let polled = future.as_mut().poll(&mut Context::from_waker(&first));
        assert!(polled.is_pending(), "ready before its time");
    }

    /// Parks `future` with one waker and then with another, lets `complete` end the
    /// wait, and polls again only after a wake.
    async fn completed<F: Future>(
        ground: &Ground,
        future: F,
        complete: impl FnOnce(),
    ) -> F::Output {
        let trap = &ground.trap;
        let (first, second) = (waker(trap), waker(trap));
        let mut future = pin!(future);
        let mut seen = trap.wakes();
        for waker in [&first, &second] {
            let polled = future.as_mut().poll(&mut Context::from_waker(waker));
            assert!(polled.is_pending(), "ready before its time");
        }
        // A wake that comes during a poll asks for another one.
        while trap.wakes() > seen {
            seen = trap.wakes();
            let polled = future.as_mut().poll(&mut Context::from_waker(&second));
            assert!(polled.is_pending(), "ready before its time");
        }
        let (before, echoes) = (trap.wakes(), trap.echoes.load(Ordering::Acquire));
        complete();
        let end = Instant::now() + WAKE_LIMIT;
        let output = loop {
            let wakes = trap.wakes();
            if wakes > seen {
                seen = wakes;
                let polled = future.as_mut().poll(&mut Context::from_waker(&second));
                if let Poll::Ready(output) = polled {
                    break output;
                }
            }
            assert!(Instant::now() < end, "{} wakes, not ready", wakes - before);
            sleep(ground.cx.now(), Duration::from_millis(1)).await;
        };
        let echoes = trap.echoes.load(Ordering::Acquire) - echoes;
        let wakes = trap.wakes() - before - echoes;
        assert!(wakes <= MAX_WAKES, "{wakes} wakes for one message");
        output
    }

    /// What a case hands out to be dropped after its runtime.
    type Survivor = Option<Box<dyn Any>>;

    async fn mpsc_receive(ground: Ground) -> Survivor {
        let (sender, mut receiver) = mpsc::channel::<u32>(1);
        let sender = Arc::new(sender);
        let object = Arc::clone(&sender);
        ground.touches(move || {
            let _ = object.telemetry_snapshot(0);
        });
        abandoned(&ground, receiver.recv(&ground.cx));
        let received = completed(&ground, receiver.recv(&ground.cx), || {
            sender.try_send(7).unwrap();
        });
        assert_eq!(received.await.unwrap(), 7);
        None
    }

    async fn mpsc_reserve(ground: Ground) -> Survivor {
        let (sender, mut receiver) = mpsc::channel::<u32>(1);
        let sender = Arc::new(sender);
        let object = Arc::clone(&sender);
        ground.touches(move || {
            let _ = object.telemetry_snapshot(0);
        });
        sender.try_send(1).unwrap();
        abandoned(&ground, sender.reserve(&ground.cx));
        let permit = completed(&ground, sender.reserve(&ground.cx), || {
            assert_eq!(receiver.try_recv().unwrap(), 1);
        });
        permit.await.unwrap().abort();
        None
    }

    /// The abort of a task wakes its waiter from the cancellation path.
    async fn mpsc_cancelled(ground: Ground) -> Survivor {
        let (sender, mut receiver) = mpsc::channel::<u32>(1);
        let trap = Arc::clone(&ground.trap);
        let parked = Arc::new(AtomicBool::new(false));
        let is_parked = Arc::clone(&parked);
        let mut waiter = ground
            .cx
            .spawn(move |cx| async move {
                touches(&trap, &cx, move || {
                    let _ = sender.telemetry_snapshot(0);
                });
                let hostile = waker(&trap);
                let mut receive = pin!(receiver.recv(&cx));
                let polled = receive.as_mut().poll(&mut Context::from_waker(&hostile));
                assert!(polled.is_pending(), "ready before its time");
                is_parked.store(true, Ordering::Release);
                poll_fn(|task| {
                    if trap.wakes() > 0 {
                        return Poll::Ready(());
                    }
                    task.waker().wake_by_ref();
                    Poll::Pending
                })
                .await;
                receive.await.is_err()
            })
            .unwrap();
        while !parked.load(Ordering::Acquire) {
            yield_now().await;
        }
        waiter.abort();
        assert!(
            waiter.join(&ground.cx).await.unwrap(),
            "a cancelled receive"
        );
        None
    }

    async fn oneshot_receive(ground: Ground) -> Survivor {
        let (sender, mut receiver) = oneshot::channel::<u32>();
        // `send` consumes the sender, so nothing is left to touch in the wake.
        let sender = Arc::new(Mutex::new(Some(sender)));
        let object = Arc::clone(&sender);
        ground.touches(move || {
            if let Some(sender) = &*object.lock().unwrap() {
                let _ = sender.telemetry_snapshot(0);
            }
        });
        abandoned(&ground, receiver.recv(&ground.cx));
        let received = completed(&ground, receiver.recv(&ground.cx), || {
            let sender = sender.lock().unwrap().take().unwrap();
            sender.send(&ground.cx, 7).unwrap();
        });
        assert_eq!(received.await.unwrap(), 7);
        None
    }

    async fn broadcast_receive(ground: Ground) -> Survivor {
        let (sender, mut receiver) = broadcast::channel::<u32>(2);
        let sender = Arc::new(sender);
        let object = Arc::clone(&sender);
        ground.touches(move || {
            let _ = object.telemetry_snapshot(0);
        });
        abandoned(&ground, receiver.recv(&ground.cx));
        let received = completed(&ground, receiver.recv(&ground.cx), || {
            assert_eq!(sender.send(&ground.cx, 7).unwrap(), 1);
        });
        assert_eq!(received.await.unwrap(), 7);
        None
    }

    async fn watch_change(ground: Ground) -> Survivor {
        let (sender, mut receiver) = watch::channel::<u32>(0);
        let sender = Arc::new(sender);
        let object = Arc::clone(&sender);
        ground.touches(move || {
            let _ = object.telemetry_snapshot(0);
            let _ = *object.borrow();
        });
        abandoned(&ground, receiver.changed(&ground.cx));
        let changed = completed(&ground, receiver.changed(&ground.cx), || {
            sender.send(7).unwrap();
        });
        changed.await.unwrap();
        assert_eq!(*receiver.borrow(), 7);
        None
    }

    async fn mutex_lock(ground: Ground) -> Survivor {
        let mutex = Arc::new(asupersync::sync::Mutex::new(0_u32));
        let object = Arc::clone(&mutex);
        ground.touches(move || {
            let _ = object.waiters();
        });
        let held = mutex.try_lock().unwrap();
        abandoned(&ground, mutex.lock(&ground.cx));
        let locked = completed(&ground, mutex.lock(&ground.cx), || drop(held));
        drop(locked.await.unwrap());
        None
    }

    async fn rwlock_read(ground: Ground) -> Survivor {
        let lock = Arc::new(RwLock::new(0_u32));
        let object = Arc::clone(&lock);
        ground.touches(move || drop(object.try_read()));
        let held = lock.try_write().unwrap();
        abandoned(&ground, lock.read(&ground.cx));
        let locked = completed(&ground, lock.read(&ground.cx), || drop(held));
        drop(locked.await.unwrap());
        None
    }

    async fn rwlock_write(ground: Ground) -> Survivor {
        let lock = Arc::new(RwLock::new(0_u32));
        let object = Arc::clone(&lock);
        ground.touches(move || drop(object.try_read()));
        let held = lock.try_read().unwrap();
        abandoned(&ground, lock.write(&ground.cx));
        let locked = completed(&ground, lock.write(&ground.cx), || drop(held));
        drop(locked.await.unwrap());
        None
    }

    async fn semaphore_acquire(ground: Ground) -> Survivor {
        let semaphore = Arc::new(Semaphore::new(1));
        let object = Arc::clone(&semaphore);
        ground.touches(move || {
            let _ = object.telemetry_snapshot(0);
        });
        let held = semaphore.try_acquire(1).unwrap();
        abandoned(&ground, semaphore.acquire(&ground.cx, 1));
        let acquired = completed(&ground, semaphore.acquire(&ground.cx, 1), || drop(held));
        drop(acquired.await.unwrap());
        None
    }

    async fn notify_wait(ground: Ground) -> Survivor {
        let notify = Arc::new(Notify::new());
        let object = Arc::clone(&notify);
        ground.touches(move || {
            let waiter = pin!(object.notified());
            let _ = waiter.poll(&mut Context::from_waker(Waker::noop()));
        });
        abandoned(&ground, notify.notified());
        let notified = completed(&ground, notify.notified(), || {
            notify.notify_one();
        });
        notified.await;
        None
    }

    async fn barrier_wait(ground: Ground) -> Survivor {
        let barrier = Arc::new(Barrier::new(2));
        let object = Arc::clone(&barrier);
        ground.touches(move || {
            let _ = object.telemetry_snapshot(0);
        });
        abandoned(&ground, barrier.wait(&ground.cx));
        let passed = completed(&ground, barrier.wait(&ground.cx), || {
            let last = pin!(barrier.wait(&ground.cx));
            let polled = last.poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_ready(), "the last one does not wait");
        });
        passed.await.unwrap();
        None
    }

    async fn once_cell_wait(ground: Ground) -> Survivor {
        let cell = Arc::new(OnceCell::<u32>::new());
        let object = Arc::clone(&cell);
        ground.touches(move || {
            let _ = object.telemetry_snapshot(0);
        });
        abandoned(&ground, cell.wait(&ground.cx));
        let waited = completed(&ground, cell.wait(&ground.cx), || cell.set(7).unwrap());
        waited.await.unwrap();
        None
    }

    async fn timer(ground: Ground) -> Survivor {
        let driver = ground.cx.timer_driver().expect("a runtime has timers");
        ground.touches(move || {
            let later = driver.now().saturating_add_nanos(60_000_000_000);
            let timer = driver.register(later, Waker::noop().clone());
            let _ = driver.cancel(&timer);
        });
        let cx = &ground.cx;
        abandoned(&ground, sleep(cx.now(), Duration::from_mins(1)));
        completed(&ground, sleep(cx.now(), Duration::from_millis(200)), || ()).await;
        None
    }

    /// A clock that looks at the timers whenever they ask it for the time.
    struct Looking {
        trap: Arc<Trap>,
        start: Instant,
    }

    impl std::fmt::Debug for Looking {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Looking")
        }
    }

    impl TimeSource for Looking {
        fn now(&self) -> Time {
            self.trap.run(Clock);
            Time::from_nanos(u64::try_from(self.start.elapsed().as_nanos()).unwrap())
        }
    }

    async fn timer_clock(ground: Ground) -> Survivor {
        let driver = ground.cx.timer_driver().expect("a runtime has timers");
        // It touches only the timers. What else a runtime does while it reads its
        // clock is no part of this case.
        let armed = ground.trap.touch.set(Box::new(move || {
            let _ = driver.next_deadline();
            let _ = driver.pending_count();
        }));
        assert!(armed.is_ok(), "a case arms its trap once");
        let cx = &ground.cx;
        abandoned(&ground, sleep(cx.now(), Duration::from_mins(1)));
        completed(&ground, sleep(cx.now(), Duration::from_millis(200)), || ()).await;
        None
    }

    async fn poll_read(stream: &mut TcpStream) -> usize {
        let mut byte = [0_u8; 1];
        poll_fn(|task| {
            let mut buffer = ReadBuf::new(&mut byte);
            let polled = Pin::new(&mut *stream).poll_read(task, &mut buffer);
            polled.map(|read| read.map(|()| buffer.filled().len()).unwrap())
        })
        .await
    }

    async fn tcp_pair() -> (TcpStream, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind(LOCAL).unwrap();
        let address = listener.local_addr().unwrap();
        let stream = TcpStream::connect(address).await.unwrap();
        (stream, listener.accept().unwrap().0)
    }

    async fn tcp_read(ground: Ground) -> Survivor {
        ground.touches_the_io_driver().await;
        let (mut stream, mut peer) = tcp_pair().await;
        let read = completed(&ground, poll_read(&mut stream), || {
            peer.write_all(b"x").unwrap();
        });
        assert_eq!(read.await, 1);
        abandoned(&ground, poll_read(&mut stream));
        drop(stream);
        None
    }

    async fn tcp_accept(ground: Ground) -> Survivor {
        ground.touches_the_io_driver().await;
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut peer = None;
        let accepted = completed(&ground, poll_fn(|task| listener.poll_accept(task)), || {
            peer = Some(std::net::TcpStream::connect(address).unwrap());
        });
        drop(accepted.await.unwrap());
        abandoned(&ground, poll_fn(|task| listener.poll_accept(task)));
        drop(listener);
        None
    }

    async fn udp_receive(ground: Ground) -> Survivor {
        ground.touches_the_io_driver().await;
        let mut socket = UdpSocket::bind(LOCAL).await.unwrap();
        let address = socket.local_addr().unwrap();
        let peer = std::net::UdpSocket::bind(LOCAL).unwrap();
        let mut byte = [0_u8; 1];
        let receive = poll_fn(|task| socket.poll_recv_from(task, &mut byte));
        let received = completed(&ground, receive, || {
            peer.send_to(b"x", address).unwrap();
        });
        assert_eq!(received.await.unwrap().0, 1);
        let receive = poll_fn(|task| socket.poll_recv_from(task, &mut byte));
        abandoned(&ground, receive);
        drop(socket);
        None
    }

    #[cfg(target_os = "linux")]
    async fn unix_accept(ground: Ground) -> Survivor {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixStream};

        let name = format!("asupersync-rt13-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(&name).unwrap();
        let listener = asupersync::net::UnixListener::bind_abstract(name.as_bytes()).await;
        let listener = Arc::new(listener.unwrap());
        let object = Arc::clone(&listener);
        ground.touches(move || {
            let _ = object.poll_accept(&mut Context::from_waker(Waker::noop()));
        });
        abandoned(&ground, listener.accept());
        // The callback accepts as well, so one connection would not be enough.
        let mut peers = Vec::new();
        let accepted = completed(&ground, listener.accept(), || {
            peers.extend((0..8).map(|_| UnixStream::connect_addr(&address).unwrap()));
        });
        drop(accepted.await.unwrap());
        None
    }

    #[cfg(target_os = "linux")]
    async fn descriptor_readable(ground: Ground) -> Survivor {
        let socket = std::net::UdpSocket::bind(LOCAL).unwrap();
        socket.set_nonblocking(true).unwrap();
        let address = socket.local_addr().unwrap();
        let descriptor = Arc::new(asupersync::io::unix::AsyncFd::new(socket).unwrap());
        let object = Arc::clone(&descriptor);
        ground.touches(move || {
            let _ = object.poll_read_ready(&mut Context::from_waker(Waker::noop()));
        });
        abandoned(&ground, descriptor.readable());
        let readable = completed(&ground, descriptor.readable(), || {
            let peer = std::net::UdpSocket::bind(LOCAL).unwrap();
            peer.send_to(b"x", address).unwrap();
        });
        let _ = readable.await.unwrap();
        None
    }

    async fn pool_acquire(ground: Ground) -> Survivor {
        let create = || async { Ok::<_, std::io::Error>(7_u32) };
        let pool = Arc::new(GenericPool::new(create, PoolConfig::with_max_size(1)));
        let object = Arc::clone(&pool);
        ground.touches(move || {
            let _ = object.stats();
        });
        let held = pool.acquire(&ground.cx).await.unwrap();
        abandoned(&ground, pool.acquire(&ground.cx));
        let acquired = completed(&ground, pool.acquire(&ground.cx), || held.return_to_pool());
        acquired.await.unwrap().return_to_pool();
        None
    }

    async fn task_join(ground: Ground) -> Survivor {
        ground.touches_the_runtime();
        let open = Arc::new(AtomicBool::new(false));
        let is_open = Arc::clone(&open);
        let mut task = ground
            .cx
            .spawn(move |_cx| async move {
                while !is_open.load(Ordering::Acquire) {
                    yield_now().await;
                }
                7
            })
            .unwrap();
        abandoned(&ground, poll_fn(|waiter| task.poll_join(waiter)));
        let joined = completed(&ground, poll_fn(|waiter| task.poll_join(waiter)), || {
            open.store(true, Ordering::Release);
        });
        assert_eq!(joined.await.unwrap(), 7);
        None
    }

    /// A wait that goes on until someone opens it, as a future and as a stream. It
    /// keeps the waker of its last poll, which most combinators make themselves.
    #[derive(Clone, Default)]
    struct Gate(Arc<GateState>);

    #[derive(Default)]
    struct GateState {
        open: AtomicBool,
        waker: Mutex<Option<Waker>>,
    }

    impl Gate {
        fn wake(&self) {
            let waker = self.0.waker.lock().unwrap().clone();
            if let Some(waker) = waker {
                waker.wake();
            }
        }

        fn open(&self) {
            self.0.open.store(true, Ordering::Release);
            self.wake();
        }
    }

    impl Future for Gate {
        type Output = u32;

        fn poll(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<u32> {
            if self.0.open.load(Ordering::Acquire) {
                let finished = self.0.waker.lock().unwrap().take();
                drop(finished);
                return Poll::Ready(7);
            }
            let waker = task.waker().clone();
            let displaced = self.0.waker.lock().unwrap().replace(waker);
            drop(displaced);
            Poll::Pending
        }
    }

    impl Stream for Gate {
        type Item = u32;

        fn poll_next(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<Option<u32>> {
            Future::poll(self, task).map(Some)
        }
    }

    async fn fiber_scope(ground: Ground) -> Survivor {
        let gate = Gate::default();
        let object = gate.clone();
        ground.touches(move || object.wake());
        let scope = || {
            let gate = gate.clone();
            fiber::scope(|fibers| async move { fibers.spawn(gate).await.unwrap() })
        };
        abandoned(&ground, scope());
        let ended = completed(&ground, scope(), || gate.open());
        assert_eq!(ended.await, 7);
        None
    }

    async fn merged_streams(ground: Ground) -> Survivor {
        let gate = Gate::default();
        let object = gate.clone();
        ground.touches(move || object.wake());
        let mut merged = merge([gate.clone()]);
        abandoned(
            &ground,
            poll_fn(|task| Pin::new(&mut merged).poll_next(task)),
        );
        let next = poll_fn(|task| Pin::new(&mut merged).poll_next(task));
        let next = completed(&ground, next, || gate.open());
        assert_eq!(next.await, Some(7));
        None
    }

    async fn buffered_futures(ground: Ground) -> Survivor {
        let gate = Gate::default();
        let object = gate.clone();
        ground.touches(move || object.wake());
        let mut buffered = iter([gate.clone()]).buffered(1);
        abandoned(
            &ground,
            poll_fn(|task| Pin::new(&mut buffered).poll_next(task)),
        );
        let next = poll_fn(|task| Pin::new(&mut buffered).poll_next(task));
        let next = completed(&ground, next, || gate.open());
        assert_eq!(next.await, Some(7));
        None
    }

    /// The source is polled with the waker of the caller itself, and clones it.
    async fn partition_half(ground: Ground) -> Survivor {
        let gate = Gate::default();
        let (mut matched, other) = partition(gate.clone(), |_: &u32| true, 4);
        ground.touches(move || {
            let _ = other.buffered_len();
        });
        abandoned(
            &ground,
            poll_fn(|task| Pin::new(&mut matched).poll_next(task)),
        );
        let next = poll_fn(|task| Pin::new(&mut matched).poll_next(task));
        let next = completed(&ground, next, || gate.open());
        assert_eq!(next.await, Some(7));
        None
    }

    /// A service that is ready once its door is open.
    #[derive(Clone, Default)]
    struct Door(Arc<AtomicBool>);

    impl Service<u32> for Door {
        type Response = u32;
        type Error = Infallible;
        type Future = Ready<Result<u32, Infallible>>;

        fn poll_ready(&mut self, _task: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            if self.0.load(Ordering::Acquire) {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }

        fn call(&mut self, request: u32) -> Self::Future {
            ready(Ok(request))
        }
    }

    async fn steered_request(ground: Ground) -> Survivor {
        let door = Door::default();
        let mut steer = Steer::new(vec![door.clone()], |_: &u32| 0);
        // Keeps its requests: one that is given up wakes every waiter, and so the one
        // that is just handing its waker over.
        let object = Mutex::new((steer.clone(), Vec::new()));
        ground.touches(move || {
            let (steer, kept) = &mut *object.lock().unwrap();
            kept.push(steer.call(1));
        });
        abandoned(&ground, steer.call(1));
        let answered = completed(&ground, steer.call(7), || {
            door.0.store(true, Ordering::Release);
            // A request that is given up makes the others look again.
            drop(steer.call(1));
        });
        assert_eq!(answered.await.unwrap(), 7);
        None
    }

    fn reserve(
        buffer: &mut Buffer<Door>,
        task: &mut Context<'_>,
    ) -> Poll<Result<(), BufferError<Infallible>>> {
        Service::<u32>::poll_ready(buffer, task)
    }

    /// A buffer whose only slot is reserved, and the handle that reserved it.
    fn full_buffer() -> (Buffer<Door>, Buffer<Door>) {
        let mut holder = Buffer::new(Door::default(), 1);
        let reserved = reserve(&mut holder, &mut Context::from_waker(Waker::noop()));
        assert!(reserved.is_ready(), "the slot was free");
        (holder.clone(), holder)
    }

    async fn buffer_capacity(ground: Ground) -> Survivor {
        let (mut waiting, holder) = full_buffer();
        let object = waiting.clone();
        ground.touches(move || {
            let _ = object.is_full();
        });
        let mut gone = waiting.clone();
        abandoned(&ground, poll_fn(|task| reserve(&mut gone, task)));
        drop(gone);
        let reserved = poll_fn(|task| reserve(&mut waiting, task));
        let reserved = completed(&ground, reserved, || drop(holder));
        reserved.await.unwrap();
        None
    }

    /// The buffer closes while a waiter hands its waker over. The waiter learns it.
    async fn buffer_closes(ground: Ground) -> Survivor {
        let (mut waiting, _holder) = full_buffer();
        let object = waiting.clone();
        ground.touches(move || object.close());
        let first = waker(&ground.trap);
        let reserved = reserve(&mut waiting, &mut Context::from_waker(&first));
        assert!(
            matches!(reserved, Poll::Ready(Err(BufferError::Closed))),
            "waits for a slot of a closed buffer: {reserved:?}"
        );
        None
    }

    fn send_symbol(sink: &Mutex<ChannelSink>) {
        let id = SymbolId::new(ObjectId::new(0, 1), 0, 0);
        let symbol = Symbol::new(id, vec![7], SymbolKind::Source);
        let symbol = AuthenticatedSymbol::from_parts(symbol, AuthenticationTag::zero());
        let mut sink = sink.lock().unwrap();
        let mut task = Context::from_waker(Waker::noop());
        let sent = Pin::new(&mut *sink).poll_send(&mut task, symbol);
        assert!(matches!(sent, Poll::Ready(Ok(()))), "there is room");
    }

    /// Only a call of the sender takes the lock of the waiting receiver, so here the
    /// callback is what sends.
    async fn transport_receive(ground: Ground) -> Survivor {
        let (sink, mut stream) = transport::channel(8);
        let sink = Mutex::new(sink);
        ground.touches(move || send_symbol(&sink));
        let (first, second) = (waker(&ground.trap), waker(&ground.trap));
        let received = [&first, &second, &second].into_iter().any(|waker| {
            let polled = Pin::new(&mut stream).poll_next(&mut Context::from_waker(waker));
            matches!(polled, Poll::Ready(Some(Ok(_))))
        });
        assert!(received, "the callback sent a symbol");
        None
    }

    async fn mpsc_payload(ground: Ground) -> Survivor {
        let (sender, receiver) = mpsc::channel::<Payload>(2);
        let sender = Arc::new(sender);
        let object = Arc::clone(&sender);
        ground.touches(move || {
            let _ = object.telemetry_snapshot(0);
        });
        assert!(sender.try_send(ground.payload()).is_ok());
        assert!(sender.try_send(ground.payload()).is_ok());
        drop(receiver);
        None
    }

    async fn broadcast_payload(ground: Ground) -> Survivor {
        let (sender, mut receiver) = broadcast::channel::<Payload>(1);
        let sender = Arc::new(sender);
        let object = Arc::clone(&sender);
        ground.touches(move || {
            let _ = object.telemetry_snapshot(0);
        });
        // The second message pushes the first one out.
        for _ in 0..2 {
            assert!(sender.send(&ground.cx, ground.payload()).is_ok());
        }
        assert!(receiver.recv(&ground.cx).await.is_err(), "one was missed");
        drop(receiver.recv(&ground.cx).await);
        None
    }

    async fn watch_payload(ground: Ground) -> Survivor {
        let (sender, receiver) = watch::channel(ground.payload());
        let sender = Arc::new(sender);
        let object = Arc::clone(&sender);
        ground.touches(move || {
            let _ = object.telemetry_snapshot(0);
            drop(object.borrow());
        });
        assert!(sender.send(ground.payload()).is_ok());
        let payload = ground.payload();
        assert!(sender.send_modify(|value| *value = payload).is_ok());
        drop(receiver);
        None
    }

    async fn pool_payload(ground: Ground) -> Survivor {
        let trap = Arc::clone(&ground.trap);
        let create = move || {
            let payload = Payload(Arc::clone(&trap));
            async move { Ok::<_, std::io::Error>(payload) }
        };
        let pool = Arc::new(GenericPool::new(create, PoolConfig::with_max_size(1)));
        let object = Arc::clone(&pool);
        ground.touches(move || {
            let _ = object.stats();
        });
        pool.acquire(&ground.cx).await.unwrap().discard();
        assert_eq!(ground.trap.touched.load(Ordering::Acquire), 1, "discard");
        pool.acquire(&ground.cx).await.unwrap().return_to_pool();
        assert_eq!(pool.stats().idle, 1);
        pool.close().await;
        assert_eq!(ground.trap.touched.load(Ordering::Acquire), 2, "close");
        None
    }

    /// A task's result that nobody takes, and a value that an aborted task owns.
    async fn task_payload(ground: Ground) -> Survivor {
        ground.touches_the_runtime();
        let payload = ground.payload();
        let unread = ground.cx.spawn(move |_cx| async move { payload });
        drop(unread.unwrap());
        let payload = ground.payload();
        let mut aborted = ground
            .cx
            .spawn(move |cx| async move {
                let _payload = payload;
                while cx.checkpoint().is_ok() {
                    yield_now().await;
                }
            })
            .unwrap();
        aborted.abort();
        let _ = aborted.join(&ground.cx).await;
        None
    }

    /// A value of a task that still waits when its runtime ends.
    async fn task_payload_at_the_end(ground: Ground) -> Survivor {
        // A `RuntimeHandle` would keep the runtime alive, a context does not.
        let cx = ground.cx.clone();
        ground.touches(move || drop(cx.spawn(|_cx| async {})));
        let payload = ground.payload();
        let waits = Arc::new(AtomicBool::new(false));
        let is_waiting = Arc::clone(&waits);
        let task = ground.runtime.handle().try_spawn(async move {
            let _payload = payload;
            is_waiting.store(true, Ordering::Release);
            pending::<()>().await;
        });
        drop(task.unwrap());
        while !waits.load(Ordering::Acquire) {
            yield_now().await;
        }
        None
    }

    struct Watching(Arc<Trap>);

    impl Watching {
        fn sees(&self, event: &'static str) {
            self.0.seen.lock().unwrap().insert(event);
            self.0.inside.lock().unwrap().push(event);
            self.0.run(Observer);
            let mut inside = self.0.inside.lock().unwrap();
            let at = inside.iter().rposition(|hook| *hook == event);
            inside.remove(at.unwrap());
        }
    }

    #[rustfmt::skip]
    impl MetricsProvider for Watching {
        fn task_spawned(&self, _: RegionId, _: TaskId) { self.sees("task_spawned"); }
        fn task_completed(&self, _: TaskId, _: OutcomeKind, _: Duration) { self.sees("task_completed"); }
        fn region_created(&self, _: RegionId, _: Option<RegionId>) { self.sees("region_created"); }
        fn region_closed(&self, _: RegionId, _: Duration) { self.sees("region_closed"); }
        fn cancellation_requested(&self, _: RegionId, _: CancelKind) { self.sees("cancellation_requested"); }
        fn drain_completed(&self, _: RegionId, _: Duration) { self.sees("drain_completed"); }
        fn deadline_set(&self, _: RegionId, _: Duration) { self.sees("deadline_set"); }
        fn deadline_exceeded(&self, _: RegionId) { self.sees("deadline_exceeded"); }
        fn deadline_warning(&self, _: &str, _: &'static str, _: Duration) { self.sees("deadline_warning"); }
        fn deadline_violation(&self, _: &str, _: Duration) { self.sees("deadline_violation"); }
        fn deadline_remaining(&self, _: &str, _: Duration) { self.sees("deadline_remaining"); }
        fn checkpoint_interval(&self, _: &str, _: Duration) { self.sees("checkpoint_interval"); }
        fn task_stuck_detected(&self, _: &str) { self.sees("task_stuck_detected"); }
        fn obligation_created(&self, _: RegionId) { self.sees("obligation_created"); }
        fn obligation_discharged(&self, _: RegionId) { self.sees("obligation_discharged"); }
        fn obligation_leaked(&self, _: RegionId) { self.sees("obligation_leaked"); }
        fn scheduler_tick(&self, _: usize, _: Duration) { self.sees("scheduler_tick"); }
        fn wants_scheduler_ticks(&self) -> bool { true }
        fn record_panic(&self, _: &'static str) { self.sees("record_panic"); }
    }

    async fn metrics_observer(ground: Ground) -> Survivor {
        ground.touches_the_runtime();
        let root = &ground.cx;
        let opening = root.open_child_region(ChildRegionSpec::inherit());
        let region = opening.await.unwrap();
        let mut obliged = region
            .cx()
            .spawn(|cx| async move {
                let token = cx.try_register_obligation_checked(ObligationKind::Lease, cx.task_id());
                let _ = token.unwrap().expect("a runtime counts it").commit();
            })
            .unwrap();
        obliged.join(root).await.unwrap();
        let mut aborted = region
            .cx()
            .spawn(|cx| async move {
                while cx.checkpoint().is_ok() {
                    yield_now().await;
                }
            })
            .unwrap();
        aborted.abort();
        let _ = aborted.join(root).await;
        // A race opens a region for each of its branches, and returns after the loser has ended.
        let loser = async {
            while Cx::current().unwrap().checkpoint().is_ok() {
                yield_now().await;
            }
        };
        let branches: Vec<Pin<Box<dyn Future<Output = ()> + Send>>> =
            vec![Box::pin(async {}), Box::pin(loser)];
        region.cx().race_drained(branches).await.unwrap();
        region.close().await.unwrap();
        let seen = ground.trap.seen.lock().unwrap().clone();
        for event in ["region_created", "task_spawned", "task_completed"] {
            assert!(seen.contains(event), "the observer saw only {seen:?}");
        }
        None
    }

    /// Parks an object of the I/O driver with the waker of `block_on`, then hands it
    /// out: it is dropped after its runtime.
    async fn tcp_stream_outlives(_ground: Ground) -> Survivor {
        let (mut stream, peer) = tcp_pair().await;
        poll_fn(|task| {
            let read = pin!(poll_read(&mut stream));
            assert!(read.poll(task).is_pending(), "ready before its time");
            Poll::Ready(())
        })
        .await;
        Some(Box::new((stream, peer)))
    }

    async fn tcp_listener_outlives(_ground: Ground) -> Survivor {
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        poll_fn(|task| {
            assert!(listener.poll_accept(task).is_pending(), "ready too early");
            Poll::Ready(())
        })
        .await;
        Some(Box::new(listener))
    }

    async fn udp_socket_outlives(_ground: Ground) -> Survivor {
        let mut socket = UdpSocket::bind(LOCAL).await.unwrap();
        poll_fn(|task| {
            let received = socket.poll_recv_from(task, &mut [0; 1]);
            assert!(received.is_pending(), "ready before its time");
            Poll::Ready(())
        })
        .await;
        Some(Box::new(socket))
    }

    /// The waker of an executor that keeps its runtime.
    struct KeepsItsRuntime(Runtime);

    impl Wake for KeepsItsRuntime {
        fn wake(self: Arc<Self>) {
            let _ = self.0.is_quiescent();
        }
    }

    /// A wait that goes on somewhere else. Its first waker holds the last handle of
    /// the runtime, so the poll with another waker ends that runtime.
    struct GoesOn {
        wait: Pin<Box<dyn Future<Output = std::io::Result<()>>>>,
        keeper: Weak<KeepsItsRuntime>,
    }

    impl Drop for GoesOn {
        fn drop(&mut self) {
            assert_eq!(self.keeper.strong_count(), 1, "the wait holds its waker");
            let wait = self.wait.as_mut();
            let polled = wait.poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending(), "ready before its time");
            assert_eq!(self.keeper.strong_count(), 0, "the old waker is gone");
        }
    }

    async fn tcp_readable_goes_on(ground: Ground) -> Survivor {
        let (mut stream, peer) = tcp_pair().await;
        let mut wait = Box::pin(async move {
            let _peer = peer;
            stream.readable().await
        });
        let keeper = Arc::new(KeepsItsRuntime(ground.runtime.clone()));
        let goes_on = Arc::downgrade(&keeper);
        let waker = Waker::from(keeper);
        let polled = wait.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending(), "ready before its time");
        Some(Box::new(GoesOn {
            wait,
            keeper: goes_on,
        }))
    }

    type Run = fn(Ground) -> Pin<Box<dyn Future<Output = Survivor>>>;

    const WAKER: &[Callback] = &[WakerClone, WakerWake, WakerDrop];
    #[rustfmt::skip]
    const CASES: &[(&str, &[Callback], Run)] = &[
        ("mpsc receive", WAKER, |ground| Box::pin(mpsc_receive(ground))),
        ("mpsc reserve", WAKER, |ground| Box::pin(mpsc_reserve(ground))),
        ("mpsc cancelled", WAKER, |ground| Box::pin(mpsc_cancelled(ground))),
        ("oneshot receive", WAKER, |ground| Box::pin(oneshot_receive(ground))),
        ("broadcast receive", WAKER, |ground| Box::pin(broadcast_receive(ground))),
        ("watch change", WAKER, |ground| Box::pin(watch_change(ground))),
        ("mutex lock", WAKER, |ground| Box::pin(mutex_lock(ground))),
        ("rwlock read", WAKER, |ground| Box::pin(rwlock_read(ground))),
        ("rwlock write", WAKER, |ground| Box::pin(rwlock_write(ground))),
        ("semaphore acquire", WAKER, |ground| Box::pin(semaphore_acquire(ground))),
        ("notify wait", WAKER, |ground| Box::pin(notify_wait(ground))),
        ("barrier wait", WAKER, |ground| Box::pin(barrier_wait(ground))),
        ("once cell wait", WAKER, |ground| Box::pin(once_cell_wait(ground))),
        ("timer", WAKER, |ground| Box::pin(timer(ground))),
        ("timer under a clock of the user", &[Clock], |ground| Box::pin(timer_clock(ground))),
        ("tcp read", WAKER, |ground| Box::pin(tcp_read(ground))),
        ("tcp accept", WAKER, |ground| Box::pin(tcp_accept(ground))),
        ("udp receive", WAKER, |ground| Box::pin(udp_receive(ground))),
        #[cfg(target_os = "linux")]
        ("unix accept", WAKER, |ground| Box::pin(unix_accept(ground))),
        #[cfg(target_os = "linux")]
        ("descriptor readable", WAKER, |ground| Box::pin(descriptor_readable(ground))),
        ("pool acquire", WAKER, |ground| Box::pin(pool_acquire(ground))),
        ("task join", WAKER, |ground| Box::pin(task_join(ground))),
        ("fiber scope", WAKER, |ground| Box::pin(fiber_scope(ground))),
        ("merged streams", WAKER, |ground| Box::pin(merged_streams(ground))),
        ("buffered futures", WAKER, |ground| Box::pin(buffered_futures(ground))),
        ("partition half", WAKER, |ground| Box::pin(partition_half(ground))),
        ("steered request", WAKER, |ground| Box::pin(steered_request(ground))),
        ("buffer capacity", WAKER, |ground| Box::pin(buffer_capacity(ground))),
        ("buffer closes", &[WakerClone], |ground| Box::pin(buffer_closes(ground))),
        ("transport receive", &[WakerClone, WakerDrop], |ground| Box::pin(transport_receive(ground))),
        ("mpsc message", &[PayloadDrop], |ground| Box::pin(mpsc_payload(ground))),
        ("broadcast message", &[PayloadDrop], |ground| Box::pin(broadcast_payload(ground))),
        ("watch value", &[PayloadDrop], |ground| Box::pin(watch_payload(ground))),
        ("pool resource", &[PayloadDrop], |ground| Box::pin(pool_payload(ground))),
        ("task value", &[PayloadDrop], |ground| Box::pin(task_payload(ground))),
        ("task value at the end", &[PayloadDrop], |ground| Box::pin(task_payload_at_the_end(ground))),
        ("runtime metrics", &[Observer], |ground| Box::pin(metrics_observer(ground))),
        ("tcp stream after its runtime", &[RootWaker], |ground| Box::pin(tcp_stream_outlives(ground))),
        ("tcp listener after its runtime", &[RootWaker], |ground| Box::pin(tcp_listener_outlives(ground))),
        ("udp socket after its runtime", &[RootWaker], |ground| Box::pin(udp_socket_outlives(ground))),
        ("tcp readable after its runtime", &[RootWaker], |ground| Box::pin(tcp_readable_goes_on(ground))),
    ];

    struct Case {
        step: String,
        callback: Callback,
        workers: usize,
        run: Run,
    }

    fn cases() -> Vec<Case> {
        let mut cases = Vec::new();
        for &(name, callbacks, run) in CASES {
            for &callback in callbacks {
                for workers in [1, 2] {
                    cases.push(Case {
                        step: format!("{name}, {callback:?}"),
                        callback,
                        workers,
                        run,
                    });
                }
            }
        }
        cases
    }

    fn in_the_child(case: &Case) {
        let started = Instant::now();
        let trap = Arc::new(Trap {
            armed: case.callback,
            touch: OnceLock::new(),
            touched: AtomicUsize::new(0),
            wakes: AtomicUsize::new(0),
            echoes: AtomicUsize::new(0),
            seen: Mutex::new(BTreeSet::new()),
            inside: Mutex::new(Vec::new()),
            under_a_lock: Mutex::new(BTreeSet::new()),
        });
        if case.callback == Observer {
            // Names the hook of a case that hangs, just before the parent ends it.
            let trap = Arc::clone(&trap);
            std::thread::spawn(move || {
                std::thread::sleep(CASE_LIMIT.saturating_sub(Duration::from_secs(1)));
                let seen = trap.seen.lock().unwrap().clone();
                let inside = trap.inside.lock().unwrap().clone();
                eprintln!("still inside {inside:?}, saw {seen:?}");
            });
        }
        let mut builder = if case.workers == 1 {
            RuntimeBuilder::current_thread()
        } else {
            RuntimeBuilder::multi_thread().worker_threads(case.workers)
        };
        if case.callback == Observer {
            builder = builder.metrics(Watching(Arc::clone(&trap)));
        }
        if case.callback == Clock {
            let clock = Arc::new(Looking {
                trap: Arc::clone(&trap),
                start: Instant::now(),
            });
            let timers = TimerDriver::with_clock(clock);
            builder = builder.with_timer_driver(TimerDriverHandle::new(Arc::new(timers)));
        }
        let runtime = builder.build().unwrap();
        let survivor = runtime.block_on(async {
            let ground = Ground {
                runtime: runtime.clone(),
                cx: Cx::current().unwrap(),
                trap: Arc::clone(&trap),
            };
            (case.run)(ground).await
        });
        drop(runtime);
        drop(survivor);
        let touched = trap.touched.load(Ordering::Acquire);
        let locks = if held_locks().is_some() {
            "none"
        } else {
            "not counted"
        };
        let observed = format!(
            "ended, {touched} calls back, locks held: {locks}, {} wakes {:?}",
            trap.wakes(),
            trap.seen.lock().unwrap()
        );
        let under_a_lock = trap.under_a_lock.lock().unwrap().clone();
        assert!(
            under_a_lock.is_empty(),
            "the code of a user ran under locks of the runtime: {under_a_lock:?}"
        );
        assert!(
            touched > 0 || case.callback == RootWaker,
            "the callback never touched the object: {observed}"
        );
        let observed = observed.replace('"', "");
        RT_13.row(&case.step, case.workers, "ended", &observed, started);
    }

    #[test]
    fn e2e_rt13_callbacks_may_touch_the_object_that_calls_them() {
        let cases = cases();
        if let Ok(index) = std::env::var(CHILD_RUN) {
            in_the_child(&cases[index.parse::<usize>().unwrap()]);
            return;
        }
        let test = "rt13_callbacks_e2e::e2e_rt13_callbacks_may_touch_the_object_that_calls_them";
        let mut failed = Vec::new();
        for (index, case) in cases.iter().enumerate() {
            let started = Instant::now();
            let mut child = Owned::start(test, CHILD_RUN, &index.to_string());
            let status = loop {
                let status = child.0.try_wait().unwrap();
                if status.is_some() || started.elapsed() >= CASE_LIMIT {
                    break status;
                }
                std::thread::sleep(Duration::from_millis(2));
            };
            if status.is_some_and(|status| status.success()) {
                continue;
            }
            let ended = status.map_or_else(
                || "hangs, ended by the parent".to_owned(),
                |status| status.to_string(),
            );
            RT_13.row(&case.step, case.workers, "ended", &ended, started);
            failed.push(format!("{}, {} workers: {ended}", case.step, case.workers));
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// The types that keep the waker of a waiting caller, and the case that drives each.
    #[rustfmt::skip]
    const DRIVEN: &[(&str, &str, &str)] = &[
        ("channel/broadcast.rs", "Shared", "broadcast receive"),
        ("channel/mpsc.rs", "RegisteredWaker", "mpsc receive"),
        ("channel/mpsc_cancel_registration.rs", "Registration", "mpsc cancelled"),
        ("channel/oneshot.rs", "OneShotInner", "oneshot receive"),
        ("channel/oneshot.rs", "RegisteredCancelWaker", "oneshot receive"),
        ("channel/watch.rs", "WatchWaiter", "watch change"),
        ("cx/fiber.rs", "ReadyQueue", "fiber scope"),
        ("io/async_fd.rs", "FdWaiter", "descriptor readable"),
        ("net/tcp/listener.rs", "AcceptWaiter", "tcp accept"),
        ("net/tcp/stream.rs", "ReadinessFlag", "tcp readable after its runtime"),
        ("net/unix/listener.rs", "AcceptWaiter", "unix accept"),
        ("runtime/io_driver.rs", "IoDriver", "tcp read"),
        ("runtime/io_driver.rs", "SharedWaker", "tcp read"),
        ("runtime/reactor/token.rs", "TokenSlab", "tcp read"),
        ("service/buffer.rs", "CapacityWaiter", "buffer capacity"),
        ("service/steer.rs", "ReadinessWaiters", "steered request"),
        ("stream/buffered.rs", "WakeShared", "buffered futures"),
        ("stream/merge.rs", "ChildWake", "merged streams"),
        ("stream/partition.rs", "PartitionInner", "partition half"),
        ("sync/barrier.rs", "BarrierState", "barrier wait"),
        ("sync/barrier.rs", "RegisteredCancelWaker", "barrier wait"),
        ("sync/counted.rs", "StoredWaker", "mutex lock"),
        ("sync/notify.rs", "WaiterEntry", "notify wait"),
        ("sync/once_cell.rs", "InitWaiter", "once cell wait"),
        ("sync/once_cell.rs", "OnceCellCancelWaker", "once cell wait"),
        ("sync/semaphore.rs", "RegisteredWaker", "semaphore acquire"),
        ("sync/waiter.rs", "QueuedWaker", "mutex lock"),
        ("time/sleep.rs", "RetiredRegistration", "timer"),
        ("time/sleep.rs", "SleepState", "timer"),
        ("time/wheel.rs", "TimerEntry", "timer"),
        ("transport/mod.rs", "ChannelWaiter", "transport receive"),
    ];

    /// The other types and statics that keep a waker. Do not add to this list: give a
    /// new type a case, or let it use one of the driven types. (`EventCategory` keeps
    /// no waker, it has a variant of that name.)
    #[rustfmt::skip]
    const NOT_DRIVEN: &[(&str, &[&str])] = &[
        ("atp/adapter/live.rs", &["BackpressureGateState", "LiveServerStop"]),
        ("channel/broadcast.rs", &["CheckedSendNotifications"]),
        ("channel/oneshot.rs", &["ReleasedOneshotWake"]),
        ("combinator/join_set.rs", &["Member", "ReadyMembers"]),
        ("combinator/join_set/collector.rs", &["CollectorWait"]),
        ("cx/cancelled.rs", &["Registration"]),
        ("cx/dynamic_service.rs", &["Reply", "Signal"]),
        ("cx/dynamic_supervisor.rs", &["SharedRestartState"]),
        ("cx/fiber.rs", &["FiberCtx", "FiberSlot", "HandleState", "Running"]),
        ("cx/scoped_join.rs", &["BoundedBranch", "BoundedJoinReady", "BoundedJoinWait"]),
        ("fs/file.rs", &["FileIoWaiters"]),
        ("fs/uring.rs", &["OpState", "TraitWaiters"]),
        ("gen_server.rs", &["SystemLaneInner"]),
        ("grpc/client.rs", &["RequestSinkState", "ResponseStreamState"]),
        ("grpc/client/legacy_native.rs", &["FanoutWakers", "Turn"]),
        ("grpc/health.rs", &["HealthService"]),
        ("grpc/native_upload/request_channel.rs", &["ControlState"]),
        ("grpc/streaming.rs", &["CallCancellationState", "StreamingRequest"]),
        ("http/h1/stream.rs", &["IncomingBodyShared", "OutgoingBodyChannelIdentity", "QueuedByteCancelWaker", "QueuedByteWaiter"]),
        ("http/h2/client/session/streaming.rs", &["State"]),
        ("http/h3_quic.rs", &["StreamingReceive"]),
        ("http/h3_request_writer.rs", &["RequestWriterWake"]),
        ("io/duplex.rs", &["Pipe"]),
        ("io/owned_split.rs", &["ParkedHalves", "Shared", "State"]),
        ("io/replay.rs", &["ReplayIo"]),
        ("io/replay_group.rs", &["ReplaySlot"]),
        ("io/replay_group/duplex.rs", &["Shared", "State"]),
        ("io/replay_group_session/gate.rs", &["ReplaySlot"]),
        ("io/replay_session/ordered/gate.rs", &["ReplayState"]),
        ("io/stdio.rs", &["Completion"]),
        ("lab/scenario_runner/lifecycle.rs", &["State"]),
        ("lab/virtual_time_wheel.rs", &["ExpiredTimer", "VirtualTimer"]),
        ("messaging/kafka.rs", &["DeliveryState"]),
        ("messaging/kafka_consumer/owned.rs", &["LifetimeState"]),
        ("monitor.rs", &["WatchApply", "WatchSlotInner"]),
        ("net/atp/sdk/native/writer.rs", &["InputState"]),
        ("net/atp/sdk/native_live/reader.rs", &["State"]),
        ("net/atp/sdk/native_live/service.rs", &["ControlState"]),
        ("net/atp/sdk/native_live/writer.rs", &["State"]),
        ("net/atp/sdk/transfer.rs", &["TransferShared"]),
        ("net/atp/udp/mod.rs", &["LabUdpEndpointState"]),
        ("net/quic_native/connection.rs", &["ConnectionWaiter"]),
        ("net/quic_native/managed_endpoint.rs", &["ManagedApplicationWake"]),
        ("net/quic_native/streams.rs", &["StreamTable"]),
        ("net/tcp/split.rs", &["DirectionWaiter"]),
        ("net/tcp/virtual_tcp.rs", &["ChannelHalf"]),
        ("net/udp.rs", &["SharedWaiter"]),
        ("net/unix/split.rs", &["DirectionWaiter"]),
        ("net/websocket/split.rs", &["WebSocketShared", "WriterWaiter"]),
        ("observability/otel/queued_receipt.rs", &["CompletionState"]),
        ("process/windows_pipe.rs", &["Signal"]),
        ("record/region.rs", &["RegionCloseState", "RegionCloseWakes"]),
        ("record/task.rs", &["TaskRecord"]),
        ("runtime/blocking_pool.rs", &["BlockingTaskCompletion"]),
        ("runtime/builder.rs", &["JoinState"]),
        ("runtime/io_driver/shared.rs", &["SlotState"]),
        ("runtime/per_core.rs", &["JoinWaiters", "LocalTaskSlot", "TaskOutcomeState"]),
        ("runtime/scheduler/three_lane.rs", &["CaptureWake"]),
        ("runtime/scheduler/worker.rs", &["Worker"]),
        ("runtime/spawn_blocking.rs", &["BlockingOneshotState", "DrainedBlockingInner", "FALLBACK_WAITERS"]),
        ("runtime/spawn_blocking/fallback_admission.rs", &["AdmissionWake", "FallbackAdmission", "Registration"]),
        ("runtime/spawn_mailbox.rs", &["AdmittedRegionSlot"]),
        ("runtime/task_handle.rs", &["RetirementBarrier"]),
        ("service/buffer.rs", &["SharedBuffer"]),
        ("service/hedge.rs", &["HedgeStats"]),
        ("service/load_balance.rs", &["Backend"]),
        ("service/load_shed.rs", &["ReadinessProbe", "TrackWaker"]),
        ("service/rate_limit.rs", &["RegisteredRateLimitWaker"]),
        ("service/reconnect.rs", &["ReconnectSignal"]),
        ("spork/managed_process_group.rs", &["WakeSlot"]),
        ("stream/buffered.rs", &["BufferUnordered", "Buffered", "BufferedEntry", "UnorderedEntry"]),
        ("stream/merge.rs", &["Merge"]),
        ("stream/next.rs", &["NextRegistration"]),
        ("stream/sink_forward.rs", &["ForwardRegistration"]),
        ("stream/try_buffered.rs", &["TryBuffered", "TryBufferedEntry"]),
        ("supervision.rs", &["ChildPublication"]),
        ("sync/pool.rs", &["DetachedPoolWakers"]),
        ("sync/waiter.rs", &["DeferredWake"]),
        ("time/delay_queue.rs", &["DelayQueue"]),
        ("time/intrusive_wheel.rs", &["TimerNode"]),
        ("time/sleep.rs", &["ReadyWaker"]),
        ("trace/filter.rs", &["EventCategory"]),
        ("transport/mock.rs", &["SimWaiter"]),
        ("types/task_context.rs", &["CancelWaker"]),
        ("web/request_region.rs", &["RegisteredConnectionCancelWaker"]),
        ("web/router.rs", &["NativeH3ProducerLifecycleState"]),
    ];

    /// The part of the runtime whose locks are counted so far. Only add to it.
    const COUNTED: [&str; 4] = ["channel/", "sync/", "time/", "runtime/io_driver"];

    /// What holds a lock in that part that nobody counts, and why code of a user does
    /// not wait behind it. Only take from this list: a new lock is a `counted::Mutex`.
    #[rustfmt::skip]
    const UNCOUNTED: &[(&str, &[&str], &str)] = &[
        ("channel/broadcast.rs", &["Slot"], "one message, which its type clones under this lock"),
        ("channel/watch.rs", &["WatchInner"], "`Ref` is a guard of the user, and `send_modify` runs a closure"),
        ("runtime/io_driver.rs", &["IoDriverHandle", "IoRegistration"], "`lock` gives the guard away, the runtime counts its own"),
        ("runtime/io_driver/poll_gate.rs", &["PollGate"], "no code of a user runs under it"),
        ("runtime/io_driver/shared.rs", &["DriverOwner", "ParticipantReactor"], "the lock of `IoDriverHandle`"),
        ("runtime/io_driver/shared.rs", &["REACTORS", "ReactorSlot"], "no code of a user runs under it"),
        ("sync/contended_mutex.rs", &["ContendedMutex", "Metrics"], "the state of the runtime, ordered by ASUP-E205"),
        ("sync/counted.rs", &["Counted", "KNOWN", "Mutex"], "what counts the others"),
        ("sync/lock_ordering.rs", &["HELD_LOCKS_BY_OWNER", "LockOrderOwner"], "no code of a user runs under it"),
        ("sync/once_cell.rs", &["OnceCell"], "its `Condvar` needs a plain guard, the others are counted"),
        ("sync/pl.rs", &["Mutex", "MutexGuard", "RwLock", "RwLockReadGuard", "RwLockWriteGuard"], "what the others are made of"),
        ("time/replay.rs", &["ObservationGuard", "RecordingTimeSource", "ReplayTimeSource"], "the clock of the user is read before it"),
    ];

    fn words(text: &str) -> impl Iterator<Item = &str> {
        text.split(|part: char| !part.is_alphanumeric() && part != '_')
    }

    /// The keyword and the name of the type or static that a line of source code
    /// starts to declare.
    fn declared(line: &str) -> Option<(&str, &str)> {
        let line = line.trim_start();
        let line = match line.strip_prefix("pub") {
            Some(rest) if rest.starts_with('(') => rest.split_once(')')?.1.trim_start(),
            Some(rest) => rest.trim_start(),
            None => line,
        };
        let (keyword, rest) = line.split_once(' ')?;
        let name = words(rest).next()?;
        ["struct", "enum", "static"]
            .contains(&keyword)
            .then_some((keyword, name))
    }

    /// The types and statics of one file, outside its tests, for which `holds` is true
    /// of a line of the declaration. It relies on the layout of rustfmt: a block ends at
    /// the indentation of its start.
    fn holders(source: &str, holds: impl Fn(&str) -> bool) -> BTreeSet<&str> {
        let mut holders = BTreeSet::new();
        let mut lines = source.lines();
        let mut test_only = false;
        while let Some(line) = lines.next() {
            let item = declared(line);
            let indentation = &line[..line.len() - line.trim_start().len()];
            let ends = |row: &str| {
                if item.is_some_and(|(keyword, _)| keyword == "static") {
                    return row.trim_end().ends_with(';');
                }
                let closing = row.strip_prefix(indentation);
                closing.is_some_and(|rest| rest.starts_with(['}', ')']))
            };
            let open = !line.trim_end().ends_with([';', '}']);
            if test_only && (item.is_some() || words(line).any(|word| word == "mod")) {
                if open {
                    lines.by_ref().find(|row| ends(row));
                }
            } else if let Some((_, name)) = item {
                let mut row = Some(line);
                while let Some(line) = row {
                    if holds(line.split("//").next().unwrap_or_default()) {
                        holders.insert(name);
                    }
                    row = if open { lines.next() } else { None };
                    if row.is_some_and(ends) {
                        break;
                    }
                }
            }
            let attribute = line.trim_start();
            test_only = attribute.starts_with("#[cfg(test)]")
                || attribute.starts_with("#[cfg(all(test")
                || (test_only && attribute.starts_with("#["));
        }
        holders
    }

    /// What keeps the waker of a caller in one file.
    fn waker_stores(source: &str) -> BTreeSet<&str> {
        const WAKERS: [&str; 3] = ["Waker", "StoredWaker", "SharedWaker"];
        holders(source, |code| words(code).any(|it| WAKERS.contains(&it)))
    }

    /// What holds a lock in one file that nobody counts. A bare name is a counted lock
    /// only if the file imports it from `counted`, in one line, or declares it itself.
    fn uncounted_locks(source: &str) -> BTreeSet<&str> {
        const RAW: [&str; 5] = [
            "pl::Mutex",
            "pl::RwLock",
            "parking_lot::",
            "std::sync::Mutex",
            "std::sync::RwLock",
        ];
        let is_lock = |name: &&str| name.ends_with("Mutex") || name.ends_with("RwLock");
        let imports = source.lines().filter(|line| {
            let line = line.trim_start();
            line.starts_with("use ") && line.contains("counted::")
        });
        let own = source.lines().filter_map(declared).map(|(_, name)| name);
        let known: BTreeSet<_> = imports.flat_map(words).chain(own).filter(is_lock).collect();
        holders(source, |code| {
            let code = code.replace("counted::Mutex", "");
            RAW.iter().any(|lock| code.contains(lock))
                || words(&code).any(|name| is_lock(&name) && !known.contains(name))
        })
    }

    /// A file or folder with one of these words in its name holds only tests.
    const ONLY_TESTS: &str = "test tests conformance metamorphic bench fuzz";

    /// Shows `visit` the name and the text of every source file that is no test.
    fn for_each_source(root: &Path, folder: &Path, visit: &mut impl FnMut(&str, &str)) {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                for_each_source(root, &path, visit);
                continue;
            }
            let file = path.strip_prefix(root).unwrap().to_str().unwrap();
            let file = file.replace(std::path::MAIN_SEPARATOR, "/");
            let mut parts = file.split(['/', '_', '.']);
            let only_tests = parts.any(|part| words(ONLY_TESTS).any(|word| word == part));
            if path.extension().is_some_and(|it| it == "rs") && !only_tests {
                visit(&file, &std::fs::read_to_string(&path).unwrap());
            }
        }
    }

    /// A new lock in the counted part fails here until it is counted.
    #[test]
    fn e2e_rt13_every_lock_that_nobody_counts_has_a_reason() {
        let started = Instant::now();
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = BTreeSet::new();
        for_each_source(&root, &root, &mut |file: &str, source: &str| {
            if COUNTED.iter().any(|part| file.starts_with(part)) {
                let names = uncounted_locks(source);
                found.extend(names.into_iter().map(|name| format!("{file} {name}")));
            }
        });
        let listed: BTreeSet<_> = UNCOUNTED
            .iter()
            .flat_map(|(file, names, _)| names.iter().map(move |name| format!("{file} {name}")))
            .collect();
        let unlisted: Vec<_> = found.difference(&listed).collect();
        assert!(unlisted.is_empty(), "nobody counts {unlisted:#?}");
        let gone: Vec<_> = listed.difference(&found).collect();
        assert!(gone.is_empty(), "take these out of the list: {gone:#?}");

        let planted = "use crate::sync::counted::Mutex;\nuse crate::sync::pl::RwLock;\n\
                       struct Counts {\n    state: Mutex<u8>,\n}\n\
                       struct Planted {\n    state: RwLock<u8>,\n}\n\
                       static PLANTED: pl::Mutex<u8> = pl::Mutex::new(0);\n\
                       #[cfg(test)]\nstruct OfATest {\n    state: RwLock<u8>,\n}\n";
        let unlisted: Vec<_> = uncounted_locks(planted).into_iter().collect();
        assert_eq!(unlisted, ["PLANTED", "Planted"], "two planted locks");
        let observed = format!("{} holders listed, two planted ones reported", listed.len());
        let step = "locks that nobody counts";
        RT_13.row(step, 0, "all listed", &observed, started);
    }

    /// A new type that keeps a waker fails here until somebody decides what drives it.
    #[test]
    fn e2e_rt13_every_type_that_keeps_a_waker_is_listed() {
        let started = Instant::now();
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stores = BTreeSet::new();
        for_each_source(&root, &root, &mut |file: &str, source: &str| {
            let names = waker_stores(source);
            stores.extend(names.into_iter().map(|name| format!("{file} {name}")));
        });

        let driven = DRIVEN
            .iter()
            .map(|(file, name, _)| format!("{file} {name}"));
        let others = NOT_DRIVEN
            .iter()
            .flat_map(|(file, names)| names.iter().map(move |name| format!("{file} {name}")));
        let listed: BTreeSet<_> = driven.chain(others).collect();
        let unlisted: Vec<_> = stores.difference(&listed).collect();
        assert!(unlisted.is_empty(), "no case drives {unlisted:#?}");
        let gone: Vec<_> = listed.difference(&stores).collect();
        assert!(gone.is_empty(), "take these out of the lists: {gone:#?}");
        for (file, name, step) in DRIVEN {
            let has_a_case = CASES.iter().any(|(case, ..)| case == step);
            assert!(
                has_a_case || cfg!(not(target_os = "linux")),
                "{file} {name}: there is no case `{step}`"
            );
        }

        let planted = "mod inner {\n    pub(crate) struct Planted<T> {\n        value: T,\n        \
                       parked: Option<Waker>,\n    }\n}\n\
                       static PARKED: Mutex<Vec<StoredWaker>> = Mutex::new(Vec::new());\n\
                       #[cfg(all(test, unix))]\nmod tests {\n    struct OfATest(Waker);\n}\n";
        let unlisted: Vec<_> = waker_stores(planted).into_iter().collect();
        assert_eq!(unlisted, ["PARKED", "Planted"], "a planted static and type");
        let observed = format!("{} types listed, two planted ones reported", listed.len());
        RT_13.row(
            "types that keep a waker",
            0,
            "all listed",
            &observed,
            started,
        );
    }
}

/// E2E-RT-19. Two workers go idle, and between them a short sleep begins. Before the repair, the
/// first one had decided how long to block before the sleep began, and entered the reactor after
/// the second one's turn had taken the wake for it. The sleep then lasted until the next other timer.
///
/// The waker of a cancelled timer holds the first worker: the timer driver drops it while that
/// worker looks up the next deadline on its way into the reactor.
mod rt19_idle_worker_and_new_timer_e2e {
    use super::Scenario;
    use asupersync::Cx;
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::runtime::reactor::{Events, Interest, Reactor, Source, Token, create_reactor};
    use asupersync::time::sleep;
    use std::future::{Future, poll_fn};
    use std::pin::pin;
    use std::sync::{Arc, Condvar, Mutex, mpsc};
    use std::task::{Poll, Wake, Waker};
    use std::thread::ThreadId;
    use std::time::{Duration, Instant};

    const RT_19: Scenario = Scenario {
        id: "E2E-RT-19",
        bead: "asupersync-bi2462.356",
    };
    const NEAR: Duration = Duration::from_millis(200);
    const FAR: Duration = Duration::from_secs(20);
    /// Between the two, far from both.
    const LATE: Duration = Duration::from_secs(10);
    /// Beyond the 24 hours after which the timer wheel keeps a cancelled timer until somebody asks
    /// for the next deadline.
    const CANCELLED: Duration = Duration::from_hours(48);
    const STEP_LIMIT: Duration = Duration::from_secs(5);

    #[derive(Default)]
    struct Stage {
        /// The worker that is held on its way into the reactor.
        held: Option<ThreadId>,
        /// The sleeping task, from its first poll until a turn of the other worker has ended.
        sleeper: Option<Waker>,
        released: bool,
        /// How long the held worker then asked the reactor to block.
        blocks_for: Option<Duration>,
    }

    #[derive(Default)]
    struct Script {
        stage: Mutex<Stage>,
        changed: Condvar,
    }

    impl Script {
        fn change<T>(&self, change: impl FnOnce(&mut Stage) -> T) -> T {
            let result = change(&mut self.stage.lock().unwrap());
            self.changed.notify_all();
            result
        }

        fn wait<T>(&self, mut find: impl FnMut(&Stage) -> Option<T>) -> Option<T> {
            let mut found = None;
            let stage = self.stage.lock().unwrap();
            let waited = self.changed.wait_timeout_while(stage, STEP_LIMIT, |stage| {
                found = find(stage);
                found.is_none()
            });
            drop(waited.unwrap());
            found
        }
    }

    struct HoldsItsWorker(Arc<Script>);

    #[allow(clippy::manual_noop_waker)] // its Drop holds the worker
    impl Wake for HoldsItsWorker {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for HoldsItsWorker {
        fn drop(&mut self) {
            let worker = std::thread::current().id();
            self.0.change(|stage| stage.held = Some(worker));
            self.0.wait(|stage| stage.released.then_some(()));
        }
    }

    /// The platform's reactor, with a look at who enters and leaves it.
    struct Watched {
        inner: Arc<dyn Reactor>,
        script: Arc<Script>,
    }

    impl Reactor for Watched {
        fn register(
            &self,
            source: &dyn Source,
            token: Token,
            interest: Interest,
        ) -> std::io::Result<()> {
            self.inner.register(source, token, interest)
        }

        fn modify(&self, token: Token, interest: Interest) -> std::io::Result<()> {
            self.inner.modify(token, interest)
        }

        fn deregister(&self, token: Token) -> std::io::Result<()> {
            self.inner.deregister(token)
        }

        fn poll(&self, events: &mut Events, timeout: Option<Duration>) -> std::io::Result<usize> {
            let worker = std::thread::current().id();
            self.script.change(|stage| {
                if stage.released && stage.held == Some(worker) && stage.blocks_for.is_none() {
                    stage.blocks_for = Some(timeout.unwrap_or(Duration::MAX));
                }
            });
            let result = self.inner.poll(events, timeout);
            // This turn has taken every wake that was sent before it ended.
            if let Some(sleeper) = self.script.change(|stage| stage.sleeper.take()) {
                sleeper.wake();
            }
            result
        }

        fn wake(&self) -> std::io::Result<()> {
            self.inner.wake()
        }

        fn registration_count(&self) -> usize {
            self.inner.registration_count()
        }
    }

    /// How long a sleep of `NEAR` took, and how long the held worker asked to block meanwhile.
    fn sleep_beside_a_held_worker() -> (Duration, Option<Duration>) {
        let script = Arc::new(Script::default());
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .with_reactor(Arc::new(Watched {
                inner: create_reactor().unwrap(),
                script: Arc::clone(&script),
            }))
            .build()
            .unwrap();

        let holder = Waker::from(Arc::new(HoldsItsWorker(Arc::clone(&script))));
        drop(runtime.handle().spawn(async move {
            let timers = Cx::current().unwrap().timer_driver().unwrap();
            let _ = timers.register(timers.now() + FAR, Waker::noop().clone());
            let cancelled = timers.register(timers.now() + CANCELLED, holder);
            assert!(timers.cancel(&cancelled));
        }));
        let held = script.wait(|stage| stage.held);
        assert!(held.is_some(), "no worker asked for the next deadline");

        let (sender, receiver) = mpsc::channel();
        let steps = Arc::clone(&script);
        drop(runtime.handle().spawn(async move {
            let cx = Cx::current().unwrap();
            let started = Instant::now();
            let mut near = pin!(sleep(cx.now(), NEAR));
            let mut waits_for_the_turn = false;
            let mut released = false;
            poll_fn(|context| {
                let slept = near.as_mut().poll(context);
                if !waits_for_the_turn {
                    waits_for_the_turn = true;
                    steps.change(|stage| stage.sleeper = Some(context.waker().clone()));
                    return Poll::Pending;
                }
                if !released && steps.change(|stage| stage.sleeper.is_none()) {
                    // The other worker is here, so the held one finds the reactor free.
                    released = true;
                    steps.change(|stage| stage.released = true);
                    steps.wait(|stage| stage.blocks_for);
                }
                slept
            })
            .await;
            let _ = sender.send(started.elapsed());
        }));
        let took = receiver.recv_timeout(FAR + LATE).unwrap_or(Duration::MAX);
        let blocks_for = script.change(|stage| {
            stage.released = true;
            stage.blocks_for
        });
        (took, blocks_for)
    }

    #[test]
    fn a_new_timer_is_on_time_beside_a_worker_that_goes_idle() {
        for run in 1..=5 {
            let started = Instant::now();
            let (took, blocks_for) = sleep_beside_a_held_worker();
            let observed = format!("took {took:.2?}, the held worker blocks for {blocks_for:.2?}");
            println!("run {run}: {observed}");
            RT_19.row(
                "sleep of 200 ms",
                2,
                "on time",
                if took < LATE { "on time" } else { "late" },
                started,
            );
            assert!(took >= NEAR, "{observed}");
            assert!(took < LATE, "{observed}");
            let blocks_for = blocks_for.expect("the held worker did not enter the reactor");
            assert!(blocks_for <= NEAR, "{observed}");
        }
    }
}
