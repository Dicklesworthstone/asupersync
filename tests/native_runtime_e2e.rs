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
