//! Native HTTP and WebSocket journeys across two processes.
//!
//! The endpoint under test runs in a child process, on the native runtime and
//! over loopback TCP. The parent is a plain TCP peer and holds every time
//! limit: a worker that never yields also stops the timers of its own process.
//!
//! Each scenario prints rows behind `E2E_ROW `, one JSON object per step.
//! Suite: asupersync-bi2462.294.2. Its other scenarios join this file together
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
use asupersync::net::websocket::{CloseReason, Message, WebSocket, compute_accept_key};
use asupersync::runtime::{RuntimeBuilder, yield_now};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use std::time::{Duration, Instant};

const CHILD_PORT: &str = "ASUPERSYNC_HTTP_NATIVE_E2E_PORT";
const MESSAGES: usize = 100;
const DELIVERY_LIMIT: Duration = Duration::from_secs(5);
const CHILD_LIMIT: Duration = Duration::from_secs(10);

/// The task wakers behind the live relays. The key stands in for the data
/// pointer of the relay, so two relays never compare equal.
static RELAYS: Mutex<BTreeMap<usize, Waker>> = Mutex::new(BTreeMap::new());

static RELAY_VTABLE: RawWakerVTable =
    RawWakerVTable::new(clone_relay, wake_relay, wake_relay_by_ref, drop_relay);

fn register_relay(target: Waker) -> RawWaker {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    RELAYS.lock().unwrap().insert(id, target);
    RawWaker::new(std::ptr::without_provenance(id), &RELAY_VTABLE)
}

fn relay_target(relay: *const ()) -> Waker {
    let relays = RELAYS.lock().unwrap();
    relays.get(&relay.addr()).expect("a live relay").clone()
}

fn clone_relay(relay: *const ()) -> RawWaker {
    register_relay(relay_target(relay))
}

fn wake_relay(relay: *const ()) {
    let target = RELAYS.lock().unwrap().remove(&relay.addr());
    target.expect("a live relay").wake();
}

fn wake_relay_by_ref(relay: *const ()) {
    relay_target(relay).wake();
}

fn drop_relay(relay: *const ()) {
    let target = RELAYS.lock().unwrap().remove(&relay.addr());
    drop(target.expect("a live relay"));
}

/// Polls a future as a combinator with a waker table of its own does: through a
/// waker that passes every wake on, but whose clones never compare equal to it.
struct Relayed<F>(Pin<Box<F>>);

impl<F: Future> Future for Relayed<F> {
    type Output = F::Output;

    #[allow(unsafe_code)]
    fn poll(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<F::Output> {
        let relay = register_relay(task.waker().clone());
        // SAFETY: the data pointer is a number that no callback dereferences.
        // It names one entry of `RELAYS` from creation until wake or drop, and
        // a mutex guards that table, so every callback may run on any thread.
        let waker = unsafe { Waker::from_raw(relay) };
        assert!(!waker.clone().will_wake(&waker));
        self.0.as_mut().poll(&mut Context::from_waker(&waker))
    }
}

fn row(step: &str, port: u16, expected: &str, observed: &str, started: Instant) {
    let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    println!(
        "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.203\",\
         \"scenario_id\":\"E2E-HTTP-05\",\"step\":\"{step}\",\"commit\":\"{commit}\",\
         \"port\":{port},\"expected_outcome\":\"{expected}\",\
         \"observed_outcome\":\"{observed}\",\"duration_ms\":{}}}",
        started.elapsed().as_millis()
    );
}

/// The child: one worker carries the sending task and a task that counts ticks.
fn send_from_a_split_writer(port: u16) {
    let started = Instant::now();
    let runtime = RuntimeBuilder::multi_thread()
        .worker_threads(1)
        .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap();
    let handle = runtime.handle();
    let ticks = Arc::new(AtomicUsize::new(0));
    let sent = Arc::new(AtomicBool::new(false));
    runtime.block_on(async {
        let counted = Arc::clone(&ticks);
        let stop = Arc::clone(&sent);
        let ticker = handle
            .try_spawn(async move {
                while !stop.load(Ordering::Acquire) {
                    counted.fetch_add(1, Ordering::AcqRel);
                    let now = asupersync::time::wall_now();
                    asupersync::time::sleep(now, Duration::from_millis(1)).await;
                }
            })
            .unwrap();
        let seen = Arc::clone(&ticks);
        let writer = handle
            .try_spawn(Relayed(Box::pin(async move {
                let cx = Cx::current().unwrap();
                let url = format!("ws://127.0.0.1:{port}/split-writer");
                let ws = WebSocket::connect(&cx, &url).await.expect("upgrade");
                let (read, mut write) = ws.split();
                for index in 0..MESSAGES {
                    let before = seen.load(Ordering::Acquire);
                    let message = Message::text(format!("message {index}"));
                    write.send(&cx, message).await.expect("send");
                    // The other task on this worker has to get its turns too.
                    while index % 10 == 0 && seen.load(Ordering::Acquire) == before {
                        yield_now().await;
                    }
                }
                write.close(CloseReason::normal()).await.expect("close");
                drop(read);
            })))
            .unwrap();
        writer.await;
        sent.store(true, Ordering::Release);
        ticker.await;
    });
    drop(runtime);
    let ticks = ticks.load(Ordering::Acquire);
    assert!(ticks >= MESSAGES / 10, "ticks went on: {ticks}");
    let relays = RELAYS.lock().unwrap().len();
    assert_eq!(relays, 0, "every clone of the task waker was released");
    row(
        "child",
        port,
        "ticks go on, no waker left",
        &format!("{ticks} ticks, {relays} wakers left"),
        started,
    );
}

/// Ends the child on every way out of the parent, also after a failed assertion.
struct Owned(Child);

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Accepts the child's connection and answers its upgrade request.
fn accept_upgrade(listener: &TcpListener, deadline: Instant) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let mut peer = loop {
        match listener.accept() {
            Ok((peer, _)) => break peer,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "the child never connected");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept: {error}"),
        }
    };
    peer.set_nonblocking(false).unwrap();
    peer.set_read_timeout(Some(CHILD_LIMIT)).unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut byte = [0_u8; 1];
        peer.read_exact(&mut byte).expect("upgrade request");
        request.push(byte[0]);
        assert!(request.len() < 8192, "upgrade request is too long");
    }
    let request = String::from_utf8(request).unwrap();
    let key = request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
        .map(|(_, value)| value.trim())
        .expect("Sec-WebSocket-Key");
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        compute_accept_key(key)
    );
    peer.write_all(response.as_bytes()).unwrap();
    peer
}

/// One masked client frame with a short payload, or `None` once `deadline` has
/// passed without one.
fn read_frame(peer: &mut TcpStream, deadline: Instant) -> Option<(u8, Vec<u8>)> {
    let mut read = |bytes: &mut [u8]| {
        let left = deadline.saturating_duration_since(Instant::now());
        peer.set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .unwrap();
        match peer.read_exact(bytes) {
            Ok(()) => true,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                false
            }
            Err(error) => panic!("the child cut the connection: {error}"),
        }
    };
    let mut head = [0_u8; 6];
    if !read(&mut head) {
        return None;
    }
    assert_eq!(head[0] & 0xf0, 0x80, "FIN and no reserved bit");
    assert_eq!(head[1] & 0x80, 0x80, "a client masks its frames");
    let length = usize::from(head[1] & 0x7f);
    assert!(length <= 125, "only short frames are expected");
    let mut payload = vec![0_u8; length];
    if !read(&mut payload) {
        return None;
    }
    for (byte, mask) in payload.iter_mut().zip(head[2..].iter().cycle()) {
        *byte ^= mask;
    }
    Some((head[0] & 0x0f, payload))
}

/// E2E-HTTP-05. Before the repair, the second transport call of the writer
/// looped until a clone of the task waker compared equal to the original: the
/// only worker stood still, and the peer saw one message at most.
#[test]
fn split_writer_delivers_when_every_waker_clone_differs() {
    if let Ok(port) = std::env::var(CHILD_PORT) {
        send_from_a_split_writer(port.parse().unwrap());
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let started = Instant::now();
    let mut child = Owned(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "split_writer_delivers_when_every_waker_clone_differs",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_PORT, port.to_string())
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut peer = accept_upgrade(&listener, started + CHILD_LIMIT);
    let upgraded = Instant::now();
    row("upgrade", port, "101 sent", "101 sent", started);

    let mut received = 0;
    let mut closed = false;
    while let Some((opcode, payload)) = read_frame(&mut peer, upgraded + DELIVERY_LIMIT) {
        if opcode == 8 {
            closed = true;
            break;
        }
        assert_eq!(opcode, 1, "a Text frame");
        assert_eq!(payload, format!("message {received}").into_bytes());
        received += 1;
    }
    let observed = format!("{received} messages, close frame: {closed}");
    let expected = format!("{MESSAGES} messages, close frame: true");
    row("delivery", port, &expected, &observed, upgraded);

    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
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
    row("child exit", port, "exit status: 0", &ended, started);
    assert_eq!(
        observed, expected,
        "within {DELIVERY_LIMIT:?}; child: {ended}"
    );
    assert!(
        status.is_some_and(|status| status.success()),
        "child: {ended}"
    );
}

/// Companion scenarios for `asupersync-bi2462.181` (Suite `bi2462.294.2`:
/// `E2E-HTTP-01`, `E2E-HTTP-02`, `E2E-HTTP-03`).
///
/// Exercises real loopback TCP with small `SO_SNDBUF`/`SO_RCVBUF` (`4096`) and
/// bodies many times larger than kernel socket buffers so writes genuinely
/// backpressure across multiple `idle_timeout` windows.
mod bi2462_181_response_write_progress_e2e {
    use asupersync::Cx;
    use asupersync::http::h1::listener::{Http1Listener, Http1ListenerConfig};
    use asupersync::http::h1::server::{
        HostPolicy, Http1Config, Http1Server, Http1StreamingServer,
    };
    use asupersync::http::h1::stream::Http1ProducedResponse;
    use asupersync::http::h1::types::Response;
    use asupersync::http::h2::listener::{Http2Listener, Http2ListenerConfig};
    use asupersync::net::tcp::listener::TcpListener as AsyncTcpListener;
    use asupersync::net::tcp::stream::TcpStream as AsyncTcpStream;
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::time::{sleep, wall_now};
    use std::io::{ErrorKind, Read, Write};
    use std::net::{SocketAddr, TcpStream as StdTcpStream};
    use std::num::NonZeroUsize;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    const BODY_LEN: usize = 512 * 1024;
    const SMALL_SOCK_BUF: usize = 4096;

    fn fnv1a_64(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash
    }

    fn make_payload(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| b'a' + u8::try_from(i % 26).expect("mod 26 fits u8"))
            .collect()
    }

    fn emit_row(
        scenario: &str,
        step: &str,
        port: u16,
        expected: &str,
        observed: &str,
        started: Instant,
    ) {
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        println!(
            "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.181\",\
             \"scenario_id\":\"{scenario}\",\"step\":\"{step}\",\"commit\":\"{commit}\",\
             \"port\":{port},\"expected_outcome\":\"{expected}\",\
             \"observed_outcome\":\"{observed}\",\"duration_ms\":{}}}",
            started.elapsed().as_millis()
        );
    }

    fn bind_small_buf_listener() -> (AsyncTcpListener, SocketAddr) {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .expect("create listener socket");
        sock.set_reuse_address(true).expect("reuse addr");
        sock.set_send_buffer_size(SMALL_SOCK_BUF)
            .expect("small listener SO_SNDBUF");
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        sock.bind(&addr.into()).expect("bind loopback");
        sock.listen(16).expect("listen");
        sock.set_nonblocking(true).expect("nonblocking");
        let std_listener: std::net::TcpListener = sock.into();
        let bound = std_listener.local_addr().expect("local_addr");
        let async_listener =
            AsyncTcpListener::from_std(std_listener).expect("AsyncTcpListener::from_std");
        (async_listener, bound)
    }

    fn connect_small_buf_client(addr: SocketAddr, read_timeout: Duration) -> StdTcpStream {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .expect("create client socket");
        sock.set_recv_buffer_size(SMALL_SOCK_BUF)
            .expect("small client SO_RCVBUF");
        sock.connect(&addr.into()).expect("connect server");
        let stream: StdTcpStream = sock.into();
        stream.set_nonblocking(false).expect("blocking client");
        stream
            .set_read_timeout(Some(read_timeout))
            .expect("set read timeout");
        stream
    }

    fn listener_config(idle_timeout: Duration) -> Http1ListenerConfig {
        Http1ListenerConfig::default()
            .drain_timeout(Duration::from_secs(3))
            .hard_drain_timeout(Duration::from_secs(5))
            .http_config(Http1Config {
                allowed_hosts: HostPolicy::allow_list(vec!["localhost".to_owned()]),
                idle_timeout: Some(idle_timeout),
                keep_alive: false,
                request_drain_grace: Duration::from_millis(50),
                ..Http1Config::default()
            })
    }

    fn decode_chunked(mut raw: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") else {
                return Err(format!(
                    "truncated chunk-size line after {} decoded bytes",
                    out.len()
                ));
            };
            let size_str = std::str::from_utf8(&raw[..pos])
                .map_err(|e| format!("non-utf8 chunk size: {e}"))?
                .trim();
            let size = usize::from_str_radix(size_str, 16)
                .map_err(|e| format!("invalid chunk size {size_str:?}: {e}"))?;
            raw = &raw[pos + 2..];
            if size == 0 {
                if !raw.starts_with(b"\r\n") {
                    return Err(format!(
                        "missing terminal CRLF after {} decoded bytes",
                        out.len()
                    ));
                }
                return Ok(out);
            }
            if raw.len() < size + 2 {
                return Err(format!(
                    "truncated chunk payload: need {}, have {} (after {} decoded bytes)",
                    size + 2,
                    raw.len(),
                    out.len()
                ));
            }
            out.extend_from_slice(&raw[..size]);
            if &raw[size..size + 2] != b"\r\n" {
                return Err("missing chunk trailing CRLF".to_owned());
            }
            raw = &raw[size + 2..];
        }
    }

    fn read_throttled_response(
        mut stream: StdTcpStream,
        chunk_bytes: usize,
        pace: Duration,
    ) -> Result<(Vec<u8>, Duration, usize), (String, Vec<u8>, Duration)> {
        let started = Instant::now();
        let mut raw = Vec::new();
        let mut buf = vec![0_u8; chunk_bytes];
        let mut reads = 0usize;
        loop {
            match stream.read(&mut buf) {
                Ok(0) => return Ok((raw, started.elapsed(), reads)),
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    reads += 1;
                    if !pace.is_zero() {
                        std::thread::sleep(pace);
                    }
                }
                Err(err) => {
                    return Err((
                        format!(
                            "read error after {} bytes ({reads} reads): {err}",
                            raw.len()
                        ),
                        raw,
                        started.elapsed(),
                    ));
                }
            }
        }
    }

    fn wait_for_zero_slots(
        manager: &asupersync::server::connection::ConnectionManager,
        in_flight: &AtomicUsize,
        limit: Duration,
    ) -> (usize, usize) {
        let start = Instant::now();
        while start.elapsed() < limit {
            let active = manager.active_connections().len();
            let inflight = in_flight.load(Ordering::Acquire);
            if active == 0 && inflight == 0 {
                return (0, 0);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        (
            manager.active_connections().len(),
            in_flight.load(Ordering::Acquire),
        )
    }

    /// E2E-HTTP-01: Steady reader slower than `idle_timeout` must complete both
    /// a buffered HTTP/1 response and a single-large-chunk streamed response
    /// with exact digest parity and zero leaked slots.
    #[test]
    fn e2e_http01_steady_slow_reader_buffered_and_streamed_completes() {
        let payload = Arc::new(make_payload(BODY_LEN));
        let expected_digest = fnv1a_64(&payload);
        let idle = Duration::from_millis(300);

        // --- Part A: Buffered HTTP/1 response ---
        {
            let started = Instant::now();
            let runtime = RuntimeBuilder::new()
                .worker_threads(2)
                .build()
                .expect("build runtime");
            let handle = runtime.handle();
            let payload_for_handler = Arc::clone(&payload);
            runtime.block_on(async move {
                let (tcp_listener, addr) = bind_small_buf_listener();
                let listener = Http1Listener::from_listener(
                    tcp_listener,
                    move |_req| {
                        let body = Arc::clone(&payload_for_handler);
                        async move { Response::new(200, "OK", body.as_ref().clone()) }
                    },
                    listener_config(idle),
                );
                let manager = listener.connection_manager().clone();
                let in_flight = listener.in_flight_requests();
                let shutdown = listener.shutdown_signal();
                let slots_before = (
                    manager.active_connections().len(),
                    in_flight.load(Ordering::Acquire),
                );
                let srv = handle
                    .clone()
                    .try_spawn(async move { listener.run(&handle).await })
                    .expect("spawn buffered listener");

                let client_thread = std::thread::spawn(move || {
                    let mut stream = connect_small_buf_client(addr, Duration::from_secs(10));
                    stream
                        .write_all(b"GET /buffered HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .expect("send buffered GET");
                    // 4 KiB every 10 ms => ~400 KiB/s (~1.3s for 512 KiB, > 4x idle_timeout).
                    read_throttled_response(stream, 4096, Duration::from_millis(10))
                });

                let client_res = client_thread.join().expect("client join");
                let slots_after = wait_for_zero_slots(&manager, &in_flight, Duration::from_secs(3));
                let _ = shutdown.begin_drain(Duration::from_secs(1));
                let _ = srv.await;

                let (raw, elapsed, reads) = client_res.unwrap_or_else(|(msg, raw, dur)| {
                    panic!("buffered slow reader failed after {dur:?} ({} bytes): {msg}", raw.len())
                });
                let split = raw
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .expect("buffered response headers");
                let body = &raw[split + 4..];
                let digest = fnv1a_64(body);
                emit_row(
                    "E2E-HTTP-01",
                    "h1_buffered_steady_slow_reader",
                    addr.port(),
                    &format!("len={BODY_LEN} digest={expected_digest:#x} elapsed>={idle:?} slots=(0,0)"),
                    &format!(
                        "len={} digest={digest:#x} elapsed={elapsed:?} reads={reads} slots_before={slots_before:?} slots_after={slots_after:?}",
                        body.len()
                    ),
                    started,
                );
                assert_eq!(
                    body.len(),
                    BODY_LEN,
                    "buffered response truncated after {elapsed:?} (got {} of {BODY_LEN} bytes)",
                    body.len()
                );
                assert_eq!(digest, expected_digest, "buffered response digest mismatch");
                assert!(
                    elapsed >= idle * 2,
                    "transfer finished too fast ({elapsed:?}) to prove multi-window write progress"
                );
                assert_eq!(slots_after, (0, 0), "slots must return to zero");
            });
        }

        // --- Part B: Streamed produced HTTP/1 response in ONE large chunk ---
        {
            let started = Instant::now();
            let runtime = RuntimeBuilder::new()
                .worker_threads(2)
                .build()
                .expect("build runtime");
            let handle = runtime.handle();
            let payload_for_handler = Arc::clone(&payload);
            runtime.block_on(async move {
                let (tcp_listener, addr) = bind_small_buf_listener();
                let listener = Http1Listener::from_listener_produced(
                    tcp_listener,
                    move |_cx, _req| {
                        let body = Arc::clone(&payload_for_handler);
                        async move {
                            Http1ProducedResponse::chunked_with_max_frame_bytes(
                                NonZeroUsize::MIN,
                                NonZeroUsize::new(BODY_LEN).expect("nonzero body len"),
                                200,
                                "OK",
                                move |producer_cx, mut sender| async move {
                                    // Entire 512 KiB payload in a single chunk.
                                    sender.send_chunk(&producer_cx, body.as_slice()).await?;
                                    sender.finish(&producer_cx)?;
                                    Ok(sender)
                                },
                            )
                        }
                    },
                    listener_config(idle),
                );
                let manager = listener.connection_manager().clone();
                let in_flight = listener.in_flight_requests();
                let shutdown = listener.shutdown_signal();
                let slots_before = (
                    manager.active_connections().len(),
                    in_flight.load(Ordering::Acquire),
                );
                let srv = handle
                    .clone()
                    .try_spawn(async move { listener.run_produced(&handle).await })
                    .expect("spawn produced listener");

                let client_thread = std::thread::spawn(move || {
                    let mut stream = connect_small_buf_client(addr, Duration::from_secs(10));
                    stream
                        .write_all(b"GET /streamed HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .expect("send streamed GET");
                    read_throttled_response(stream, 4096, Duration::from_millis(10))
                });

                let client_res = client_thread.join().expect("client join");
                let slots_after = wait_for_zero_slots(&manager, &in_flight, Duration::from_secs(3));
                let _ = shutdown.begin_drain(Duration::from_secs(1));
                let _ = srv.await;

                let (raw, elapsed, reads) = client_res.unwrap_or_else(|(msg, raw, dur)| {
                    panic!("streamed slow reader failed after {dur:?} ({} bytes): {msg}", raw.len())
                });
                let split = raw
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .expect("streamed response headers");
                let decoded = decode_chunked(&raw[split + 4..]).unwrap_or_else(|err| {
                    panic!(
                        "streamed single-chunk response truncated after {elapsed:?} (raw_body={} bytes): {err}",
                        raw.len() - (split + 4)
                    )
                });
                let digest = fnv1a_64(&decoded);
                emit_row(
                    "E2E-HTTP-01",
                    "h1_streamed_single_large_chunk_steady_slow_reader",
                    addr.port(),
                    &format!("len={BODY_LEN} digest={expected_digest:#x} elapsed>={idle:?} slots=(0,0)"),
                    &format!(
                        "len={} digest={digest:#x} elapsed={elapsed:?} reads={reads} slots_before={slots_before:?} slots_after={slots_after:?}",
                        decoded.len()
                    ),
                    started,
                );
                assert_eq!(decoded.len(), BODY_LEN, "streamed body length mismatch");
                assert_eq!(digest, expected_digest, "streamed body digest mismatch");
                assert!(
                    elapsed >= idle * 2,
                    "streamed transfer finished too fast ({elapsed:?})"
                );
                assert_eq!(slots_after, (0, 0), "slots must return to zero");
            });
        }
    }

    /// The third write path of E2E-HTTP-01: `Http1StreamingServer` answers with a complete response.
    fn read_from_the_streaming_server(
        payload: Arc<Vec<u8>>,
        idle: Duration,
    ) -> (u16, Result<Vec<u8>, String>) {
        let runtime = RuntimeBuilder::new()
            .worker_threads(2)
            .build()
            .expect("build runtime");
        runtime.block_on(async move {
            let (listener, address) = bind_small_buf_listener();
            let reader = std::thread::spawn(move || {
                let mut stream = connect_small_buf_client(address, Duration::from_secs(10));
                stream
                    .write_all(b"GET /whole HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .expect("send the request");
                read_throttled_response(stream, 4096, Duration::from_millis(10))
            });
            let (stream, _) = listener.accept().await.expect("accept the reader");
            let config = Http1Config {
                allowed_hosts: HostPolicy::allow_list(vec!["localhost".to_owned()]),
                idle_timeout: Some(idle),
                keep_alive: false,
                ..Http1Config::default()
            };
            let server = Http1StreamingServer::with_config(
                move |_cx, _request| {
                    let body = Arc::clone(&payload);
                    async move { Response::new(200, "OK", body.as_ref().clone()) }
                },
                config,
            );
            let cx = Cx::current().expect("the context of the runtime");
            // The connection closes with its end, so the reader ends too.
            let outcome = server.serve(&cx, stream).await.map(drop);
            let body = match (outcome, reader.join().expect("the reader")) {
                (Ok(()), Ok((raw, _, _))) => {
                    let head = raw.windows(4).position(|part| part == b"\r\n\r\n");
                    Ok(raw[head.expect("a complete head") + 4..].to_vec())
                }
                (outcome, Ok((raw, _, _)) | Err((_, raw, _))) => {
                    Err(format!("cut after {} bytes: {outcome:?}", raw.len()))
                }
            };
            (address.port(), body)
        })
    }

    fn http2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(payload.len()).expect("a short frame");
        let mut frame = length.to_be_bytes()[1..].to_vec();
        frame.extend([kind, flags]);
        frame.extend(stream.to_be_bytes());
        frame.extend(payload);
        frame
    }

    /// A plain HTTP/2 peer. It opens the flow-control windows at once, so that only its slow reads
    /// hold the server's writes back, and allows a frame of `BODY_LEN`: the whole body is one write.
    fn read_over_http2(server: SocketAddr, pace: Duration) -> Result<Vec<u8>, String> {
        const DATA: u8 = 0;
        const HEADERS: u8 = 1;
        const RST_STREAM: u8 = 3;
        const SETTINGS: u8 = 4;
        const GOAWAY: u8 = 7;
        const WINDOW_UPDATE: u8 = 8;
        let largest = u32::try_from(BODY_LEN).expect("a valid size").to_be_bytes();
        // SETTINGS_INITIAL_WINDOW_SIZE and SETTINGS_MAX_FRAME_SIZE.
        let settings = [&[0, 4], &largest[..], &[0, 5], &largest[..]].concat();
        // `GET http /` from HPACK's static table, and the authority as text.
        let head = [&[0x82, 0x86, 0x84, 0x41, 9], &b"localhost"[..]].concat();
        let (end_stream, end_headers) = (1, 4);
        let opening = [
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(),
            http2_frame(SETTINGS, 0, 0, &settings),
            http2_frame(WINDOW_UPDATE, 0, 0, &largest),
            http2_frame(HEADERS, end_stream | end_headers, 1, &head),
        ];

        let mut stream = connect_small_buf_client(server, Duration::from_secs(15));
        stream
            .write_all(&opening.concat())
            .expect("send the request");
        let (mut raw, mut body, mut piece) = (Vec::new(), Vec::new(), [0; 4096]);
        loop {
            while raw.len() >= 9 {
                let length = u32::from_be_bytes([0, raw[0], raw[1], raw[2]]);
                let end = 9 + usize::try_from(length).expect("a frame that fits");
                if raw.len() < end {
                    break;
                }
                let frame: Vec<u8> = raw.drain(..end).collect();
                match (frame[3], frame[4]) {
                    (DATA, flags) => {
                        body.extend_from_slice(&frame[9..]);
                        if flags & end_stream != 0 {
                            return Ok(body);
                        }
                    }
                    (SETTINGS, 0) => stream
                        .write_all(&http2_frame(SETTINGS, 1, 0, &[]))
                        .expect("acknowledge the settings"),
                    (RST_STREAM | GOAWAY, _) => return Err(format!("refused: {frame:?}")),
                    _ => {}
                }
            }
            let end = match stream.read(&mut piece) {
                Ok(0) => "the end".to_owned(),
                Ok(read) => {
                    raw.extend_from_slice(&piece[..read]);
                    std::thread::sleep(pace);
                    continue;
                }
                Err(error) => error.to_string(),
            };
            return Err(format!("cut after {} bytes: {end}", body.len() + raw.len()));
        }
    }

    /// The fourth: the HTTP/2 listener, whose window for a write is fixed at 10 s.
    fn read_from_the_http2_listener(payload: Arc<Vec<u8>>) -> (u16, Result<Vec<u8>, String>) {
        let runtime = RuntimeBuilder::new()
            .worker_threads(2)
            .build()
            .expect("build runtime");
        let handle = runtime.handle();
        runtime.block_on(async move {
            let (tcp_listener, address) = bind_small_buf_listener();
            let hosts = HostPolicy::allow_list(vec!["localhost".to_owned()]);
            let listener = Http2Listener::from_listener(
                tcp_listener,
                move |_request| {
                    let body = Arc::clone(&payload);
                    async move { Response::new(200, "OK", body.as_ref().clone()) }
                },
                Http2ListenerConfig::default().host_policy(hosts),
            );
            let manager = listener.connection_manager().clone();
            let serving = handle
                .clone()
                .try_spawn(async move { listener.run(&handle).await })
                .expect("spawn the listener");
            // At most 4 KiB every 100 ms: at least 12.8 s for the body.
            let reader =
                std::thread::spawn(move || read_over_http2(address, Duration::from_millis(100)));
            while !reader.is_finished() {
                sleep(wall_now(), Duration::from_millis(20)).await;
            }
            let body = reader.join().expect("the reader");
            assert!(manager.begin_drain(Duration::from_secs(1)));
            let _ = serving.await;
            (address.port(), body)
        })
    }

    fn judge_steady_reader(
        step: &str,
        window: Duration,
        serve: impl FnOnce(Arc<Vec<u8>>) -> (u16, Result<Vec<u8>, String>),
    ) {
        let payload = Arc::new(make_payload(BODY_LEN));
        let describe = |body: &[u8]| format!("len={} digest={:#x}", body.len(), fnv1a_64(body));
        let expected = describe(&payload);
        let started = Instant::now();
        let (port, body) = serve(payload);
        let elapsed = started.elapsed();
        let observed = body.map_or_else(|error| error, |body| describe(&body));
        // The text of an I/O error may hold quotes.
        let shown = observed.replace('"', "'");
        emit_row("E2E-HTTP-01", step, port, &expected, &shown, started);
        assert_eq!(observed, expected, "{step}");
        assert!(
            elapsed > window,
            "{step}: {elapsed:?} says nothing about a window of {window:?}"
        );
    }

    #[test]
    fn e2e_http01_steady_slow_reader_of_the_streaming_server_completes() {
        let idle = Duration::from_millis(300);
        judge_steady_reader("h1_streaming_server_whole_response", idle, |payload| {
            read_from_the_streaming_server(payload, idle)
        });
    }

    #[test]
    fn e2e_http01_steady_slow_reader_over_http2_completes() {
        let window = Duration::from_secs(10);
        judge_steady_reader("h2_one_large_frame", window, read_from_the_http2_listener);
    }

    /// E2E-HTTP-02: Stalled reader is cut at `idle_timeout` and trickle reader
    /// with default minimum-rate bound is cut and releases its connection slot.
    #[test]
    fn e2e_http02_stalled_reader_and_trickle_reader_cut_and_release_slots() {
        let payload = Arc::new(make_payload(BODY_LEN));
        let idle = Duration::from_millis(300);

        // --- Part A: Stalled reader (reads 0 bytes) ---
        {
            let started = Instant::now();
            let runtime = RuntimeBuilder::new()
                .worker_threads(2)
                .build()
                .expect("build runtime");
            let handle = runtime.handle();
            let payload_for_handler = Arc::clone(&payload);
            runtime.block_on(async move {
                let (tcp_listener, addr) = bind_small_buf_listener();
                let listener = Http1Listener::from_listener(
                    tcp_listener,
                    move |_req| {
                        let body = Arc::clone(&payload_for_handler);
                        async move { Response::new(200, "OK", body.as_ref().clone()) }
                    },
                    listener_config(idle),
                );
                let manager = listener.connection_manager().clone();
                let in_flight = listener.in_flight_requests();
                let shutdown = listener.shutdown_signal();
                let srv = handle
                    .clone()
                    .try_spawn(async move { listener.run(&handle).await })
                    .expect("spawn stalled listener");

                let mut client = connect_small_buf_client(addr, Duration::from_secs(5));
                client
                    .write_all(b"GET /stalled HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .expect("send GET");

                // Hold socket open without reading; server must cut near `idle`
                // and release connection + request slots.
                let wait_start = Instant::now();
                let mut saw_active = false;
                while wait_start.elapsed() < Duration::from_secs(3) {
                    if !manager.active_connections().is_empty() {
                        saw_active = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert!(saw_active, "server must observe active connection");
                let slots_after = wait_for_zero_slots(&manager, &in_flight, Duration::from_secs(3));
                let cut_elapsed = wait_start.elapsed();
                drop(client);
                let _ = shutdown.begin_drain(Duration::from_secs(1));
                let _ = srv.await;

                emit_row(
                    "E2E-HTTP-02",
                    "stalled_reader_cut",
                    addr.port(),
                    "cut near idle_timeout (<=2s) and slots=(0,0)",
                    &format!("cut_elapsed={cut_elapsed:?} slots_after={slots_after:?}"),
                    started,
                );
                assert_eq!(
                    slots_after,
                    (0, 0),
                    "stalled connection slot must be released"
                );
                assert!(
                    cut_elapsed < Duration::from_secs(2),
                    "stalled reader took too long to cut: {cut_elapsed:?}"
                );
            });
        }

        // --- Part B: Trickle reader (reads 16 bytes every 100 ms = 160 B/s < 240 B/s default) ---
        {
            let started = Instant::now();
            let runtime = RuntimeBuilder::new()
                .worker_threads(2)
                .build()
                .expect("build runtime");
            let handle = runtime.handle();
            let payload_for_handler = Arc::clone(&payload);
            runtime.block_on(async move {
                let (tcp_listener, addr) = bind_small_buf_listener();
                let listener = Http1Listener::from_listener(
                    tcp_listener,
                    move |_req| {
                        let body = Arc::clone(&payload_for_handler);
                        async move { Response::new(200, "OK", body.as_ref().clone()) }
                    },
                    listener_config(idle),
                );
                let manager = listener.connection_manager().clone();
                let in_flight = listener.in_flight_requests();
                let shutdown = listener.shutdown_signal();
                let srv = handle
                    .clone()
                    .try_spawn(async move { listener.run(&handle).await })
                    .expect("spawn trickle listener");

                let stop_client = Arc::new(AtomicBool::new(false));
                let stop_clone = Arc::clone(&stop_client);
                let client_thread = std::thread::spawn(move || {
                    let mut stream = connect_small_buf_client(addr, Duration::from_secs(5));
                    stream
                        .write_all(b"GET /trickle HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .expect("send trickle GET");
                    let mut total = 0usize;
                    let mut buf = [0_u8; 16];
                    while !stop_clone.load(Ordering::Acquire) {
                        match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                total += n;
                                std::thread::sleep(Duration::from_millis(100));
                            }
                            Err(_) => break,
                        }
                    }
                    total
                });

                let wait_start = Instant::now();
                while wait_start.elapsed() < Duration::from_secs(2) {
                    if !manager.active_connections().is_empty() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                let slots_after = wait_for_zero_slots(&manager, &in_flight, Duration::from_secs(4));
                let cut_elapsed = wait_start.elapsed();
                stop_client.store(true, Ordering::Release);
                let client_bytes = client_thread.join().expect("trickle client join");
                let _ = shutdown.begin_drain(Duration::from_secs(1));
                let _ = srv.await;

                emit_row(
                    "E2E-HTTP-02",
                    "trickle_reader_default_rate_bound_cut",
                    addr.port(),
                    "cut before full body and slots=(0,0)",
                    &format!(
                        "cut_elapsed={cut_elapsed:?} client_bytes={client_bytes} slots_after={slots_after:?}"
                    ),
                    started,
                );
                assert_eq!(slots_after, (0, 0), "trickle connection slot must be released");
                assert!(
                    client_bytes < BODY_LEN,
                    "trickle reader must be cut before receiving full {BODY_LEN}-byte body (got {client_bytes})"
                );
                assert!(
                    cut_elapsed < Duration::from_secs(3),
                    "trickle reader took too long to cut: {cut_elapsed:?}"
                );
            });
        }
    }

    /// E2E-HTTP-03: SSE stream of ~20 bytes per interval to an eager reader
    /// stays open across several grace periods; force-close and owner
    /// cancellation immediately interrupt a slow write.
    #[test]
    fn e2e_http03_sse_stays_open_and_force_close_and_cancel_interrupt_slow_write() {
        let idle = Duration::from_millis(250);

        // --- Part A: SSE stream (~22 bytes every 120ms for 10 events = 1.2s = ~5 grace periods) ---
        {
            let started = Instant::now();
            let runtime = RuntimeBuilder::new()
                .worker_threads(2)
                .build()
                .expect("build runtime");
            let handle = runtime.handle();
            runtime.block_on(async move {
                let (tcp_listener, addr) = bind_small_buf_listener();
                let listener = Http1Listener::from_listener_produced(
                    tcp_listener,
                    |_cx, _req| async move {
                        Http1ProducedResponse::chunked(
                            NonZeroUsize::MIN,
                            200,
                            "OK",
                            |producer_cx, mut sender| async move {
                                for idx in 0..10u32 {
                                    let line = format!("data: sse-event-{idx:02}\n\n");
                                    sender.send_chunk(&producer_cx, line.as_bytes()).await?;
                                    if idx < 9 {
                                        let now = asupersync::time::wall_now();
                                        asupersync::time::sleep(now, Duration::from_millis(120))
                                            .await;
                                    }
                                }
                                sender.finish(&producer_cx)?;
                                Ok(sender)
                            },
                        )
                    },
                    listener_config(idle),
                );
                let manager = listener.connection_manager().clone();
                let in_flight = listener.in_flight_requests();
                let shutdown = listener.shutdown_signal();
                let srv = handle
                    .clone()
                    .try_spawn(async move { listener.run_produced(&handle).await })
                    .expect("spawn sse listener");

                let client_thread = std::thread::spawn(move || {
                    let mut stream = connect_small_buf_client(addr, Duration::from_secs(10));
                    stream
                        .write_all(b"GET /sse HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .expect("send SSE GET");
                    read_throttled_response(stream, 4096, Duration::ZERO)
                });

                let client_res = client_thread.join().expect("sse client join");
                let slots_after = wait_for_zero_slots(&manager, &in_flight, Duration::from_secs(3));
                let _ = shutdown.begin_drain(Duration::from_secs(1));
                let _ = srv.await;

                let (raw, elapsed, _reads) = client_res.expect("SSE stream must complete cleanly");
                let split = raw
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .expect("SSE headers");
                let decoded = decode_chunked(&raw[split + 4..]).expect("SSE chunked decode");
                let text = String::from_utf8(decoded).expect("SSE utf8");
                let events = text.matches("data: sse-event-").count();
                emit_row(
                    "E2E-HTTP-03",
                    "sse_eager_reader_multi_grace",
                    addr.port(),
                    "events=10 elapsed>=900ms slots=(0,0)",
                    &format!("events={events} elapsed={elapsed:?} slots_after={slots_after:?}"),
                    started,
                );
                assert_eq!(
                    events, 10,
                    "all 10 SSE events must arrive across multiple grace periods"
                );
                assert!(
                    elapsed >= Duration::from_millis(900),
                    "SSE stream should span several grace periods: {elapsed:?}"
                );
                assert_eq!(slots_after, (0, 0));
            });
        }

        // --- Part B: Force-close interrupts an active slow write ---
        {
            let started = Instant::now();
            let payload = Arc::new(make_payload(BODY_LEN));
            let runtime = RuntimeBuilder::new()
                .worker_threads(2)
                .build()
                .expect("build runtime");
            let handle = runtime.handle();
            runtime.block_on(async move {
                let (tcp_listener, addr) = bind_small_buf_listener();
                let listener = Http1Listener::from_listener(
                    tcp_listener,
                    move |_req| {
                        let body = Arc::clone(&payload);
                        async move { Response::new(200, "OK", body.as_ref().clone()) }
                    },
                    listener_config(Duration::from_secs(5)),
                );
                let manager = listener.connection_manager().clone();
                let in_flight = listener.in_flight_requests();
                let shutdown = listener.shutdown_signal();
                let srv = handle
                    .clone()
                    .try_spawn(async move { listener.run(&handle).await })
                    .expect("spawn force-close listener");

                let client_thread = std::thread::spawn(move || {
                    let mut stream = connect_small_buf_client(addr, Duration::from_secs(5));
                    stream
                        .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .expect("send slow GET");
                    read_throttled_response(stream, 2048, Duration::from_millis(25))
                });

                // Wait until transfer is in-flight, then force-close.
                let now = asupersync::time::wall_now();
                asupersync::time::sleep(now, Duration::from_millis(200)).await;
                let force_at = Instant::now();
                let _ = shutdown.begin_drain(Duration::from_millis(1));
                let _ = shutdown.begin_force_close();
                let _ = srv.await;
                let stop_elapsed = force_at.elapsed();
                let _ = client_thread.join();
                let slots_after = (
                    manager.active_connections().len(),
                    in_flight.load(Ordering::Acquire),
                );
                emit_row(
                    "E2E-HTTP-03",
                    "force_close_interrupts_slow_write",
                    addr.port(),
                    "stop_elapsed<1s slots=(0,0)",
                    &format!("stop_elapsed={stop_elapsed:?} slots_after={slots_after:?}"),
                    started,
                );
                assert!(
                    stop_elapsed < Duration::from_secs(1),
                    "force-close must interrupt slow write promptly: {stop_elapsed:?}"
                );
                assert_eq!(slots_after, (0, 0));
            });
        }

        // --- Part C: Owner cancellation interrupts an active slow write ---
        {
            let started = Instant::now();
            let payload = Arc::new(make_payload(BODY_LEN));
            let runtime = RuntimeBuilder::new()
                .worker_threads(2)
                .build()
                .expect("build runtime");
            let handle = runtime.handle();
            runtime.block_on(async move {
                let (tcp_listener, addr) = bind_small_buf_listener();
                let owner_cx = Cx::current().expect("runtime owner cx");
                let cancel_cx = owner_cx.clone();
                let body_for_handler = Arc::clone(&payload);
                let client_thread = std::thread::spawn(move || {
                    let mut stream = connect_small_buf_client(addr, Duration::from_secs(5));
                    stream
                        .write_all(b"GET /cancel HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .expect("send cancel GET");
                    read_throttled_response(stream, 2048, Duration::from_millis(25))
                });
                let (stream, _) = tcp_listener.accept().await.expect("accept cancel conn");
                let server = Http1Server::with_config(
                    move |_req| {
                        let body = Arc::clone(&body_for_handler);
                        async move { Response::new(200, "OK", body.as_ref().clone()) }
                    },
                    Http1Config {
                        allowed_hosts: HostPolicy::allow_list(vec!["localhost".to_owned()]),
                        idle_timeout: Some(Duration::from_secs(5)),
                        keep_alive: false,
                        ..Http1Config::default()
                    },
                );
                let cancel_task = handle
                    .try_spawn(async move {
                        let now = asupersync::time::wall_now();
                        asupersync::time::sleep(now, Duration::from_millis(200)).await;
                        cancel_cx.cancel_with(
                            asupersync::types::CancelKind::User,
                            Some("test owner cancel during slow write"),
                        );
                    })
                    .expect("spawn canceller");
                let serve_start = Instant::now();
                let res = server.serve_owned(&owner_cx, stream).await;
                let elapsed = serve_start.elapsed();
                cancel_task.await;
                let _ = client_thread.join();

                let is_interrupted = matches!(
                    &res,
                    Err(asupersync::http::h1::HttpError::Io(io_err))
                        if io_err.kind() == ErrorKind::Interrupted
                );
                emit_row(
                    "E2E-HTTP-03",
                    "owner_cancel_interrupts_slow_write",
                    addr.port(),
                    "Interrupted within 1s",
                    &format!("is_interrupted={is_interrupted} elapsed={elapsed:?} res={res:?}"),
                    started,
                );
                assert!(
                    is_interrupted,
                    "owner cancel must interrupt slow write with Interrupted, got: {res:?}"
                );
                assert!(
                    elapsed < Duration::from_secs(1),
                    "owner cancel took too long: {elapsed:?}"
                );
                let _ = std::any::type_name::<AsyncTcpStream>();
            });
        }
    }
}

/// The small pieces of a message leave at once (`E2E-HTTP-10`).
///
/// Each connection carries one exchange after another. Its receiver then delays
/// acknowledgements, on Linux by 40 ms, and with Nagle's algorithm on, the
/// second of two small writes waits for one. No other row here notices that:
/// every byte arrives in the end. A streamed HTTP/1.1 response has no row, since
/// its server closes the connection after it, and the first acknowledgements of
/// a connection are not delayed.
mod bi2462_305_small_pieces_e2e {
    use asupersync::Cx;
    use asupersync::bytes::{Bytes, BytesCursor};
    use asupersync::http::h1::server::HostPolicy;
    use asupersync::http::h1::types::{Request, Response};
    use asupersync::http::h2::Http2SessionConfig;
    use asupersync::http::h2::client::Http2Client;
    use asupersync::http::h2::listener::{
        Http2Listener, Http2ListenerConfig, Http2ProducedResponse,
    };
    use asupersync::http::{Body, Frame, HttpClient};
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::time::{Sleep, sleep, wall_now};
    use std::convert::Infallible;
    use std::future::{Future, poll_fn};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::num::NonZeroUsize;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    const EXCHANGES: usize = 50;
    const PIECES: usize = 4;
    const PIECE: &[u8] = b"a small piece\n";
    const PAUSE: Duration = Duration::from_millis(2);
    /// More than the pauses of an exchange, less than one delayed acknowledgement.
    const LIMIT: Duration = Duration::from_millis(25);

    fn row(step: &str, port: u16, expected: &str, observed: &str, started: Instant) {
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        println!(
            "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.305\",\
             \"scenario_id\":\"E2E-HTTP-10\",\"step\":\"{step}\",\"commit\":\"{commit}\",\
             \"port\":{port},\"expected_outcome\":\"{expected}\",\
             \"observed_outcome\":\"{observed}\",\"duration_ms\":{}}}",
            started.elapsed().as_millis()
        );
    }

    fn judge(step: &str, port: u16, mut times: Vec<Duration>, started: Instant) {
        assert_eq!(times.len(), EXCHANGES);
        times.sort_unstable();
        let (median, slowest) = (times[EXCHANGES / 2], times[EXCHANGES - 1]);
        let measured = format!("median {median:?}, slowest {slowest:?} of {EXCHANGES} exchanges");
        row(
            &format!("{step}, time"),
            port,
            "a measurement",
            &measured,
            started,
        );
        let observed = if median < LIMIT {
            "at once"
        } else {
            "held back"
        };
        row(step, port, "at once", observed, started);
        assert!(
            median < LIMIT,
            "{step}: {PIECES} pieces, {PAUSE:?} apart: {measured}"
        );
    }

    fn hosts() -> HostPolicy {
        HostPolicy::allow_list(vec!["127.0.0.1".to_owned()])
    }

    /// An upload of `PIECES` pieces, `PAUSE` apart.
    struct Pieces {
        sent: usize,
        pause: Pin<Box<Sleep>>,
    }

    impl Pieces {
        fn new() -> Self {
            Self {
                sent: 0,
                pause: Box::pin(sleep(wall_now(), Duration::ZERO)),
            }
        }
    }

    impl Body for Pieces {
        type Data = BytesCursor;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<BytesCursor>, Infallible>>> {
            let this = self.get_mut();
            if this.sent == PIECES {
                return Poll::Ready(None);
            }
            if this.sent > 0 && this.pause.as_mut().poll(task).is_pending() {
                return Poll::Pending;
            }
            this.sent += 1;
            this.pause = Box::pin(sleep(wall_now(), PAUSE));
            let piece = BytesCursor::new(Bytes::from_static(PIECE));
            Poll::Ready(Some(Ok(Frame::Data(piece))))
        }
    }

    /// A plain server that answers all uploads on one connection and never
    /// holds its own bytes back.
    fn answer_uploads(listener: &TcpListener) {
        let (mut stream, _) = listener.accept().expect("accept the client");
        stream.set_nodelay(true).expect("set the option");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("set the read limit");
        let (mut request, mut buffer) = (Vec::new(), [0; 4096]);
        for answered in 0..EXCHANGES {
            request.clear();
            while !request.ends_with(b"\r\n0\r\n\r\n") {
                let read = stream.read(&mut buffer).expect("read the upload");
                assert_ne!(read, 0, "the connection ended after {answered} uploads");
                request.extend_from_slice(&buffer[..read]);
            }
            let pieces = request
                .windows(PIECE.len())
                .filter(|part| *part == PIECE)
                .count();
            assert_eq!(pieces, PIECES);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("answer the upload");
        }
    }

    #[test]
    fn e2e_http10_http1_uploads_in_pieces_are_not_held_back() {
        let started = Instant::now();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the server");
        let port = listener.local_addr().expect("the bound address").port();
        let server = std::thread::spawn(move || answer_uploads(&listener));
        let runtime = RuntimeBuilder::new()
            .worker_threads(2)
            .build()
            .expect("build runtime");
        let times = runtime.block_on(async move {
            let cx = Cx::current().expect("the context of the runtime");
            let client = HttpClient::builder().build();
            let mut times = Vec::new();
            for _ in 0..EXCHANGES {
                let sent = Instant::now();
                let mut response = client
                    .post(format!("http://127.0.0.1:{port}/pieces"))
                    .send_with_body(&cx, Pieces::new())
                    .await
                    .expect("the head of the response");
                assert_eq!(response.head.status, 200);
                // Only a response that was read to its end gives the connection back.
                while let Some(frame) =
                    poll_fn(|task| Pin::new(&mut response.body).poll_frame(task)).await
                {
                    frame.expect("the body of the response");
                }
                times.push(sent.elapsed());
            }
            times
        });
        server.join().expect("one connection for all uploads");
        judge("HTTP/1.1 uploads", port, times, started);
    }

    /// The library on both sides, over one HTTP/2 session.
    ///
    /// With `together`, an exchange is several requests, sent one shortly after the other, and the
    /// server answers none of them before it has them all.
    fn over_http2(together: bool) -> (u16, Vec<Duration>) {
        let runtime = RuntimeBuilder::new()
            .worker_threads(2)
            .build()
            .expect("build runtime");
        let handle = runtime.handle();
        let arrived = Arc::new(AtomicUsize::new(0));
        runtime.block_on(async move {
            let listener = Http2Listener::bind_produced_with_config(
                "127.0.0.1:0",
                move |request: Request| {
                    let arrived = Arc::clone(&arrived);
                    async move {
                        if request.uri == "/together" {
                            let earlier = arrived.fetch_add(1, Ordering::SeqCst);
                            let all = (earlier / PIECES + 1) * PIECES;
                            while arrived.load(Ordering::SeqCst) < all {
                                sleep(wall_now(), Duration::from_millis(1)).await;
                            }
                            let answer = Response::new(200, "OK", PIECE);
                            return Http2ProducedResponse::buffered(answer);
                        }
                        Http2ProducedResponse::streaming(
                            Response::new(200, "OK", Vec::new()),
                            NonZeroUsize::MIN,
                            NonZeroUsize::new(1024).expect("not zero"),
                            |cx, mut sender| async move {
                                for piece in 0..PIECES {
                                    if piece > 0 {
                                        sleep(wall_now(), PAUSE).await;
                                    }
                                    sender.send_chunk(&cx, PIECE).await?;
                                }
                                sender.finish(&cx)?;
                                Ok(sender)
                            },
                        )
                    }
                },
                Http2ListenerConfig::default().host_policy(hosts()),
            )
            .await
            .expect("bind the listener");
            let port = listener.local_addr().expect("the bound address").port();
            let manager = listener.connection_manager().clone();
            let server_handle = handle.clone();
            let serving = handle
                .try_spawn(async move { listener.run_produced(&server_handle).await })
                .expect("spawn the listener");

            let cx = Cx::current().expect("the context of the runtime");
            let origin = format!("http://127.0.0.1:{port}");
            let (session, driver) = Http2Client::new()
                .timeout(Duration::from_secs(10))
                .connect_session(&cx, format!("{origin}/"), Http2SessionConfig::default())
                .await
                .expect("open the session");
            let driver = handle.try_spawn(driver).expect("spawn the driver");
            let mut times = Vec::new();
            for _ in 0..EXCHANGES {
                let sent = Instant::now();
                if together {
                    let mut requests = Vec::new();
                    for _ in 0..PIECES {
                        let request = session.get(format!("{origin}/together"));
                        let request = handle.try_spawn(async move {
                            let cx = Cx::current().expect("the context of a request");
                            request.send(&cx).await.expect("the response").status
                        });
                        requests.push(request.expect("spawn a request"));
                        sleep(wall_now(), PAUSE).await;
                    }
                    for request in requests {
                        assert_eq!(request.await, 200);
                    }
                } else {
                    let response = session
                        .get(format!("{origin}/pieces"))
                        .send(&cx)
                        .await
                        .expect("the response in pieces");
                    assert_eq!(response.status, 200);
                    assert_eq!(response.body.as_ref(), PIECE.repeat(PIECES).as_slice());
                }
                times.push(sent.elapsed());
            }
            session.close();
            let _ = driver.await;
            assert!(manager.begin_drain(Duration::from_secs(1)));
            let _ = serving.await;
            (port, times)
        })
    }

    #[test]
    fn e2e_http10_an_http2_response_in_pieces_is_not_held_back() {
        let started = Instant::now();
        let (port, times) = over_http2(false);
        judge("HTTP/2 response", port, times, started);
    }

    #[test]
    fn e2e_http10_http2_requests_in_a_row_are_not_held_back() {
        let started = Instant::now();
        let (port, times) = over_http2(true);
        judge("HTTP/2 requests", port, times, started);
    }
}

/// Companion scenario for `asupersync-bi2462.310` (`E2E-HTTP-11`).
///
/// The deadline of a request passes while its client has gone silent in the middle of an upload,
/// or shortly before its handler starts to answer. Every HTTP/1.1 server then owes the client the
/// documented 503 with `ASUP-E501`.
mod bi2462_310_answer_to_a_deadline_e2e {
    use asupersync::Cx;
    use asupersync::bytes::Buf;
    use asupersync::http::body::Body;
    use asupersync::http::h1::server::{
        HostPolicy, Http1Config, Http1StreamingConfig, Http1StreamingServer,
    };
    use asupersync::http::h1::stream::{Http1ProducedResponse, StreamingServerRequest};
    use asupersync::http::h1::types::Response;
    use asupersync::net::TcpListener as AsyncTcpListener;
    use asupersync::runtime::RuntimeBuilder;
    use std::future::poll_fn;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::num::NonZeroUsize;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const DEADLINE: Duration = Duration::from_secs(1);
    /// Bounds a failed run. No result depends on it.
    const LIMIT: Duration = Duration::from_secs(30);

    #[derive(Clone, Copy)]
    enum Server {
        Plain,
        Owned,
        Produced,
        ProducedOwned,
    }

    /// What the request does when its deadline passes.
    #[derive(Clone, Copy, PartialEq)]
    enum When {
        /// The handler waits for the rest of an upload whose client has gone silent.
        Upload,
        /// The handler notices the deadline and then starts its answer.
        LateAnswer,
        /// The control: the answer comes in time.
        InTime,
    }

    struct Case {
        name: &'static str,
        server: Server,
        when: When,
        answer: &'static str,
    }

    const REFUSED: &str = "503 with ASUP-E501";
    const ANSWERED: &str = "200 of the handler";

    const fn case(name: &'static str, server: Server, when: When) -> Case {
        let answer = match when {
            When::InTime => ANSWERED,
            When::Upload | When::LateAnswer => REFUSED,
        };
        Case {
            name,
            server,
            when,
            answer,
        }
    }

    static CASES: [Case; 10] = [
        case("upload, plain", Server::Plain, When::Upload),
        case("upload, owned", Server::Owned, When::Upload),
        case("upload, produced", Server::Produced, When::Upload),
        case(
            "upload, owned produced",
            Server::ProducedOwned,
            When::Upload,
        ),
        case("late answer, produced", Server::Produced, When::LateAnswer),
        case(
            "late answer, owned produced",
            Server::ProducedOwned,
            When::LateAnswer,
        ),
        case("in time, plain", Server::Plain, When::InTime),
        case("in time, owned", Server::Owned, When::InTime),
        case("in time, produced", Server::Produced, When::InTime),
        case(
            "in time, owned produced",
            Server::ProducedOwned,
            When::InTime,
        ),
    ];

    /// The part of every handler before its answer. Sets `reached` in the situation of the case.
    async fn work(cx: Cx, mut request: StreamingServerRequest, when: When, reached: &AtomicBool) {
        match when {
            When::Upload => {
                let mut taken = 0;
                let ended = loop {
                    match poll_fn(|task| Pin::new(&mut request.body).poll_frame(task)).await {
                        Some(Ok(frame)) => {
                            taken += frame.data_ref().map_or(0, Buf::remaining);
                        }
                        Some(Err(_)) => break true,
                        None => break false,
                    }
                };
                reached.store(ended && taken == 5, Ordering::SeqCst);
            }
            When::LateAnswer => {
                cx.cancelled().await;
                reached.store(true, Ordering::SeqCst);
            }
            When::InTime => reached.store(!cx.is_cancel_requested(), Ordering::SeqCst),
        }
    }

    /// The client. Sends its request, says nothing more and reads until the server ends the
    /// connection.
    fn ask(port: u16, when: When) -> String {
        let mut peer = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        peer.set_read_timeout(Some(LIMIT))
            .expect("set the read limit");
        let request: &[u8] = if when == When::Upload {
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nfirst"
        } else {
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        };
        peer.write_all(request).expect("send the request");
        let mut answer = Vec::new();
        let end = peer.read_to_end(&mut answer);
        let answer = String::from_utf8_lossy(&answer).into_owned();
        match end {
            Ok(_) => answer,
            Err(error) => format!("{error}, after {answer:?}"),
        }
    }

    /// One connection to a server of its own. Returns the port, whether the handler was in the
    /// situation of the case, and what the client has read.
    fn exchange(case: &Case, workers: usize) -> (u16, bool, String) {
        let builder = if workers == 1 {
            RuntimeBuilder::current_thread()
        } else {
            RuntimeBuilder::new().worker_threads(workers)
        };
        let runtime = builder.build().expect("build runtime");
        let (server, when) = (case.server, case.when);
        runtime.block_on(async move {
            let listener = AsyncTcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind the listener");
            let port = listener.local_addr().expect("an address").port();
            let client = std::thread::spawn(move || ask(port, when));
            let (socket, _) = listener.accept().await.expect("accept the client");
            let deadline = if when == When::InTime {
                LIMIT
            } else {
                DEADLINE
            };
            let config = Http1StreamingConfig::from(
                Http1Config::default()
                    .host_policy(HostPolicy::allow_list(vec!["localhost".to_owned()]))
                    .request_timeout(Some(deadline)),
            );
            let reached = Arc::new(AtomicBool::new(false));
            let seen = Arc::clone(&reached);
            let cx = Cx::current().expect("the context of the runtime");
            let connection = if matches!(server, Server::Plain | Server::Owned) {
                let handler = move |cx: Cx, request: StreamingServerRequest| {
                    let seen = Arc::clone(&seen);
                    async move {
                        work(cx, request, when, &seen).await;
                        Response::new(200, "OK", b"an answer".to_vec())
                    }
                };
                let http = Http1StreamingServer::with_config(handler, config);
                cx.spawn(move |cx| async move {
                    if matches!(server, Server::Owned) {
                        http.serve_owned(&cx, socket).await.is_ok()
                    } else {
                        http.serve(&cx, socket).await.is_ok()
                    }
                })
            } else {
                let handler = move |cx: Cx, request: StreamingServerRequest| {
                    let seen = Arc::clone(&seen);
                    async move {
                        work(cx, request, when, &seen).await;
                        Http1ProducedResponse::chunked(
                            NonZeroUsize::MIN,
                            200,
                            "OK",
                            |cx, mut sender| async move {
                                sender.send_chunk(&cx, b"an answer").await?;
                                sender.finish(&cx)?;
                                Ok(sender)
                            },
                        )
                    }
                };
                let http = Http1StreamingServer::with_config_produced(handler, config);
                cx.spawn(move |cx| async move {
                    if matches!(server, Server::ProducedOwned) {
                        http.serve_produced_owned(&cx, socket).await.is_ok()
                    } else {
                        http.serve_produced(&cx, socket).await.is_ok()
                    }
                })
            };
            let mut connection = connection.expect("spawn the connection");
            connection.join(&cx).await.expect("the connection ends");
            let answer = client.join().expect("the client");
            (port, reached.load(Ordering::SeqCst), answer)
        })
    }

    /// Prints the row of one exchange and says whether it is as expected.
    fn run(case: &Case, workers: usize) -> Result<(), String> {
        let started = Instant::now();
        let (port, reached, answer) = exchange(case, workers);
        let one = answer.matches("HTTP/1.1 ").count() == 1;
        let observed = if !reached {
            "not in the situation of the case"
        } else if one && answer.starts_with("HTTP/1.1 503 ") && answer.contains("[ASUP-E501]") {
            REFUSED
        } else if one && answer.starts_with("HTTP/1.1 200 ") && answer.contains("an answer") {
            ANSWERED
        } else if answer.is_empty() {
            "closed without an answer"
        } else {
            answer.lines().next().unwrap_or_default()
        };
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        println!(
            "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.310\",\
             \"scenario_id\":\"E2E-HTTP-11\",\"step\":\"{}, {workers} workers\",\
             \"commit\":\"{commit}\",\"port\":{port},\"expected_outcome\":\"{}\",\
             \"observed_outcome\":\"{observed}\",\"duration_ms\":{}}}",
            case.name,
            case.answer,
            started.elapsed().as_millis()
        );
        if observed == case.answer {
            Ok(())
        } else {
            Err(format!(
                "{}, {workers} workers: {observed}, client read {answer:?}",
                case.name
            ))
        }
    }

    #[test]
    fn e2e_http11_a_request_whose_deadline_passes_is_answered_with_503() {
        let failed: Vec<String> = std::thread::scope(|scope| {
            let runs: Vec<_> = CASES
                .iter()
                .flat_map(|case| [1, 2].map(|workers| scope.spawn(move || run(case, workers))))
                .collect();
            runs.into_iter()
                .filter_map(|run| run.join().expect("a run ends").err())
                .collect()
        });
        assert!(failed.is_empty(), "{failed:#?}");
    }
}

/// Companion scenario for `asupersync-bi2462.204.2` (`E2E-HTTP-06`).
///
/// A client uploads 100 MB to a handler that reads through a streaming
/// extractor, and the request is cancelled on the way. The server runs in a
/// child process. It logs why the request body ended, and counts what it still
/// reads of an HTTP/1.1 upload; over HTTP/2 the client counts what it may send.
#[cfg(all(feature = "http2-streaming", feature = "tracing-integration"))]
mod bi2462_204_2_cancelled_upload_e2e {
    use super::Owned;
    use asupersync::Cx;
    use asupersync::http::h1::codec::HttpError;
    use asupersync::http::h1::server::{
        HostPolicy, Http1Config, Http1StreamingConfig, Http1StreamingServer,
    };
    use asupersync::http::h1::stream::StreamingServerRequest;
    use asupersync::http::h2::listener::{Http2Listener, Http2StreamingListenerConfig};
    use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
    use asupersync::net::{TcpListener as AsyncTcpListener, TcpStream as AsyncTcpStream};
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::types::CancelKind;
    use asupersync::web::extract::{BodyLimits, Json};
    use asupersync::web::multipart::{
        MultipartLimits, StreamingMultipart, StreamingMultipartError,
    };
    use asupersync::web::{AsyncCxFnHandler1, FnHandler, RequestBodyPolicy, Router, get, post};
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::pin::Pin;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock, mpsc};
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    const CASE: &str = "ASUPERSYNC_CANCELLED_UPLOAD_CASE";
    const WHOLE: usize = 100 * 1024 * 1024;
    /// What the server has taken when the request is cancelled.
    const FIRST: usize = 4 * 1024 * 1024;
    /// One read of the HTTP/1.1 server.
    const READ: usize = 8 * 1024;
    /// The credit of an HTTP/2 stream.
    const CREDIT: usize = 65_535;
    const DEADLINE: Duration = Duration::from_secs(3);
    /// Bounds a failed run. No result depends on it.
    const LIMIT: Duration = Duration::from_secs(30);

    #[derive(Clone, Copy, PartialEq)]
    enum Protocol {
        /// `Http1StreamingServer::serve`, behind `Http1Listener::run_streaming`.
        Http1,
        /// `serve_owned`, behind `run_streaming_owned_in`.
        Http1Owned,
        /// `serve_produced`, behind `run_produced`.
        Http1Produced,
        /// `serve_produced_owned`, behind `run_produced_owned_in`.
        Http1ProducedOwned,
        Http2,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum End {
        Deadline,
        Cancelled,
        /// The handler answers without a look at the body.
        Dropped,
    }

    struct Case {
        name: &'static str,
        protocol: Protocol,
        route: &'static str,
        end: End,
    }

    static CASES: [Case; 12] = [
        case(
            "HTTP/1.1 JSON deadline",
            Protocol::Http1,
            "/json",
            End::Deadline,
        ),
        case(
            "HTTP/1.1 parts cancelled",
            Protocol::Http1,
            "/parts",
            End::Cancelled,
        ),
        case(
            "HTTP/1.1 owned parts deadline",
            Protocol::Http1Owned,
            "/parts",
            End::Deadline,
        ),
        case(
            "HTTP/1.1 owned JSON cancelled",
            Protocol::Http1Owned,
            "/json",
            End::Cancelled,
        ),
        case(
            "HTTP/1.1 produced JSON deadline",
            Protocol::Http1Produced,
            "/json",
            End::Deadline,
        ),
        case(
            "HTTP/1.1 produced parts cancelled",
            Protocol::Http1Produced,
            "/parts",
            End::Cancelled,
        ),
        case(
            "HTTP/1.1 owned produced parts deadline",
            Protocol::Http1ProducedOwned,
            "/parts",
            End::Deadline,
        ),
        case(
            "HTTP/1.1 owned produced JSON cancelled",
            Protocol::Http1ProducedOwned,
            "/json",
            End::Cancelled,
        ),
        case("HTTP/1.1 dropped", Protocol::Http1, "/drop", End::Dropped),
        case(
            "HTTP/2 JSON deadline",
            Protocol::Http2,
            "/json",
            End::Deadline,
        ),
        case(
            "HTTP/2 parts cancelled",
            Protocol::Http2,
            "/parts",
            End::Cancelled,
        ),
        case("HTTP/2 dropped", Protocol::Http2, "/drop", End::Dropped),
    ];

    const fn case(name: &'static str, protocol: Protocol, route: &'static str, end: End) -> Case {
        Case {
            name,
            protocol,
            route,
            end,
        }
    }

    impl Case {
        fn content_type(&self) -> &'static str {
            match self.route {
                "/parts" => "multipart/form-data; boundary=part",
                _ => "application/json",
            }
        }

        /// The start of a body that goes on with one long text.
        fn opening(&self) -> &'static [u8] {
            match self.route {
                "/parts" => {
                    b"--part\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\n"
                }
                _ => b"{\"text\":\"",
            }
        }
    }

    /// The connection of an upload. After its first part no byte arrives until the request is
    /// cancelled, so that the handler and the server both wait at that moment; then the client's
    /// next bytes are there at once. The cancellation wakes the request, so this needs no waker.
    struct Upload {
        inner: AsyncTcpStream,
        request: Arc<OnceLock<Cx>>,
        pauses: bool,
        paused: Arc<AtomicBool>,
        read: Arc<AtomicUsize>,
        read_after: Arc<AtomicUsize>,
    }

    impl AsyncRead for Upload {
        fn poll_read(
            mut self: Pin<&mut Self>,
            task: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let cancelled = self.request.get().is_some_and(Cx::is_cancel_requested);
            if self.pauses && !cancelled && self.read.load(Ordering::SeqCst) >= FIRST {
                self.paused.store(true, Ordering::SeqCst);
                return Poll::Pending;
            }
            let before = buffer.filled().len();
            let result = Pin::new(&mut self.inner).poll_read(task, buffer);
            let count = buffer.filled().len() - before;
            self.read.fetch_add(count, Ordering::SeqCst);
            if cancelled {
                self.read_after.fetch_add(count, Ordering::SeqCst);
            }
            result
        }
    }

    impl AsyncWrite for Upload {
        fn poll_write(
            mut self: Pin<&mut Self>,
            task: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(task, bytes)
        }

        fn poll_flush(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(task)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(task)
        }
    }

    fn router(request: Arc<OnceLock<Cx>>) -> Router {
        let limits = RequestBodyPolicy::new()
            .max_total_body_size(2 * WHOLE)
            .body_limits(BodyLimits::new().max_json_body_size(2 * WHOLE))
            .multipart_limits(
                MultipartLimits::new()
                    .max_total_size(2 * WHOLE)
                    .max_part_body_size(2 * WHOLE),
            );
        Router::new()
            .without_default_trace()
            .with_server_body_policy(limits)
            .route(
                "/json",
                post(AsyncCxFnHandler1::<_, Json<serde_json::Value>>::new(
                    |_cx: Cx, _body: Json<serde_json::Value>| async { "complete" },
                )),
            )
            .route(
                "/parts",
                post(AsyncCxFnHandler1::<_, StreamingMultipart>::new(
                    |cx: Cx, mut parts: StreamingMultipart| async move {
                        while let Some(mut part) = parts.next_field(&cx).await? {
                            while part.next_chunk(&cx).await?.is_some() {}
                        }
                        Ok::<_, StreamingMultipartError>("complete")
                    },
                )),
            )
            .route("/drop", post(FnHandler::new(|| "accepted")))
            .route(
                "/cancel",
                get(FnHandler::new(move || {
                    cancel(&request);
                    "cancelled"
                })),
            )
    }

    fn cancel(request: &OnceLock<Cx>) {
        request
            .get()
            .expect("the upload runs")
            .cancel_with(CancelKind::User, Some("the upload is not wanted any more"));
    }

    fn ended<T>(connection: Result<T, HttpError>) -> String {
        connection.map_or_else(|error| format!("{error:?}"), |_| "whole".to_owned())
    }

    /// The child process.
    fn serve(name: &str) {
        let case = CASES
            .iter()
            .find(|case| case.name == name)
            .expect("a case of this module");
        tracing_subscriber::fmt()
            .with_env_filter("asupersync::http=debug")
            .with_ansi(false)
            .with_writer(io::stdout)
            .init();
        let runtime = RuntimeBuilder::new()
            .worker_threads(2)
            .build()
            .expect("build runtime");
        let handle = runtime.handle();
        runtime.block_on(async move {
            let request = Arc::new(OnceLock::new());
            let deadline = (case.end == End::Deadline).then_some(DEADLINE);
            let hosts = HostPolicy::allow_list(vec!["localhost".to_owned()]);
            let router = router(Arc::clone(&request));
            if case.protocol == Protocol::Http2 {
                let mut config = Http2StreamingListenerConfig::default();
                config.listener = config
                    .listener
                    .host_policy(hosts)
                    .request_timeout(deadline)
                    .max_body_size(2 * WHOLE);
                let (handler, config) = router.into_http2_streaming_parts(config);
                let handler = move |head: StreamingServerRequest| {
                    let (handler, request) = (handler.clone(), Arc::clone(&request));
                    async move {
                        // The first request is the upload.
                        let _ = request.set(Cx::current().expect("the context of a request"));
                        handler(head).await
                    }
                };
                let listener =
                    Http2Listener::bind_streaming_with_config("127.0.0.1:0", handler, config)
                        .await
                        .expect("bind the listener");
                println!("port={}", listener.local_addr().expect("an address").port());
                // Until the parent ends this process.
                listener.run_streaming(&handle).await.expect("serve");
                return;
            }

            let config = Http1Config::default()
                .host_policy(hosts)
                .request_timeout(deadline)
                .max_body_size(2 * WHOLE);
            // The control reads its answer although the rest of the upload is refused.
            let config = Http1StreamingConfig::from(config)
                .preserve_response_on_drain_failure(case.end == End::Dropped);
            let paused = Arc::new(AtomicBool::new(false));
            let read = Arc::new(AtomicUsize::new(0));
            let read_after = Arc::new(AtomicUsize::new(0));
            let listener = AsyncTcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind the listener");
            println!("port={}", listener.local_addr().expect("an address").port());
            let (inner, _) = listener.accept().await.expect("accept the client");
            let socket = Upload {
                inner,
                request: Arc::clone(&request),
                pauses: case.end != End::Dropped,
                paused: Arc::clone(&paused),
                read: Arc::clone(&read),
                read_after: Arc::clone(&read_after),
            };
            if case.end == End::Cancelled {
                let (request, paused) = (Arc::clone(&request), Arc::clone(&paused));
                std::thread::spawn(move || {
                    while !paused.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    cancel(&request);
                });
            }
            let owned = matches!(
                case.protocol,
                Protocol::Http1Owned | Protocol::Http1ProducedOwned
            );
            let cx = Cx::current().expect("the context of the runtime");
            let connection = if matches!(case.protocol, Protocol::Http1 | Protocol::Http1Owned) {
                let (handler, config) = router.into_http1_streaming_parts(config);
                let handler = move |cx: Cx, head: StreamingServerRequest| {
                    let _ = request.set(cx.clone());
                    handler(cx, head)
                };
                let server = Http1StreamingServer::with_config(handler, config);
                cx.spawn(move |cx| async move {
                    if owned {
                        ended(server.serve_owned(&cx, socket).await)
                    } else {
                        ended(server.serve(&cx, socket).await)
                    }
                })
            } else {
                let (handler, config) = router.into_http1_produced_parts(config);
                let handler = move |cx: Cx, head: StreamingServerRequest| {
                    let _ = request.set(cx.clone());
                    handler(cx, head)
                };
                let server = Http1StreamingServer::with_config_produced(handler, config);
                cx.spawn(move |cx| async move {
                    if owned {
                        ended(server.serve_produced_owned(&cx, socket).await)
                    } else {
                        ended(server.serve_produced(&cx, socket).await)
                    }
                })
            };
            let mut connection = connection.expect("spawn the connection");
            let served = connection.join(&cx).await.expect("the connection ends");
            println!(
                "served={served} paused={} read={} read_after={}",
                paused.load(Ordering::SeqCst),
                read.load(Ordering::SeqCst),
                read_after.load(Ordering::SeqCst),
            );
        });
    }

    /// What the client has seen.
    struct Seen {
        /// Body bytes sent, before and after the server's answer began.
        sent: usize,
        sent_after: usize,
        /// The handler had taken everything sent, and no more credit came after that.
        waited: bool,
        answer: String,
    }

    fn connect(port: u16) -> TcpStream {
        let peer = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        peer.set_nodelay(true).expect("set the option");
        peer.set_read_timeout(Some(LIMIT))
            .expect("set the read limit");
        peer.set_write_timeout(Some(LIMIT))
            .expect("set the write limit");
        peer
    }

    /// Sends until the server closes, and reads the answer meanwhile.
    fn upload_over_http1(case: &Case, port: u16) -> Seen {
        let mut peer = connect(port);
        let mut answers = peer.try_clone().expect("a second handle");
        let answer = std::thread::spawn(move || {
            let mut answer = Vec::new();
            // The server closes while the client still sends, so this may end with a reset.
            let _ = answers.read_to_end(&mut answer);
            String::from_utf8_lossy(&answer).into_owned()
        });
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {}\r\nContent-Length: {WHOLE}\r\n\r\n",
            case.route,
            case.content_type()
        );
        peer.write_all(head.as_bytes()).expect("send the head");
        peer.write_all(case.opening()).expect("send the opening");
        let piece = vec![b'a'; 64 * 1024];
        let mut sent = case.opening().len();
        while sent < WHOLE {
            match peer.write(&piece[..piece.len().min(WHOLE - sent)]) {
                Ok(count) => sent += count,
                Err(_) => break,
            }
        }
        Seen {
            sent,
            sent_after: 0,
            waited: false,
            answer: answer.join().expect("the reader of the answer"),
        }
    }

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(payload.len()).expect("a short frame");
        let mut frame = length.to_be_bytes()[1..].to_vec();
        frame.extend([kind, flags]);
        frame.extend(stream.to_be_bytes());
        frame.extend(payload);
        frame
    }

    /// A header field as text, under a name of HPACK's static table.
    fn field(name: u8, value: &str) -> Vec<u8> {
        let mut field = match name {
            0..=14 => vec![name],
            _ => vec![15, name - 15],
        };
        field.push(u8::try_from(value.len()).expect("a short value"));
        field.extend(value.as_bytes());
        field
    }

    fn word(bytes: &[u8]) -> usize {
        let word = u32::from_be_bytes(bytes.try_into().expect("four bytes"));
        usize::try_from(word).expect("a 64-bit machine")
    }

    /// Sends as far as the server's credit goes, stops after the first part until the answer has
    /// begun, and then uses up the credit it has left.
    fn upload_over_http2(case: &Case, port: u16) -> Seen {
        const DATA: u8 = 0;
        const HEADERS: u8 = 1;
        const RST_STREAM: u8 = 3;
        const SETTINGS: u8 = 4;
        const GOAWAY: u8 = 7;
        const WINDOW_UPDATE: u8 = 8;
        const END_HEADERS: u8 = 4;
        const END_STREAM: u8 = 1;

        // `:method` POST or GET and `:scheme` http by index; `:authority`, `:path`,
        // `content-type` and `content-length` as text.
        let upload = [
            vec![0x83, 0x86],
            field(1, "localhost"),
            field(4, case.route),
            field(31, case.content_type()),
            field(28, &WHOLE.to_string()),
        ];
        let cancel = [vec![0x82, 0x86], field(1, "localhost"), field(4, "/cancel")];
        let mut peer = connect(port);
        let opening = [
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(),
            frame(SETTINGS, 0, 0, &[]),
            frame(HEADERS, END_HEADERS, 1, &upload.concat()),
        ];
        peer.write_all(&opening.concat()).expect("send the request");

        let mut goal = if case.end == End::Dropped {
            WHOLE
        } else {
            FIRST
        };
        let mut seen = Seen {
            sent: 0,
            sent_after: 0,
            waited: false,
            answer: String::new(),
        };
        // Credit granted by the server, of the stream and of the connection.
        let (mut stream, mut connection) = (CREDIT, CREDIT);
        let (mut returned, mut answered) = (0, false);
        'exchange: loop {
            while seen.sent < goal {
                let room = stream.min(connection).saturating_sub(seen.sent);
                let count = room.min(goal - seen.sent).min(16 * 1024);
                if count == 0 {
                    break;
                }
                let mut data = vec![b'a'; count];
                if seen.sent == 0 {
                    data[..case.opening().len()].copy_from_slice(case.opening());
                }
                if peer.write_all(&frame(DATA, 0, 1, &data)).is_err() {
                    break 'exchange;
                }
                seen.sent += count;
                if answered {
                    seen.sent_after += count;
                }
            }
            if !seen.waited && !answered && seen.sent == FIRST && returned == FIRST {
                seen.waited = true;
                if case.end == End::Cancelled {
                    let ends = END_HEADERS | END_STREAM;
                    peer.write_all(&frame(HEADERS, ends, 3, &cancel.concat()))
                        .expect("send the second request");
                }
            }
            let mut head = [0; 9];
            if peer.read_exact(&mut head).is_err() {
                break;
            }
            let mut payload = vec![0; word(&[0, head[0], head[1], head[2]])];
            peer.read_exact(&mut payload).expect("read a frame");
            match (head[3], head[4], word(&head[5..])) {
                (SETTINGS, 0, _) => {
                    for setting in payload.as_chunks::<6>().0 {
                        // SETTINGS_INITIAL_WINDOW_SIZE
                        if setting[..2] == [0, 4] {
                            assert_eq!(word(&setting[2..]), CREDIT, "the default of the listener");
                        }
                    }
                    peer.write_all(&frame(SETTINGS, 1, 0, &[]))
                        .expect("acknowledge the settings");
                }
                (WINDOW_UPDATE, _, 0) => connection += word(&payload),
                (WINDOW_UPDATE, _, 1) => {
                    stream += word(&payload);
                    returned += word(&payload);
                }
                (HEADERS, _, 1) => {
                    answered = true;
                    goal = WHOLE;
                }
                (DATA, _, 1) => seen.answer.push_str(&String::from_utf8_lossy(&payload)),
                (RST_STREAM, _, 1) | (GOAWAY, _, _) => break,
                _ => {}
            }
        }
        seen.waited &= returned == FIRST;
        seen
    }

    /// The first line of the child that `find` accepts.
    fn wait_for<T>(lines: &mpsc::Receiver<String>, find: impl Fn(&str) -> Option<T>) -> T {
        let started = Instant::now();
        let mut read = Vec::new();
        while let Ok(line) = lines.recv_timeout(LIMIT.saturating_sub(started.elapsed())) {
            if let Some(found) = find(&line) {
                return found;
            }
            read.push(line);
        }
        panic!("missing after {:?}: {read:#?}", started.elapsed());
    }

    /// One upload to a server of its own. Prints its row and says whether it is as expected.
    fn run(test: &str, name: &str) -> Result<(), String> {
        let case = CASES
            .iter()
            .find(|case| case.name == name)
            .expect("a case of this module");
        let started = Instant::now();
        let test = format!("bi2462_204_2_cancelled_upload_e2e::{test}");
        let mut child = Owned(
            Command::new(std::env::current_exe().expect("this program"))
                .args(["--exact", test.as_str(), "--nocapture", "--test-threads=1"])
                .env(CASE, name)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start the server"),
        );
        let output = child.0.stdout.take().expect("the output of the server");
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let port = wait_for(&lines, |line| {
            line.split_once("port=")
                .and_then(|(_, port)| port.parse::<u16>().ok())
        });
        let (protocol, seen) = if case.protocol == Protocol::Http2 {
            ("HTTP/2", upload_over_http2(case, port))
        } else {
            ("HTTP/1.1", upload_over_http1(case, port))
        };
        let reason = wait_for(&lines, |line| {
            (line.contains("request body terminated") || line.contains("request body abandoned"))
                .then(|| line.split_once("error=").map(|(_, error)| error.to_owned()))
                .flatten()
        });
        let number = |line: &str, key: &str| {
            line.split_whitespace()
                .find_map(|word| word.strip_prefix(key)?.parse::<usize>().ok())
        };
        let (waited, read, after) = if case.protocol == Protocol::Http2 {
            (seen.waited, seen.sent, seen.sent_after)
        } else {
            wait_for(&lines, |line| {
                let read = number(line, "read=")?;
                let after = number(line, "read_after=")?;
                Some((line.contains("paused=true"), read, after))
            })
        };
        // A handler that takes nothing leaves the whole of what came to the drain, also the part
        // that was on its way before the answer.
        let drained = if case.end == End::Dropped {
            read
        } else {
            after
        };

        let answer = |texts: &[&str]| texts.iter().any(|text| seen.answer.contains(text));
        let (reasons, most, answered): (&[&str], _, _) = match (case.end, case.protocol) {
            // The request's own timer and the server race for the same deadline.
            (End::Deadline, Protocol::Http2) => (
                &[
                    "request body cancelled (Deadline)",
                    "request body cancelled (Timeout)",
                ],
                CREDIT,
                answer(&["ASUP-E501"]),
            ),
            (End::Deadline, _) => (
                &[
                    "request body cancelled (Deadline)",
                    "request body cancelled (Timeout)",
                ],
                READ,
                seen.answer.starts_with("HTTP/1.1 503") && answer(&["ASUP-E501"]),
            ),
            (End::Cancelled, Protocol::Http2) => (
                &["request body cancelled (User)"],
                CREDIT,
                answer(&["multipart request body cancelled"]),
            ),
            (End::Cancelled, _) => (
                &["request body cancelled (User)"],
                READ,
                seen.answer.is_empty(),
            ),
            (End::Dropped, Protocol::Http2) => (
                &["request body consumer dropped"],
                CREDIT,
                answer(&["accepted"]),
            ),
            // The bounded drain has run into its limit of 512 KiB or 8 frames.
            (End::Dropped, _) => (
                &["unread request body exceeds drain bounds"],
                512 * 1024 + READ,
                seen.answer.starts_with("HTTP/1.1 200") && answer(&["accepted"]),
            ),
        };
        let as_expected = reasons.iter().any(|text| reason.starts_with(text))
            && drained <= most
            // The bound for a cancelled upload means something only if a drain goes beyond it.
            && (case.end != End::Dropped || drained > READ)
            && read < WHOLE / 2
            && waited == (case.end != End::Dropped)
            && answered;
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        let expected = format!("{}, at most {most} bytes more", reasons[0]);
        let observed = if as_expected {
            expected.clone()
        } else {
            format!("{reason}, {drained} bytes more")
        };
        println!(
            "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.204.2\",\
             \"scenario_id\":\"E2E-HTTP-06\",\"step\":\"{name}\",\"commit\":\"{commit}\",\
             \"protocol\":\"{protocol}\",\"port\":{port},\"cancel_kind\":\"{reason}\",\
             \"bytes_sent\":{},\"bytes_read\":{read},\"drained_bytes\":{drained},\
             \"expected_outcome\":\"{expected}\",\"observed_outcome\":\"{observed}\",\
             \"duration_ms\":{}}}",
            seen.sent,
            started.elapsed().as_millis()
        );
        if as_expected {
            Ok(())
        } else {
            Err(format!(
                "{name}: {observed}, {read} bytes read, both sides waited: {waited}, answer {:?}",
                seen.answer
            ))
        }
    }

    /// Runs its cases side by side, each with a server process of its own.
    fn judge(test: &str, select: impl Fn(&Case) -> bool) {
        let failed: Vec<String> = std::thread::scope(|scope| {
            let runs: Vec<_> = CASES
                .iter()
                .filter(|case| select(case))
                .map(|case| scope.spawn(move || run(test, case.name)))
                .collect();
            runs.into_iter()
                .filter_map(|run| run.join().expect("a run ends").err())
                .collect()
        });
        assert!(failed.is_empty(), "{failed:#?}");
    }

    #[test]
    fn e2e_http06_a_cancelled_http1_upload_is_read_no_further() {
        if let Ok(name) = std::env::var(CASE) {
            serve(&name);
            return;
        }
        judge(
            "e2e_http06_a_cancelled_http1_upload_is_read_no_further",
            |case| case.protocol != Protocol::Http2 && case.end != End::Dropped,
        );
    }

    #[test]
    fn e2e_http06_a_cancelled_http2_upload_gets_no_more_credit() {
        if let Ok(name) = std::env::var(CASE) {
            serve(&name);
            return;
        }
        judge(
            "e2e_http06_a_cancelled_http2_upload_gets_no_more_credit",
            |case| case.protocol == Protocol::Http2 && case.end != End::Dropped,
        );
    }

    /// The control: nothing is cancelled, the handler does not want the body.
    #[test]
    fn e2e_http06_an_upload_that_its_handler_drops_is_answered() {
        if let Ok(name) = std::env::var(CASE) {
            serve(&name);
            return;
        }
        judge(
            "e2e_http06_an_upload_that_its_handler_drops_is_answered",
            |case| case.end == End::Dropped,
        );
    }
}
