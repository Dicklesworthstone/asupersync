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
