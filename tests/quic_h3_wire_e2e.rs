//! Native QUIC seen from the wire, over real loopback UDP.
//!
//! A relay on plain UDP sockets stands between client and server. It has no
//! keys and moves ciphertext only, like a NAT or an attacker on the path. Its
//! third socket, the stranger, is an address that neither endpoint has met.
//! Bytes are counted at the relay's sockets, not in our own counters.
//!
//! Each scenario prints rows behind `E2E_ROW `, one JSON object per step.
//! Suite: asupersync-bi2462.294.3. Its other scenarios join this file together
//! with the repairs that they prove.

#![cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
// An integration test is its own crate and does not inherit `src/lib.rs`'s
// `recursion_limit`; see tests/quic_h3_live_udp.rs.
#![recursion_limit = "256"]

use asupersync::Cx;
use asupersync::bytes::Bytes;
use asupersync::net::quic_core::{ConnectionId, TransportParameters};
use asupersync::net::quic_native::handshake_driver::{
    QuicHandshakeDriver, client_config, server_config,
};
use asupersync::net::quic_native::{
    ManagedEndpointConfig, ManagedQuicEndpoint, NativeQuicConnectionConfig,
    NativeQuicConnectionError, NativeQuicUdpConnection, PathValidationStats, QuicConnection,
    QuicConnectionState, QuicUdpEndpoint, QuicUdpEndpointConfig, StreamId, StreamTableError,
};
use asupersync::time::{sleep, timeout};
use futures_lite::future::zip;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use std::collections::VecDeque;
use std::future::Future;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const ALPN: &[u8] = b"wire-e2e";
const REQUEST: &[u8] = b"download";
const STREAM: StreamId = StreamId(0);
const DOWNLOAD: usize = 1 << 20;
/// The reply of E2E-QUIC-02 fits one packet, and no other packet is as large.
const REPLY: usize = 600;
/// The client has received this much when its packet leaves from the stranger.
const DETOUR_AFTER: usize = 100_000;
/// How long the stranger collects what it gets, or waits for an answer that
/// must not come.
const SILENCE: Duration = Duration::from_millis(500);
const IDLE: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_millis(5);
const SCENARIO_LIMIT: Duration = Duration::from_secs(40);

// ---------------------------------------------------------------------------
// The relay
// ---------------------------------------------------------------------------

/// What the relay does with the packets that arrive next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// Every packet takes the known path.
    Forward,
    /// The client's next 1-RTT packet after `DETOUR_AFTER` comes from the
    /// stranger, then the client is silent.
    DetourArmed,
    ClientSilent(Instant),
    /// The same detour, but the client stays silent until the test says so.
    LongDetourArmed,
    ClientHeld,
    ReleaseClient,
    /// The server's packets are held back; the one with the reply reaches the
    /// client from the stranger.
    HoldServer,
    StrangerSpoke(Instant),
    /// The stranger has waited long enough. The test looks at the client.
    StrangerHeard,
    /// The same packet follows from the known address, all others stay held.
    DeliverCopy,
    CopyDelivered,
    Release,
    /// After `DETOUR_AFTER` the NAT gives the client a new port for good.
    PortChangeArmed,
    PortChanged,
}

#[derive(Clone, Copy, Debug, Default)]
struct Bytes2Way {
    received: usize,
    sent: usize,
}

#[derive(Clone, Copy, Debug)]
struct Traffic {
    step: Step,
    /// The client's side of the relay: the server's address as it knows it.
    front: Bytes2Way,
    /// The server's side: the client's address as the handshake proved it.
    leg: Bytes2Way,
    stranger: Bytes2Way,
    /// Bytes delivered to the client when the detour or port change began.
    delivered_before: usize,
    /// `front.received` when the copy from the known address went out.
    received_before_copy: usize,
}

struct Relay {
    traffic: Arc<Mutex<Traffic>>,
    front: SocketAddr,
    leg: SocketAddr,
    stranger: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Relay {
    fn start(server: SocketAddr) -> Self {
        let bind = || {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            socket
        };
        let (front, leg, stranger) = (bind(), bind(), bind());
        let traffic = Arc::new(Mutex::new(Traffic {
            step: Step::Forward,
            front: Bytes2Way::default(),
            leg: Bytes2Way::default(),
            stranger: Bytes2Way::default(),
            delivered_before: 0,
            received_before_copy: 0,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        Self {
            front: front.local_addr().unwrap(),
            leg: leg.local_addr().unwrap(),
            stranger: stranger.local_addr().unwrap(),
            thread: Some(std::thread::spawn({
                let (traffic, stop) = (Arc::clone(&traffic), Arc::clone(&stop));
                move || relay(&front, &leg, &stranger, server, &traffic, &stop)
            })),
            traffic,
            stop,
        }
    }

    fn traffic(&self) -> Traffic {
        *self.traffic.lock().unwrap()
    }

    fn set(&self, step: Step) {
        self.traffic.lock().unwrap().step = step;
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let ended = self.thread.take().unwrap().join();
        assert!(
            ended.is_ok() || std::thread::panicking(),
            "the relay failed, so its counts prove nothing"
        );
    }
}

fn receive(socket: &UdpSocket, buffer: &mut [u8]) -> Option<(usize, SocketAddr)> {
    match socket.recv_from(buffer) {
        Ok(received) => Some(received),
        Err(error) if error.kind() == ErrorKind::WouldBlock => None,
        Err(error) => panic!("relay receive: {error}"),
    }
}

fn send(socket: &UdpSocket, count: &mut Bytes2Way, packet: &[u8], to: SocketAddr) {
    assert_eq!(socket.send_to(packet, to).unwrap(), packet.len());
    count.sent += packet.len();
}

/// A short header: application data, no handshake packet.
fn is_one_rtt(packet: &[u8]) -> bool {
    packet.first().is_some_and(|byte| byte & 0x80 == 0)
}

fn relay(
    front: &UdpSocket,
    leg: &UdpSocket,
    stranger: &UdpSocket,
    server: SocketAddr,
    traffic: &Mutex<Traffic>,
    stop: &AtomicBool,
) {
    let mut client = None;
    let mut held = VecDeque::new();
    let mut copy = Vec::new();
    let mut buffer = [0_u8; 2048];
    while !stop.load(Ordering::Acquire) {
        let mut busy = false;
        let mut guard = traffic.lock().unwrap();
        let now = &mut *guard;
        while let Some((length, source)) = receive(front, &mut buffer) {
            busy = true;
            let packet = &buffer[..length];
            client = Some(source);
            now.front.received += length;
            let armed = now.front.sent >= DETOUR_AFTER && is_one_rtt(packet);
            match now.step {
                Step::DetourArmed if armed => {
                    now.delivered_before = now.front.sent;
                    send(stranger, &mut now.stranger, packet, server);
                    now.step = Step::ClientSilent(Instant::now());
                }
                Step::LongDetourArmed if armed => {
                    now.delivered_before = now.front.sent;
                    send(stranger, &mut now.stranger, packet, server);
                    now.step = Step::ClientHeld;
                }
                Step::ClientSilent(_) | Step::ClientHeld => held.push_back(packet.to_vec()),
                Step::PortChangeArmed if armed => {
                    now.delivered_before = now.front.sent;
                    send(stranger, &mut now.stranger, packet, server);
                    now.step = Step::PortChanged;
                }
                Step::PortChanged => send(stranger, &mut now.stranger, packet, server),
                _ => send(leg, &mut now.leg, packet, server),
            }
        }
        while let Some((length, _)) = receive(leg, &mut buffer) {
            busy = true;
            let packet = &buffer[..length];
            now.leg.received += length;
            let client = client.expect("the server speaks only after the client");
            match now.step {
                Step::HoldServer if length > REPLY && is_one_rtt(packet) => {
                    copy = packet.to_vec();
                    send(stranger, &mut now.stranger, packet, client);
                    now.step = Step::StrangerSpoke(Instant::now());
                }
                Step::HoldServer
                | Step::StrangerSpoke(_)
                | Step::StrangerHeard
                | Step::DeliverCopy
                | Step::CopyDelivered => held.push_back(packet.to_vec()),
                // The NAT has forgotten the old port.
                Step::PortChanged => {}
                _ => send(front, &mut now.front, packet, client),
            }
        }
        while let Some((length, _)) = receive(stranger, &mut buffer) {
            busy = true;
            now.stranger.received += length;
            if now.step == Step::PortChanged {
                // This client is there, at its new port.
                send(front, &mut now.front, &buffer[..length], client.unwrap());
            }
        }
        match now.step {
            Step::ClientSilent(since) if since.elapsed() >= SILENCE => {
                now.step = Step::ReleaseClient;
            }
            Step::ReleaseClient => {
                for packet in held.drain(..) {
                    send(leg, &mut now.leg, &packet, server);
                }
                now.step = Step::Forward;
            }
            Step::StrangerSpoke(since)
                if now.stranger.received > 0 || since.elapsed() >= SILENCE =>
            {
                now.step = Step::StrangerHeard;
            }
            Step::DeliverCopy => {
                now.received_before_copy = now.front.received;
                send(front, &mut now.front, &copy, client.unwrap());
                now.step = Step::CopyDelivered;
            }
            Step::Release => {
                for packet in held.drain(..) {
                    send(front, &mut now.front, &packet, client.unwrap());
                }
                now.step = Step::Forward;
            }
            _ => {}
        }
        drop(guard);
        if !busy {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
}

// ---------------------------------------------------------------------------
// The endpoints
// ---------------------------------------------------------------------------

/// The two shipped owners of an authenticated connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Single,
    Managed,
}

enum Owner {
    Single(Box<NativeQuicUdpConnection>),
    Managed(Box<ManagedQuicEndpoint>, ConnectionId),
}

impl Owner {
    /// Drives sockets and timers until `step` returns a value. `Err` says how
    /// the connection ended instead.
    async fn drive<T>(
        &mut self,
        cx: &Cx,
        mut step: impl FnMut(&Cx, &mut QuicConnection) -> Option<T>,
    ) -> Result<T, String> {
        let mut step = move |cx: &Cx, connection: &mut QuicConnection| match connection.state() {
            state @ (QuicConnectionState::Draining | QuicConnectionState::Closed) => {
                Some(Err(format!("connection is {state:?}")))
            }
            _ => step(cx, connection).map(Ok),
        };
        match self {
            Self::Single(owner) => loop {
                if let Some(result) = step(cx, owner.connection_mut()) {
                    return result;
                }
                owner
                    .drive_io_once(cx, TICK)
                    .await
                    .map_err(|error| error.to_string())?;
            },
            Self::Managed(endpoint, cid) => {
                let cid = *cid;
                // The relay cannot wake this task, so look again every tick.
                let mut tick = Box::pin(sleep(cx.now(), TICK));
                endpoint
                    .run_event_loop_with_application(cx, |cx, endpoint, task| {
                        match endpoint.with_connection_mut(cx, cid, |held| step(cx, held)) {
                            Ok(Some(result)) => return Poll::Ready(Ok(result)),
                            Ok(None) => {}
                            Err(error) => return Poll::Ready(Ok(Err(error.to_string()))),
                        }
                        while tick.as_mut().poll(task).is_ready() {
                            tick = Box::pin(sleep(cx.now(), TICK));
                        }
                        Poll::Pending
                    })
                    .await
                    .map_err(|error| error.to_string())?
            }
        }
    }

    /// What this owner's connection did to verify the peer's address.
    fn path(&mut self) -> PathValidationStats {
        match self {
            Self::Single(owner) => owner.connection_mut().path_validation_stats(),
            Self::Managed(endpoint, _) => endpoint.path_validation_stats(),
        }
    }
}

fn connection_config() -> NativeQuicConnectionConfig {
    // Receive credit is not renewed yet (asupersync-bi2462.277), so the
    // windows admit the whole download.
    NativeQuicConnectionConfig {
        max_local_bidi: 16,
        max_local_uni: 8,
        send_window: 2 << 20,
        recv_window: 2 << 20,
        connection_send_limit: 4 << 20,
        connection_recv_limit: 4 << 20,
        ..NativeQuicConnectionConfig::default()
    }
}

fn parameters(idle: Option<Duration>) -> Vec<u8> {
    let config = connection_config();
    let mut encoded = Vec::new();
    TransportParameters {
        max_idle_timeout: idle.map(|idle| u64::try_from(idle.as_millis()).unwrap()),
        max_udp_payload_size: Some(1_200),
        initial_max_data: Some(config.connection_recv_limit),
        initial_max_stream_data_bidi_local: Some(config.recv_window),
        initial_max_stream_data_bidi_remote: Some(config.recv_window),
        initial_max_stream_data_uni: Some(config.recv_window),
        initial_max_streams_bidi: Some(config.max_local_bidi),
        initial_max_streams_uni: Some(config.max_local_uni),
        ..TransportParameters::default()
    }
    .encode(&mut encoded)
    .unwrap();
    encoded
}

fn certificate() -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(include_bytes!("fixtures/tls/server.crt")).unwrap()
}

fn server_tls() -> Arc<rustls::ServerConfig> {
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/tls/server.key")).unwrap();
    server_config(vec![certificate()], key, vec![ALPN.to_vec()]).unwrap()
}

async fn bind(cx: &Cx) -> QuicUdpEndpoint {
    QuicUdpEndpoint::bind(
        cx,
        "127.0.0.1:0".parse().unwrap(),
        QuicUdpEndpointConfig::default(),
    )
    .await
    .unwrap()
}

fn initial_cid() -> ConnectionId {
    ConnectionId::new(b"wire-initial").unwrap()
}

async fn connect(cx: &Cx, kind: Kind, server: SocketAddr, idle: Option<Duration>) -> Owner {
    let tls = client_config(vec![certificate()], vec![ALPN.to_vec()]).unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let connection = NativeQuicUdpConnection::connect(
        cx,
        bind(cx).await,
        server,
        QuicHandshakeDriver::client(tls, name, parameters(idle)).unwrap(),
        initial_cid(),
        ConnectionId::new(b"wire-client").unwrap(),
        connection_config(),
        ALPN,
    )
    .await
    .expect("client handshake through the relay");
    match kind {
        Kind::Single => Owner::Single(Box::new(connection)),
        Kind::Managed => {
            let cid = connection.local_connection_id();
            let config = ManagedEndpointConfig {
                is_server: false,
                connection_config: connection_config(),
                ..ManagedEndpointConfig::default()
            };
            let endpoint = connection.into_managed(cx, config).unwrap();
            Owner::Managed(Box::new(endpoint), cid)
        }
    }
}

enum Listener {
    Single(QuicUdpEndpoint),
    Managed(Box<ManagedQuicEndpoint>),
}

impl Listener {
    async fn bind(cx: &Cx, kind: Kind, idle: Option<Duration>) -> Self {
        match kind {
            Kind::Single => Self::Single(bind(cx).await),
            Kind::Managed => {
                let config = ManagedEndpointConfig {
                    is_server: true,
                    connection_config: connection_config(),
                    ..ManagedEndpointConfig::default()
                };
                let address = "127.0.0.1:0".parse().unwrap();
                let mut endpoint = ManagedQuicEndpoint::bind(cx, address, config)
                    .await
                    .unwrap();
                endpoint
                    .configure_authenticated_server(cx, server_tls(), parameters(idle), ALPN)
                    .unwrap();
                Self::Managed(Box::new(endpoint))
            }
        }
    }

    fn address(&self) -> SocketAddr {
        match self {
            Self::Single(socket) => socket.local_addr(),
            Self::Managed(endpoint) => endpoint.local_addr(),
        }
    }

    async fn accept(self, cx: &Cx, idle: Option<Duration>) -> Owner {
        match self {
            Self::Single(socket) => Owner::Single(Box::new(
                NativeQuicUdpConnection::accept(
                    cx,
                    socket,
                    QuicHandshakeDriver::server(server_tls(), parameters(idle)).unwrap(),
                    initial_cid(),
                    ConnectionId::new(b"wire-server").unwrap(),
                    connection_config(),
                    ALPN,
                )
                .await
                .expect("server handshake through the relay"),
            )),
            Self::Managed(mut endpoint) => {
                let cid = endpoint
                    .run_event_loop_with_application(cx, |_, endpoint, _| {
                        match endpoint.take_authenticated_accept_result_with_id() {
                            Some((_, accepted)) => Poll::Ready(accepted),
                            None => Poll::Pending,
                        }
                    })
                    .await
                    .expect("server handshake through the relay");
                Owner::Managed(endpoint, cid)
            }
        }
    }
}

/// Appends what the stream has; a stream that the peer has not opened has
/// nothing yet.
fn read(cx: &Cx, connection: &mut QuicConnection, into: &mut Vec<u8>) {
    loop {
        match connection.read_stream(cx, STREAM, 64 * 1024) {
            Ok(bytes) if bytes.is_empty() => return,
            Ok(bytes) => into.extend_from_slice(&bytes),
            Err(NativeQuicConnectionError::StreamTable(StreamTableError::UnknownStream(_))) => {
                return;
            }
            Err(error) => panic!("read: {error}"),
        }
    }
}

fn request(cx: &Cx, connection: &mut QuicConnection) {
    assert_eq!(connection.open_bidi_stream(cx).unwrap(), STREAM);
    connection
        .write_stream(cx, STREAM, Bytes::from_static(REQUEST), true)
        .unwrap();
}

async fn download(cx: &Cx, client: &mut Owner, done: &AtomicBool) -> (Vec<u8>, Result<(), String>) {
    let mut received = Vec::new();
    let mut asked = false;
    let ended = client
        .drive(cx, |cx, connection| {
            if !asked {
                request(cx, connection);
                asked = true;
            }
            read(cx, connection, &mut received);
            connection.is_stream_eof(STREAM).unwrap().then_some(())
        })
        .await;
    done.store(true, Ordering::Release);
    (received, ended)
}

/// Answers the request once, then drives the connection until the client is
/// done. `watch` sees the path validation in every round.
async fn serve(
    cx: &Cx,
    server: &mut Owner,
    body: &Bytes,
    before_answer: impl Fn(),
    watch: impl Fn(PathValidationStats),
    done: &AtomicBool,
) -> Result<(), String> {
    let mut asked = Vec::new();
    let mut answered = false;
    server
        .drive(cx, |cx, connection| {
            if !answered {
                read(cx, connection, &mut asked);
                if asked == REQUEST {
                    before_answer();
                    connection
                        .write_stream(cx, STREAM, body.clone(), true)
                        .unwrap();
                    answered = true;
                }
            }
            watch(connection.path_validation_stats());
            done.load(Ordering::Acquire).then_some(())
        })
        .await
}

fn body(length: usize) -> Bytes {
    // No period that a packet boundary could hide a swap behind.
    Bytes::from(
        (0..length)
            .map(|index| (index.wrapping_mul(0x9e37_79b1) >> 13) as u8)
            .collect::<Vec<_>>(),
    )
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

fn row(
    scenario: &str,
    kind: Kind,
    step: &str,
    expected: &str,
    passed: bool,
    relay: &Relay,
    path: PathValidationStats,
) {
    let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    let traffic = relay.traffic();
    let count = |address: SocketAddr, bytes: Bytes2Way| {
        serde_json::json!({
            "port": address.port(),
            "bytes_from_endpoint": bytes.received,
            "bytes_to_endpoint": bytes.sent,
        })
    };
    println!(
        "E2E_ROW {}",
        serde_json::json!({
            "schema_version": 1,
            "bead_id": "asupersync-bi2462.274",
            "scenario_id": scenario,
            "endpoint": format!("{kind:?}"),
            "step": step,
            "commit": commit,
            "client_side": count(relay.front, traffic.front),
            "server_side": count(relay.leg, traffic.leg),
            "stranger": count(relay.stranger, traffic.stranger),
            "delivered_before": traffic.delivered_before,
            "path": {
                "challenges_sent": path.challenges_sent,
                "responses_matched": path.responses_matched,
                "addresses_validated": path.addresses_validated,
                "addresses_abandoned": path.addresses_abandoned,
            },
            "expected_outcome": expected,
            "observed_outcome": if passed { "passed" } else { "failed" },
        })
    );
}

fn run<F>(scenario: impl FnOnce(Cx) -> F + Send + 'static)
where
    F: Future<Output = ()> + Send + 'static,
{
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().unwrap();
        timeout(cx.now(), SCENARIO_LIMIT, scenario(cx.clone()))
            .await
            .expect("the scenario ends within its limit");
    }));
}

/// A stranger repeats nothing and forges nothing: it sends the client's own
/// next packet before the client does, and never answers. The server may ask it
/// for its address, with at most three times the bytes that it sent (RFC 9000
/// section 8), and goes on with the client when that speaks again.
async fn stranger_speaks_to_the_server(cx: Cx, kind: Kind) {
    const ID: &str = "E2E-QUIC-01";
    let listener = Listener::bind(&cx, kind, None).await;
    let relay = Relay::start(listener.address());
    let (mut client, mut server) = zip(
        connect(&cx, Kind::Single, relay.front, None),
        listener.accept(&cx, None),
    )
    .await;
    let body = body(DOWNLOAD);
    let done = AtomicBool::new(false);
    relay.set(Step::DetourArmed);
    let ((received, client_end), server_end) = zip(
        download(&cx, &mut client, &done),
        serve(&cx, &mut server, &body, || {}, |_| {}, &done),
    )
    .await;
    let seen = relay.traffic();
    let path = server.path();
    let limited = (1..=3 * seen.stranger.sent).contains(&seen.stranger.received);
    let kept = (path.addresses_validated, path.addresses_abandoned) == (0, 1);
    let complete = received == body[..];
    let row = |step, expected, passed| row(ID, kind, step, expected, passed, &relay, path);
    row("stranger", "asked, at most three times its bytes", limited);
    row("path", "stranger abandoned", kept);
    row("download", "complete", complete);
    assert_eq!(client_end, Ok(()));
    assert_eq!(server_end, Ok(()));
    assert!(seen.stranger.sent > 0, "the stranger spoke");
    assert!(
        (DETOUR_AFTER..DOWNLOAD / 2).contains(&seen.delivered_before),
        "most of the download was unsent when the stranger spoke: {seen:?}"
    );
    assert!(
        limited,
        "not between one challenge and three times its bytes: {seen:?}"
    );
    assert!(kept, "{path:?}");
    assert!(complete, "{} of {DOWNLOAD} bytes", received.len());
}

#[test]
fn e2e_quic_01_single_server_sends_a_stranger_at_most_three_times_its_bytes() {
    run(|cx| stranger_speaks_to_the_server(cx, Kind::Single));
}

#[test]
fn e2e_quic_01_managed_server_sends_a_stranger_at_most_three_times_its_bytes() {
    run(|cx| stranger_speaks_to_the_server(cx, Kind::Managed));
}

/// The server's reply reaches the client first from a stranger. The client
/// must neither read nor answer it, and must still accept the genuine copy.
async fn stranger_speaks_to_the_client(cx: Cx, kind: Kind) {
    const ID: &str = "E2E-QUIC-02";
    let listener = Listener::bind(&cx, Kind::Single, None).await;
    let relay = Relay::start(listener.address());
    let (mut client, mut server) = zip(
        connect(&cx, kind, relay.front, None),
        listener.accept(&cx, None),
    )
    .await;
    let body = body(REPLY);
    let done = AtomicBool::new(false);
    let mut received = Vec::new();
    let mut read_too_early = None;
    let mut read_from_copy = None;
    let mut asked = false;
    let client_side = async {
        let ended = client
            .drive(&cx, |cx, connection| {
                if !asked {
                    request(cx, connection);
                    asked = true;
                }
                read(cx, connection, &mut received);
                let seen = relay.traffic();
                match seen.step {
                    Step::StrangerHeard => {
                        read_too_early = Some(received.len());
                        relay.set(Step::DeliverCopy);
                    }
                    // Everything else from the server is still held back.
                    Step::CopyDelivered if received.len() == REPLY => {
                        read_from_copy = Some(received.len());
                        relay.set(Step::Release);
                    }
                    Step::Forward
                        if read_from_copy.is_some()
                            && seen.front.received > seen.received_before_copy =>
                    {
                        return Some(());
                    }
                    _ => {}
                }
                None
            })
            .await;
        done.store(true, Ordering::Release);
        ended
    };
    let (client_end, server_end) = zip(
        client_side,
        serve(
            &cx,
            &mut server,
            &body,
            || relay.set(Step::HoldServer),
            |_| {},
            &done,
        ),
    )
    .await;
    let seen = relay.traffic();
    let path = client.path();
    let silent = seen.stranger.received == 0 && path == PathValidationStats::default();
    let unread = read_too_early == Some(0);
    let complete = received == body[..] && read_from_copy == Some(REPLY);
    let row = |step, expected, passed| row(ID, kind, step, expected, passed, &relay, path);
    row("stranger", "no byte", silent);
    row("application", "no data", unread);
    row("genuine copy", "accepted", complete);
    assert_eq!(client_end, Ok(()));
    assert_eq!(server_end, Ok(()));
    assert!(seen.stranger.sent > REPLY, "the stranger spoke");
    assert!(
        silent,
        "the client answered an unverified address: {seen:?}"
    );
    assert!(unread, "read from a stranger: {read_too_early:?} bytes");
    assert!(complete, "{} of {REPLY} bytes", received.len());
}

#[test]
fn e2e_quic_02_single_client_does_not_follow_a_stranger() {
    run(|cx| stranger_speaks_to_the_client(cx, Kind::Single));
}

#[test]
fn e2e_quic_02_managed_client_does_not_follow_a_stranger() {
    run(|cx| stranger_speaks_to_the_client(cx, Kind::Managed));
}

/// A client whose NAT gives it a new port in the middle of a download gets the
/// rest there, once it has answered the server's challenge from there.
async fn client_port_changes(cx: Cx, kind: Kind) {
    const ID: &str = "E2E-QUIC-03";
    let listener = Listener::bind(&cx, kind, Some(IDLE)).await;
    let relay = Relay::start(listener.address());
    let (mut client, mut server) = zip(
        connect(&cx, Kind::Single, relay.front, Some(IDLE)),
        listener.accept(&cx, Some(IDLE)),
    )
    .await;
    let body = body(DOWNLOAD);
    let done = AtomicBool::new(false);
    relay.set(Step::PortChangeArmed);
    let ((received, client_end), server_end) = zip(
        download(&cx, &mut client, &done),
        serve(&cx, &mut server, &body, || {}, |_| {}, &done),
    )
    .await;
    let seen = relay.traffic();
    let path = server.path();
    let validated = (path.addresses_validated, path.addresses_abandoned) == (1, 0)
        && path.responses_matched > 0;
    let complete = received == body[..];
    let row = |step, expected, passed| row(ID, kind, step, expected, passed, &relay, path);
    row("new port", "validated once", validated);
    row("download", "complete at the new port", complete);
    assert!(
        complete,
        "{} of {DOWNLOAD} bytes, client {client_end:?}, server {server_end:?}: {seen:?}",
        received.len()
    );
    assert_eq!((client_end, server_end), (Ok(()), Ok(())));
    assert!(validated, "{path:?}");
    assert!(
        (DETOUR_AFTER..DOWNLOAD / 2).contains(&seen.delivered_before)
            && seen.stranger.received > DOWNLOAD / 2,
        "most of the download came to the new port: {seen:?}"
    );
    if let Owner::Single(owner) = &server {
        assert_eq!(owner.peer_addr(), relay.stranger);
    }
}

#[test]
fn e2e_quic_03_single_server_follows_a_client_to_its_new_port() {
    run(|cx| client_port_changes(cx, Kind::Single));
}

#[test]
fn e2e_quic_03_managed_server_follows_a_client_to_its_new_port() {
    run(|cx| client_port_changes(cx, Kind::Managed));
}

/// One packet of the client comes from an address that never answers, and the
/// client says nothing more. The server has to give the address up by itself
/// (RFC 9000 sections 8.2.4 and 9.3.2); only then does the client speak again.
async fn new_address_never_answers(cx: Cx, kind: Kind) {
    const ID: &str = "E2E-QUIC-03";
    let listener = Listener::bind(&cx, kind, None).await;
    let relay = Relay::start(listener.address());
    let (mut client, mut server) = zip(
        connect(&cx, Kind::Single, relay.front, None),
        listener.accept(&cx, None),
    )
    .await;
    let body = body(DOWNLOAD);
    let done = AtomicBool::new(false);
    let gave_up_alone = AtomicBool::new(false);
    relay.set(Step::LongDetourArmed);
    let ((received, client_end), server_end) = zip(
        download(&cx, &mut client, &done),
        serve(
            &cx,
            &mut server,
            &body,
            || {},
            |path| {
                if path.addresses_abandoned == 1 && relay.traffic().step == Step::ClientHeld {
                    gave_up_alone.store(true, Ordering::Release);
                    relay.set(Step::ReleaseClient);
                }
            },
            &done,
        ),
    )
    .await;
    let seen = relay.traffic();
    let path = server.path();
    let returned = gave_up_alone.load(Ordering::Acquire)
        && (path.addresses_validated, path.addresses_abandoned) == (0, 1);
    let limited = (1..=3 * seen.stranger.sent).contains(&seen.stranger.received);
    let complete = received == body[..];
    let row = |step, expected, passed| row(ID, kind, step, expected, passed, &relay, path);
    row(
        "silent address",
        "asked, at most three times its bytes",
        limited,
    );
    row("path", "back at the old address", returned);
    row("download", "complete", complete);
    assert_eq!((client_end, server_end), (Ok(()), Ok(())));
    assert!(limited, "{seen:?}");
    assert!(returned, "{path:?}");
    assert!(complete, "{} of {DOWNLOAD} bytes", received.len());
}

#[test]
fn e2e_quic_03_single_server_returns_from_an_address_that_never_answers() {
    run(|cx| new_address_never_answers(cx, Kind::Single));
}

#[test]
fn e2e_quic_03_managed_server_returns_from_an_address_that_never_answers() {
    run(|cx| new_address_never_answers(cx, Kind::Managed));
}
