//! Embedded ATP transfers over real QUIC connections (UCR-23,
//! br-asupersync-bi2462.199): TLS handshakes, loopback UDP, one hub that serves
//! several peers.
//!
//! The deterministic tests of the protocol are in
//! `src/net/atp/embedded_inline_tests.rs`. This file shows that it works over
//! the shipped `ManagedQuicEndpoint`, and what a network, or somebody on it, can
//! do to it: a relay on plain UDP sockets loses, repeats and forges datagrams.
//!
//! E2E-ATPFILE-06 (suite asupersync-bi2462.294.9) prints rows behind
//! `E2E_ROW `, one JSON object per step.

#![cfg(feature = "tls")]
// An integration test is its own crate and does not inherit `src/lib.rs`'s
// `recursion_limit`; see tests/quic_h3_live_udp.rs.
#![recursion_limit = "256"]

use asupersync::Cx;
use asupersync::bytes::Bytes;
use asupersync::net::atp::embedded::{
    CallerTransferBudget, DriveTurnReport, EmbeddedAtpEndpoint, EmbeddedAtpError, EmbeddedPeerId,
    EmbeddedTransferId, HmacManifestSigner, OutboundTransferId, PeerGrant, ProtocolVersionRange,
    RetiredTransfer, TransferPhase, TransferTerminalOutcome,
};
use asupersync::net::quic_core::{ConnectionId, TransportParameters};
use asupersync::net::quic_native::handshake_driver::{
    QuicHandshakeDriver, client_config, server_config,
};
use asupersync::net::quic_native::{
    ManagedEndpointConfig, ManagedQuicEndpoint, NativeQuicConnectionConfig,
    NativeQuicUdpConnection, QuicUdpEndpoint, QuicUdpEndpointConfig,
};
use asupersync::time::{sleep, timeout};
use futures_lite::future::zip;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::thread::JoinHandle;
use std::time::Duration;

type Embedded = EmbeddedAtpEndpoint<HmacManifestSigner>;

const ALPN: &[u8] = b"atp-embedded-e2e";
const KEY: [u8; 32] = [0xA5; 32];
const OVERHEAD: usize = 512;
const HUB: EmbeddedPeerId = EmbeddedPeerId(1000);
const FIRST: EmbeddedPeerId = EmbeddedPeerId(1);
const SECOND: EmbeddedPeerId = EmbeddedPeerId(2);
const THIRD: EmbeddedPeerId = EmbeddedPeerId(3);
const TICK: Duration = Duration::from_millis(5);
/// Longer than any repair takes, so that a pass is never a lucky deadline.
const TRANSFER_LIMIT: Duration = Duration::from_secs(60);
const SCENARIO_LIMIT: Duration = Duration::from_secs(120);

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

// ---------------------------------------------------------------------------
// The relay
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// The `nth` application datagram in one direction does not arrive.
    Lose { to_hub: bool, nth: usize },
    /// Every datagram arrives twice, and so do forgeries from the same address:
    /// a changed copy, noise, and a frame of the format that this module spoke
    /// before it ran over QUIC.
    Forge,
}

#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    to_hub: usize,
    to_client: usize,
    lost: usize,
    forged: usize,
}

/// Stands between one client and the hub. It has no keys.
struct Relay {
    front: SocketAddr,
    counts: Arc<Mutex<Counts>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Relay {
    fn start(hub: SocketAddr, fault: Fault) -> Self {
        let bind = || {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            socket
        };
        let (front, leg) = (bind(), bind());
        let counts = Arc::new(Mutex::new(Counts::default()));
        let stop = Arc::new(AtomicBool::new(false));
        Self {
            front: front.local_addr().unwrap(),
            thread: Some(std::thread::spawn({
                let (counts, stop) = (Arc::clone(&counts), Arc::clone(&stop));
                move || relay(&front, &leg, hub, fault, &counts, &stop)
            })),
            counts,
            stop,
        }
    }

    fn counts(&self) -> Counts {
        *self.counts.lock().unwrap()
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

fn relay(
    front: &UdpSocket,
    leg: &UdpSocket,
    hub: SocketAddr,
    fault: Fault,
    counts: &Mutex<Counts>,
    stop: &AtomicBool,
) {
    let mut client = None;
    let mut buffer = [0_u8; 2048];
    while !stop.load(Ordering::Acquire) {
        let mut busy = false;
        for to_hub in [true, false] {
            let (from, via) = if to_hub { (front, leg) } else { (leg, front) };
            while let Some((length, source)) = receive(from, &mut buffer) {
                busy = true;
                let packet = &mut buffer[..length];
                let to = if to_hub {
                    client = Some(source);
                    hub
                } else {
                    client.expect("the hub speaks only after the client")
                };
                let send = |bytes: &[u8]| assert_eq!(via.send_to(bytes, to).unwrap(), bytes.len());
                let mut counts = counts.lock().unwrap();
                // A short header: application data, no handshake packet.
                if packet[0] & 0x80 != 0 {
                    send(packet);
                    continue;
                }
                let count = if to_hub {
                    &mut counts.to_hub
                } else {
                    &mut counts.to_client
                };
                *count += 1;
                let count = *count;
                match fault {
                    Fault::Lose { to_hub: way, nth } if (way, nth) == (to_hub, count) => {
                        counts.lost += 1;
                    }
                    Fault::Lose { .. } => send(packet),
                    Fault::Forge => {
                        let mut old_frame = b"AE23\x00\x01".to_vec();
                        old_frame.resize(90, 1);
                        send(&old_frame);
                        send(packet);
                        send(packet);
                        *packet.last_mut().unwrap() ^= 1;
                        send(packet);
                        // The header stays, so the hub finds the connection.
                        packet[length / 2..].fill(0x5A);
                        send(packet);
                        counts.forged += 4;
                    }
                }
            }
        }
        if !busy {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
}

// ---------------------------------------------------------------------------
// The hub and its peers
// ---------------------------------------------------------------------------

fn budget(chunk_bytes: usize) -> CallerTransferBudget {
    CallerTransferBudget {
        total_memory_budget_bytes: 16 << 20,
        per_transfer_overhead_bytes: OVERHEAD,
        max_send_queue_depth: 100_000,
        max_concurrent_transfers: 16,
        max_chunk_payload_bytes: chunk_bytes,
    }
}

fn grant() -> PeerGrant {
    PeerGrant {
        max_bytes: 5 << 20,
        max_inflight_transfers: 4,
    }
}

fn embedded(budget: CallerTransferBudget, versions: ProtocolVersionRange) -> Embedded {
    embedded_until(budget, versions, TRANSFER_LIMIT)
}

fn embedded_until(
    budget: CallerTransferBudget,
    versions: ProtocolVersionRange,
    limit: Duration,
) -> Embedded {
    let signer = HmacManifestSigner::new("ucr23", KEY);
    EmbeddedAtpEndpoint::new(signer, versions, budget, limit).unwrap()
}

/// Windows far below the larger payloads, so that credit must be renewed.
fn connection_config() -> NativeQuicConnectionConfig {
    NativeQuicConnectionConfig {
        max_local_bidi: 2,
        max_local_uni: 1,
        send_window: 64 << 10,
        recv_window: 64 << 10,
        connection_send_limit: 128 << 10,
        connection_recv_limit: 128 << 10,
        ..NativeQuicConnectionConfig::default()
    }
}

fn parameters() -> Vec<u8> {
    let config = connection_config();
    let mut encoded = Vec::new();
    TransportParameters {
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

/// A QUIC endpoint and the transfers on its connections.
struct Node {
    quic: ManagedQuicEndpoint,
    atp: Embedded,
}

impl Node {
    async fn hub(cx: &Cx, atp: Embedded) -> Self {
        let config = ManagedEndpointConfig {
            is_server: true,
            connection_config: connection_config(),
            max_connections: 8,
            ..ManagedEndpointConfig::default()
        };
        let mut quic = ManagedQuicEndpoint::bind(cx, "127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();
        quic.set_authenticated_accept_limit(4).unwrap();
        let key = PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/tls/server.key")).unwrap();
        let tls = server_config(vec![certificate()], key, vec![ALPN.to_vec()]).unwrap();
        quic.configure_authenticated_server(cx, tls, parameters(), ALPN)
            .unwrap();
        Self { quic, atp }
    }

    /// Connect to the hub and register it.
    async fn dial(cx: &Cx, hub: SocketAddr, mut atp: Embedded) -> Self {
        let mut random = [0; 16];
        cx.random_bytes(&mut random);
        let socket = QuicUdpEndpoint::bind(
            cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let tls = client_config(vec![certificate()], vec![ALPN.to_vec()]).unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let connection = NativeQuicUdpConnection::connect(
            cx,
            socket,
            hub,
            QuicHandshakeDriver::client(tls, name, parameters()).unwrap(),
            ConnectionId::new(&random[..8]).unwrap(),
            ConnectionId::new(&random[8..]).unwrap(),
            connection_config(),
            ALPN,
        )
        .await
        .expect("client handshake");
        atp.register_peer(cx, HUB, connection.local_connection_id(), grant())
            .unwrap();
        let config = ManagedEndpointConfig {
            connection_config: connection_config(),
            ..ManagedEndpointConfig::default()
        };
        let quic = connection.into_managed(cx, config).unwrap();
        Self { quic, atp }
    }

    /// Drive sockets, timers and transfers until `step` says that it is over.
    async fn run(
        &mut self,
        cx: &Cx,
        mut step: impl FnMut(&Cx, &mut ManagedQuicEndpoint, &mut Embedded) -> bool,
    ) {
        let Self { quic, atp } = self;
        // Deadlines, and what other nodes of the test have done, wake nobody.
        let mut tick = Box::pin(sleep(cx.now(), TICK));
        quic.run_event_loop_with_application(cx, |cx, quic, task| {
            loop {
                if step(cx, quic, atp) {
                    return Poll::Ready(Ok(()));
                }
                let report = atp.drive_managed(cx, quic).expect("a turn");
                if report == DriveTurnReport::default() {
                    break;
                }
            }
            while tick.as_mut().poll(task).is_ready() {
                tick = Box::pin(sleep(cx.now(), TICK));
            }
            Poll::Pending
        })
        .await
        .expect("the event loop runs");
    }

    fn start(&mut self, cx: &Cx, peer: EmbeddedPeerId, payload: &Bytes) -> OutboundTransferId {
        start(cx, &mut self.atp, peer, payload)
    }

    /// Retire everything; then nothing may be reserved.
    fn retire(&mut self) -> Vec<RetiredTransfer> {
        let retired = self.atp.drain_retired();
        let budget = self.atp.budget_snapshot();
        assert_eq!(budget.reserved_bytes, 0);
        assert_eq!(budget.active_transfers, 0);
        assert_eq!(budget.pending_retirement_transfers, 0);
        retired
    }
}

fn start(cx: &Cx, atp: &mut Embedded, peer: EmbeddedPeerId, payload: &Bytes) -> OutboundTransferId {
    let handle = atp.start_send(cx, peer, payload.clone()).unwrap();
    let id = handle.transfer_id();
    handle.disarm();
    id
}

/// Register each connection whose handshake is complete, in that order.
fn admit(
    cx: &Cx,
    quic: &mut ManagedQuicEndpoint,
    atp: &mut Embedded,
    names: &mut Vec<EmbeddedPeerId>,
) -> Vec<(EmbeddedPeerId, ConnectionId)> {
    let mut admitted = Vec::new();
    while let Some((_, accepted)) = quic.take_authenticated_accept_result_with_id() {
        let connection = accepted.expect("server handshake");
        let peer = names.remove(0);
        atp.register_peer(cx, peer, connection, grant()).unwrap();
        admitted.push((peer, connection));
    }
    admitted
}

/// Nodes that are finished keep running until all of them are, because the
/// others still need their acknowledgements.
struct Finish(AtomicUsize);

impl Finish {
    fn new(nodes: usize) -> Self {
        Self(AtomicUsize::new(nodes))
    }

    /// `goal` is one node's; `true` once every node has reached its own.
    fn reached(&self, mine: &AtomicBool, goal: bool) -> bool {
        if goal && !mine.swap(true, Ordering::AcqRel) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
        self.0.load(Ordering::Acquire) == 0
    }
}

fn payload(seed: u8, length: usize) -> Bytes {
    // No period that a packet boundary could hide a swap behind.
    Bytes::from(
        (0..length)
            .map(|index| (index.wrapping_mul(0x9e37_79b1) >> 13) as u8 ^ seed)
            .collect::<Vec<_>>(),
    )
}

fn completed(payload: &[u8]) -> TransferTerminalOutcome {
    TransferTerminalOutcome::Completed {
        bytes_transferred: payload.len() as u64,
        payload_sha256: Sha256::digest(payload).into(),
    }
}

fn ended(atp: &Embedded, transfers: usize) -> bool {
    let budget = atp.budget_snapshot();
    budget.active_transfers == 0 && budget.pending_retirement_transfers == transfers
}

/// What one node received from `peer`, and how what it sent ended.
fn split(
    retired: Vec<RetiredTransfer>,
    peer: EmbeddedPeerId,
) -> (Vec<Vec<u8>>, Vec<TransferTerminalOutcome>) {
    let (mut received, mut sent) = (Vec::new(), Vec::new());
    for transfer in retired {
        match transfer.transfer_id {
            EmbeddedTransferId::Inbound(id) if id.peer() == peer => {
                received.extend(transfer.unclaimed.map(|inbound| inbound.payload));
            }
            EmbeddedTransferId::Outbound(id) if id.peer() == peer => sent.push(transfer.outcome),
            _ => {}
        }
    }
    (received, sent)
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

/// Every node sends first and at once; the hub's own numbers and those of its
/// peers are the same. The two sides cut their payloads into different pieces.
#[test]
fn two_peers_and_their_hub_send_to_each_other_at_once() {
    run(|cx| async move {
        let versions = ProtocolVersionRange::default();
        let mut hub = Node::hub(&cx, embedded(budget(1000), versions)).await;
        let address = hub.quic.local_addr();
        let up = [payload(1, 700_000), payload(2, 300_000)];
        let down = [payload(3, 200_000), payload(4, 1)];
        let finish = Finish::new(3);

        let hub_side = async {
            let mut names = vec![FIRST, SECOND];
            let mine = AtomicBool::new(false);
            hub.run(&cx, |cx, quic, atp| {
                for (peer, _) in admit(cx, quic, atp, &mut names) {
                    let index = usize::from(peer == SECOND);
                    start(cx, atp, peer, &down[index]);
                }
                finish.reached(&mine, ended(atp, 4))
            })
            .await;
        };
        let peer_side = |index: usize, chunk_bytes| {
            let (cx, up, finish) = (&cx, &up, &finish);
            async move {
                let mut node =
                    Node::dial(cx, address, embedded(budget(chunk_bytes), versions)).await;
                node.start(cx, HUB, &up[index]);
                let mine = AtomicBool::new(false);
                node.run(cx, |_, _, atp| finish.reached(&mine, ended(atp, 2)))
                    .await;
                split(node.retire(), HUB)
            }
        };
        let ((), (first, second)) =
            zip(hub_side, zip(peer_side(0, 64 << 10), peer_side(1, 100))).await;

        // Whoever connected first is FIRST, so match by content.
        let retired = hub.retire();
        let (from_first, to_first) = split(retired.clone(), FIRST);
        let (from_second, to_second) = split(retired, SECOND);
        let mut arrived = [from_first, from_second].concat();
        arrived.sort_by_key(|payload| std::cmp::Reverse(payload.len()));
        assert!(
            arrived == [up[0].to_vec(), up[1].to_vec()],
            "the hub's payloads"
        );
        assert_eq!(to_first, [completed(&down[0])]);
        assert_eq!(to_second, [completed(&down[1])]);
        let mut received = [first.0, second.0].concat();
        received.sort_by_key(|payload| std::cmp::Reverse(payload.len()));
        assert!(
            received == [down[0].to_vec(), down[1].to_vec()],
            "the peers' payloads"
        );
        assert_eq!(first.1, [completed(&up[0])]);
        assert_eq!(second.1, [completed(&up[1])]);
    });
}

/// The three acceptance checks of GitHub #99 for one endpoint with several
/// peers: another version, a payload above the ceiling, and neither of them
/// touches the grant of the peer that behaves.
#[test]
fn a_refused_version_and_an_oversized_transfer_do_not_touch_another_peer() {
    run(|cx| async move {
        let versions = ProtocolVersionRange::default();
        let small = CallerTransferBudget {
            total_memory_budget_bytes: 100_000 + OVERHEAD,
            ..budget(1000)
        };
        let mut hub = Node::hub(&cx, embedded(small, versions)).await;
        let address = hub.quic.local_addr();
        let good = payload(1, 100_000);
        let finish = Finish::new(4);

        let hub_side = async {
            let mut names = vec![FIRST, SECOND, THIRD];
            let mine = AtomicBool::new(false);
            let mut peak = 0;
            hub.run(&cx, |cx, quic, atp| {
                admit(cx, quic, atp, &mut names);
                peak = peak.max(atp.budget_snapshot().reserved_bytes);
                finish.reached(&mine, names.is_empty() && ended(atp, 1))
            })
            .await;
            peak
        };
        let peer_side = |versions: ProtocolVersionRange, bytes: Bytes| {
            let (cx, finish) = (&cx, &finish);
            async move {
                let mut node = Node::dial(cx, address, embedded(budget(1000), versions)).await;
                node.start(cx, HUB, &bytes);
                let mine = AtomicBool::new(false);
                node.run(cx, |_, _, atp| finish.reached(&mine, ended(atp, 1)))
                    .await;
                let outcome = split(node.retire(), HUB).1;
                let again = node.atp.start_send(cx, HUB, Bytes::new());
                (outcome, again.map(|_| ()))
            }
        };
        let other = ProtocolVersionRange::new(9, 10).unwrap();
        let peers = zip(
            peer_side(versions, good.clone()),
            zip(
                peer_side(other, payload(2, 10)),
                peer_side(versions, payload(3, 100_001)),
            ),
        );
        let (peak, (accepted, (version, oversized))) = zip(hub_side, peers).await;
        assert_eq!(
            peak,
            100_000 + OVERHEAD,
            "only the good transfer was admitted"
        );
        assert_eq!(accepted, (vec![completed(&good)], Ok(())));
        let refusal = EmbeddedAtpError::VersionRefused {
            local: other,
            peer: versions,
        };
        let failed = TransferTerminalOutcome::Failed {
            reason: refusal.to_string(),
        };
        assert_eq!(version, (vec![failed], Err(refusal)));
        let rejected = TransferTerminalOutcome::RejectedByPeer {
            reason: "payload of 100001 bytes exceeds the receiver's ceiling of 100000".to_owned(),
        };
        assert_eq!(oversized, (vec![rejected], Ok(())));

        let retired = hub.retire();
        assert_eq!(retired.len(), 1);
        let arrived = retired[0].unclaimed.as_ref().unwrap();
        assert!(arrived.payload == good[..]);
    });
}

/// One peer and the hub send to each other while the relay does `fault`.
async fn exchange(cx: &Cx, fault: Fault, length: usize) -> Counts {
    let versions = ProtocolVersionRange::default();
    let mut hub = Node::hub(cx, embedded(budget(1000), versions)).await;
    let relay = Relay::start(hub.quic.local_addr(), fault);
    let (up, down) = (payload(1, length), payload(2, length));
    let finish = Finish::new(2);
    let hub_side = async {
        let mut names = vec![FIRST];
        let mine = AtomicBool::new(false);
        hub.run(cx, |cx, quic, atp| {
            if !admit(cx, quic, atp, &mut names).is_empty() {
                start(cx, atp, FIRST, &down);
            }
            finish.reached(&mine, ended(atp, 2))
        })
        .await;
    };
    let peer_side = async {
        let mut node = Node::dial(cx, relay.front, embedded(budget(1000), versions)).await;
        node.start(cx, HUB, &up);
        let mine = AtomicBool::new(false);
        node.run(cx, |_, _, atp| finish.reached(&mine, ended(atp, 2)))
            .await;
        node.retire()
    };
    let ((), at_peer) = zip(hub_side, peer_side).await;
    let at_hub = split(hub.retire(), FIRST);
    assert!(at_hub.0 == [up.to_vec()], "{fault:?}: the hub's payload");
    assert_eq!(at_hub.1, [completed(&down)], "{fault:?}");
    let at_peer = split(at_peer, HUB);
    assert!(
        at_peer.0 == [down.to_vec()],
        "{fault:?}: the peer's payload"
    );
    assert_eq!(at_peer.1, [completed(&up)], "{fault:?}");
    relay.counts()
}

/// Loses datagram 1, then 2, and so on, until a whole exchange has fewer.
fn lose_each_datagram(to_hub: bool) {
    run(move |cx| async move {
        for nth in 1..200 {
            let counts = exchange(&cx, Fault::Lose { to_hub, nth }, 6000).await;
            let seen = if to_hub {
                counts.to_hub
            } else {
                counts.to_client
            };
            assert_eq!(counts.lost, usize::from(nth <= seen), "{nth}: {counts:?}");
            if counts.lost == 0 {
                // A hello, a manifest, six kilobytes and an answer at least.
                assert!(nth > 6, "only {seen} datagrams");
                row(
                    "lose datagram N, for each N",
                    &serde_json::json!({
                        "direction": if to_hub { "to the hub" } else { "to the peer" },
                        "runs": nth - 1,
                    }),
                );
                return;
            }
        }
        panic!("an exchange of 6000 bytes took 200 datagrams");
    });
}

#[test]
fn e2e_atpfile_06_any_lost_datagram_to_the_hub_is_repaired() {
    lose_each_datagram(true);
}

#[test]
fn e2e_atpfile_06_any_lost_datagram_to_the_peer_is_repaired() {
    lose_each_datagram(false);
}

/// Repeated and forged datagrams from the peer's own address change nothing:
/// each payload arrives once and each transfer completes.
#[test]
fn repeated_and_forged_datagrams_change_nothing() {
    run(|cx| async move {
        let counts = exchange(&cx, Fault::Forge, 50_000).await;
        assert!(counts.forged > 100, "{counts:?}");
    });
}

/// A peer that stops in the middle costs its own transfer at the deadline. The
/// other one finishes, and the capacity comes back.
#[test]
fn a_silent_peer_costs_only_its_own_transfer() {
    run(|cx| async move {
        let versions = ProtocolVersionRange::default();
        let limit = Duration::from_secs(5);
        let mut hub = Node::hub(&cx, embedded_until(budget(1000), versions, limit)).await;
        let address = hub.quic.local_addr();
        let small = payload(2, 100_000);
        let stop = AtomicBool::new(false);
        let finish = Finish::new(2);

        let hub_side = async {
            let mut names = vec![FIRST, SECOND];
            let mine = AtomicBool::new(false);
            hub.run(&cx, |cx, quic, atp| {
                admit(cx, quic, atp, &mut names);
                if atp.budget_snapshot().active_transfers == 1 {
                    stop.store(true, Ordering::Release);
                }
                finish.reached(&mine, ended(atp, 2))
            })
            .await;
        };
        let peers = async {
            let mut silent = Node::dial(&cx, address, embedded(budget(1000), versions)).await;
            silent.start(&cx, HUB, &payload(1, 4_000_000));
            silent
                .run(&cx, |_, _, _| stop.load(Ordering::Acquire))
                .await;
            // Nobody drives the first one from here on.
            let mut other = Node::dial(&cx, address, embedded(budget(1000), versions)).await;
            other.start(&cx, HUB, &small);
            let mine = AtomicBool::new(false);
            other
                .run(&cx, |_, _, atp| finish.reached(&mine, ended(atp, 1)))
                .await;
            assert_eq!(split(other.retire(), HUB).1, [completed(&small)]);
        };
        zip(hub_side, peers).await;

        let peer = hub.atp.peer_budget_snapshot(FIRST).unwrap();
        assert_eq!(peer.reserved_bytes, 4_000_000 + OVERHEAD);
        let mut outcomes = Vec::new();
        for transfer in hub.retire() {
            let EmbeddedTransferId::Inbound(id) = transfer.transfer_id else {
                panic!("the hub sent nothing");
            };
            outcomes.push((id.peer(), transfer.outcome));
        }
        outcomes.sort_by_key(|(peer, _)| *peer);
        let late = TransferTerminalOutcome::DeadlineExceeded {
            waiting_for: TransferPhase::Payload,
        };
        assert_eq!(outcomes, [(FIRST, late), (SECOND, completed(&small))]);
    });
}

// ---------------------------------------------------------------------------
// E2E-ATPFILE-06: peers that are processes of their own
// ---------------------------------------------------------------------------

fn row(step: &str, observed: &serde_json::Value) {
    let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    println!(
        "E2E_ROW {}",
        serde_json::json!({
            "schema_version": 1,
            "bead_id": "asupersync-bi2462.199",
            "scenario_id": "E2E-ATPFILE-06",
            "step": step,
            "commit": commit,
            "observed": observed,
        })
    );
}

struct PeerProcess(Child);

impl PeerProcess {
    fn start(hub: SocketAddr, seed: u8, length: usize) -> Self {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "peer_process", "--ignored", "--nocapture"])
            .env("UCR23_HUB", hub.to_string())
            .env("UCR23_SEED", seed.to_string())
            .env("UCR23_LENGTH", length.to_string())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        Self(child)
    }

    fn succeeded(&mut self) -> bool {
        self.0.wait().unwrap().success()
    }

    /// SIGKILL: the peer cannot tell the hub that it ends.
    fn kill(&mut self) {
        self.0.kill().unwrap();
        assert!(!self.0.wait().unwrap().success());
    }
}

impl Drop for PeerProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// Ignored on purpose: E2E-ATPFILE-06 starts it as a process of its own.
#[test]
#[ignore = "started by E2E-ATPFILE-06 as a process of its own"]
fn peer_process() {
    let variable = |name| std::env::var(name).expect("the scenario sets it");
    let hub = variable("UCR23_HUB").parse().unwrap();
    let seed = variable("UCR23_SEED").parse().unwrap();
    let length = variable("UCR23_LENGTH").parse().unwrap();
    run(move |cx| async move {
        let atp = embedded(budget(16 << 10), ProtocolVersionRange::default());
        let mut node = Node::dial(&cx, hub, atp).await;
        let bytes = payload(seed, length);
        let id = node.start(&cx, HUB, &bytes);
        assert_eq!(id.number(), 1, "the first transfer of this process");
        node.run(&cx, |_, _, atp| atp.outbound_outcome(id).is_some())
            .await;
        assert_eq!(node.atp.outbound_outcome(id), Some(&completed(&bytes)));
    });
}

/// Two peer processes send their first transfer to one hub. One is killed in
/// the middle and comes back as a new process, so on another port; its first
/// transfer has the number 1 once more.
#[test]
fn e2e_atpfile_06_two_peer_processes_and_one_that_returns() {
    run(|cx| async move {
        const LARGE: usize = 4_000_000;
        let versions = ProtocolVersionRange::default();
        let mut hub = Node::hub(&cx, embedded(budget(1000), versions)).await;
        let address = hub.quic.local_addr();

        // The one that will be killed connects first.
        let mut killed = PeerProcess::start(address, 1, LARGE);
        let mut connection = None;
        let mut names = vec![FIRST];
        hub.run(&cx, |cx, quic, atp| {
            for (_, id) in admit(cx, quic, atp, &mut names) {
                connection = Some(id);
            }
            atp.budget_snapshot().active_transfers == 1
        })
        .await;
        killed.kill();
        let small = payload(2, 150_000);
        let mut steady = PeerProcess::start(address, 2, small.len());
        names.push(SECOND);
        hub.run(&cx, |cx, quic, atp| {
            admit(cx, quic, atp, &mut names);
            !atp.completed_inbound_ids().is_empty()
        })
        .await;
        let ids = hub.atp.completed_inbound_ids();
        let arrived = hub.atp.take_completed_inbound(ids[0]).unwrap();
        let intact = ids[0].peer() == SECOND && arrived.payload == small[..];
        row(
            "the other peer",
            &serde_json::json!({"payload_intact": intact, "bytes": arrived.payload.len()}),
        );
        assert!(intact);

        // The first one's transfer is still active; its caller ends the peer.
        let held = hub.atp.peer_budget_snapshot(FIRST).unwrap().reserved_bytes;
        assert_eq!(held, LARGE + OVERHEAD);
        let retired = hub.atp.remove_peer(FIRST).unwrap();
        hub.quic
            .remove_connection(&cx, connection.unwrap())
            .unwrap();
        assert_eq!(retired.len(), 1);
        assert!(matches!(
            retired[0].outcome,
            TransferTerminalOutcome::Cancelled { .. }
        ));
        assert_eq!(
            hub.atp.remove_peer(FIRST),
            Err(EmbeddedAtpError::UnknownPeer(FIRST))
        );

        let large = payload(3, 1_000_000);
        let mut returned = PeerProcess::start(address, 3, large.len());
        names.push(FIRST);
        let mut new_connection = None;
        hub.run(&cx, |cx, quic, atp| {
            for (_, id) in admit(cx, quic, atp, &mut names) {
                new_connection = Some(id);
            }
            !atp.completed_inbound_ids().is_empty()
        })
        .await;
        assert_ne!(new_connection, connection);
        let ids = hub.atp.completed_inbound_ids();
        let arrived = hub.atp.take_completed_inbound(ids[0]).unwrap();
        let intact = ids[0].peer() == FIRST && arrived.payload == large[..];
        // The hub still has to send its acknowledgements.
        let both_ended = Arc::new(AtomicBool::new(false));
        let watcher = std::thread::spawn({
            let both_ended = Arc::clone(&both_ended);
            move || {
                let succeeded = (steady.succeeded(), returned.succeeded());
                both_ended.store(true, Ordering::Release);
                succeeded
            }
        });
        hub.run(&cx, |_, _, _| both_ended.load(Ordering::Acquire))
            .await;
        let succeeded = watcher.join().unwrap();
        let retired = hub.retire();
        row(
            "a peer returns on another port",
            &serde_json::json!({
                "payload_intact": intact,
                "bytes": arrived.payload.len(),
                "reserved_bytes": hub.atp.budget_snapshot().reserved_bytes,
            }),
        );
        assert!(intact);
        assert_eq!(
            succeeded,
            (true, true),
            "both processes saw their acknowledgement"
        );
        assert_eq!(retired.len(), 2);
    });
}
