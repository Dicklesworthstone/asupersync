#![allow(clippy::cast_possible_truncation)]
use super::*;
use crate::net::quic_native::{
    NativeQuicConnectionConfig, drop_app_data_packet, establish_loopback, pump_app_data,
};
use proptest::prelude::*;
use std::cell::RefCell;

const PEER: EmbeddedPeerId = EmbeddedPeerId(1);
const OTHER: EmbeddedPeerId = EmbeddedPeerId(2);
const KEY: [u8; 32] = [7; 32];
const NONCE: [u8; NONCE_BYTES] = [9; NONCE_BYTES];
const TIMEOUT: Duration = Duration::from_secs(10);
const START: Time = Time::from_secs(100);
const PACKET: usize = 1200;
const OVERHEAD: usize = 100;

type Endpoint = EmbeddedAtpEndpoint<TestSigner>;

/// The HMAC signer, with two faults to switch on.
struct TestSigner {
    inner: HmacManifestSigner,
    /// The next call cancels this `Cx`, so the rest of the turn fails.
    cancel_next: RefCell<Option<Cx>>,
    /// Handed out in place of a real signature.
    signature: RefCell<Option<Vec<u8>>>,
}

impl TestSigner {
    fn cancel_if_armed(&self) {
        if let Some(cx) = self.cancel_next.borrow_mut().take() {
            cx.set_cancel_requested(true);
        }
    }
}

impl ExternalTransferSigner for TestSigner {
    fn signer_id(&self) -> &str {
        self.inner.signer_id()
    }

    fn sign_manifest(&self, request: &TransferSignatureRequest) -> Result<Vec<u8>, SignerError> {
        self.cancel_if_armed();
        match self.signature.borrow_mut().take() {
            Some(signature) => Ok(signature),
            None => self.inner.sign_manifest(request),
        }
    }

    fn verify_manifest(
        &self,
        request: &TransferSignatureRequest,
        signature: &[u8],
    ) -> Result<(), SignerError> {
        self.cancel_if_armed();
        self.inner.verify_manifest(request, signature)
    }
}

struct Setup {
    budget: CallerTransferBudget,
    grant: PeerGrant,
    versions: ProtocolVersionRange,
    signer: HmacManifestSigner,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            budget: CallerTransferBudget {
                total_memory_budget_bytes: 1 << 20,
                per_transfer_overhead_bytes: OVERHEAD,
                max_send_queue_depth: 64,
                max_concurrent_transfers: 8,
                max_chunk_payload_bytes: 16 * 1024,
            },
            grant: PeerGrant {
                max_bytes: 1 << 20,
                max_inflight_transfers: 8,
            },
            versions: ProtocolVersionRange::default(),
            signer: HmacManifestSigner::new("test", KEY),
        }
    }
}

impl Setup {
    fn versions(min_version: u32, max_version: u32) -> Self {
        Self {
            versions: ProtocolVersionRange::new(min_version, max_version).unwrap(),
            ..Self::default()
        }
    }

    fn endpoint(self, cx: &Cx) -> Endpoint {
        let signer = TestSigner {
            inner: self.signer,
            cancel_next: RefCell::new(None),
            signature: RefCell::new(None),
        };
        let mut endpoint =
            EmbeddedAtpEndpoint::new(signer, self.versions, self.budget, TIMEOUT).unwrap();
        endpoint
            .register_peer(cx, PEER, cid(1), self.grant)
            .unwrap();
        endpoint
    }
}

fn cid(byte: u8) -> ConnectionId {
    ConnectionId::new(&[byte; 8]).unwrap()
}

fn payload(seed: u8, len: usize) -> Bytes {
    (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(29) ^ (i >> 8)) as u8))
        .collect::<Vec<u8>>()
        .into()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn completed(payload: &[u8]) -> TransferTerminalOutcome {
    TransferTerminalOutcome::Completed {
        bytes_transferred: payload.len() as u64,
        payload_sha256: sha256(payload),
    }
}

fn failed(reason: &str) -> TransferTerminalOutcome {
    TransferTerminalOutcome::Failed {
        reason: reason.to_owned(),
    }
}

fn rejected(reason: &str) -> TransferTerminalOutcome {
    TransferTerminalOutcome::RejectedByPeer {
        reason: reason.to_owned(),
    }
}

fn small_windows() -> NativeQuicConnectionConfig {
    NativeQuicConnectionConfig {
        send_window: 4096,
        recv_window: 4096,
        connection_send_limit: 8192,
        connection_recv_limit: 8192,
        ..NativeQuicConnectionConfig::default()
    }
}

fn connections(cx: &Cx, config: NativeQuicConnectionConfig) -> (QuicConnection, QuicConnection) {
    let mut client = QuicConnection::client(config);
    let mut server = QuicConnection::server(config);
    client.record_verified_server_identity();
    establish_loopback(cx, &mut client, &mut server).unwrap();
    (client, server)
}

/// An endpoint and its end of the connection.
struct Side {
    endpoint: Endpoint,
    connection: QuicConnection,
    packets: usize,
}

impl Side {
    fn new(endpoint: Endpoint, connection: QuicConnection) -> Self {
        Self {
            endpoint,
            connection,
            packets: 0,
        }
    }

    fn drive(&mut self, cx: &Cx, now: Time) -> Result<DriveTurnReport, EmbeddedAtpError> {
        self.endpoint.drive_at(cx, now, PEER, &mut self.connection)
    }

    fn start(&mut self, cx: &Cx, now: Time, payload: &Bytes) -> OutboundTransferId {
        let handle = self
            .endpoint
            .start_send_at(cx, now, PEER, payload.clone())
            .unwrap();
        let id = handle.transfer_id();
        handle.disarm();
        id
    }

    fn take_all(&mut self) -> Vec<Vec<u8>> {
        self.endpoint
            .completed_inbound_ids()
            .into_iter()
            .map(|id| self.endpoint.take_completed_inbound(id).unwrap().payload)
            .collect()
    }

    fn only_inbound(&self) -> InboundTransferId {
        let numbers: Vec<u64> = self.endpoint.peers[&PEER].inbound.keys().copied().collect();
        assert_eq!(numbers.len(), 1, "{numbers:?}");
        InboundTransferId {
            peer: PEER,
            number: numbers[0],
        }
    }

    /// Carry one packet to `to`; every `lose_every`-th one is lost.
    fn carry(&mut self, cx: &Cx, now: Time, to: &mut QuicConnection, lose_every: usize) -> usize {
        self.packets += 1;
        if lose_every > 0 && self.packets % lose_every == 0 {
            drop_app_data_packet(cx, &mut self.connection, PACKET).unwrap()
        } else {
            let now_micros = now.as_nanos() / 1000;
            pump_app_data(cx, &mut self.connection, to, PACKET, now_micros).unwrap()
        }
    }
}

/// Two endpoints on one connection, with a clock that only the test moves.
struct Link {
    cx: Cx,
    now: Time,
    client: Side,
    server: Side,
    lose_every: usize,
}

impl Link {
    fn new(client: Setup, server: Setup, config: NativeQuicConnectionConfig) -> Self {
        let cx = Cx::for_testing();
        let (client_connection, server_connection) = connections(&cx, config);
        Self {
            now: START,
            client: Side::new(client.endpoint(&cx), client_connection),
            server: Side::new(server.endpoint(&cx), server_connection),
            lose_every: 0,
            cx,
        }
    }

    fn plain() -> Self {
        Self::new(
            Setup::default(),
            Setup::default(),
            NativeQuicConnectionConfig::default(),
        )
    }

    /// A turn on each side, then a packet each way. `false`: nothing happened.
    fn turn(&mut self) -> bool {
        let quiet = DriveTurnReport::default();
        let mut busy = self.client.drive(&self.cx, self.now).unwrap() != quiet;
        busy |= self.server.drive(&self.cx, self.now).unwrap() != quiet;
        self.carry() || busy
    }

    fn carry(&mut self) -> bool {
        let moved = self.client.carry(
            &self.cx,
            self.now,
            &mut self.server.connection,
            self.lose_every,
        ) + self.server.carry(
            &self.cx,
            self.now,
            &mut self.client.connection,
            self.lose_every,
        );
        moved > 0
    }

    fn settle(&mut self) {
        for _ in 0..50_000 {
            if !self.turn() {
                return;
            }
        }
        panic!("the two endpoints never came to rest");
    }

    fn assert_nothing_reserved(&mut self) {
        for side in [&mut self.client, &mut self.server] {
            side.endpoint.drain_retired();
            assert_accounts_agree(&side.endpoint);
            let budget = side.endpoint.budget_snapshot();
            assert_eq!(budget.reserved_bytes, 0);
            assert_eq!(budget.available_bytes, budget.total_budget_bytes);
            assert_eq!(budget.active_transfers, 0);
            assert_eq!(budget.pending_retirement_transfers, 0);
            assert_eq!(budget.queued_chunks, 0);
            // However the transfers ended, only the two hellos are left.
            assert_eq!(side.connection.inner().streams().len(), 2);
        }
    }
}

/// The two ledgers are the sum of what the transfers hold, and within bounds.
fn assert_accounts_agree(endpoint: &Endpoint) {
    let (mut all_bytes, mut all_transfers) = (0, 0);
    for peer in endpoint.peers.values() {
        let bytes = peer
            .outbound
            .values()
            .map(|transfer| transfer.reserved_bytes)
            .chain(
                peer.inbound
                    .values()
                    .map(|transfer| transfer.reserved_bytes),
            )
            .sum::<usize>();
        let transfers = peer.outbound.len() + peer.inbound.len();
        assert_eq!((peer.reserved_bytes, peer.transfers), (bytes, transfers));
        assert!(bytes <= peer.grant.max_bytes);
        assert!(transfers <= peer.grant.max_inflight_transfers);
        all_bytes += bytes;
        all_transfers += transfers;
        for transfer in peer.inbound.values() {
            let held = transfer.payload.as_ref().map_or(0, Vec::capacity);
            assert!(held <= transfer.reserved_bytes, "{held} bytes held");
        }
    }
    assert_eq!(
        (endpoint.ledger.reserved_bytes, endpoint.ledger.transfers),
        (all_bytes, all_transfers)
    );
    assert!(all_bytes <= endpoint.budget.total_memory_budget_bytes);
    assert!(all_transfers <= endpoint.budget.max_concurrent_transfers);
}

/// The endpoint under test is the server; the test writes the client's bytes.
struct Raw {
    cx: Cx,
    now: Time,
    side: Side,
    raw: QuicConnection,
}

impl Raw {
    fn new(setup: Setup, config: NativeQuicConnectionConfig) -> Self {
        let cx = Cx::for_testing();
        let (raw, connection) = connections(&cx, config);
        Self {
            now: START,
            side: Side::new(setup.endpoint(&cx), connection),
            raw,
            cx,
        }
    }

    fn plain() -> Self {
        Self::new(Setup::default(), NativeQuicConnectionConfig::default())
    }

    /// Turns of the endpoint until neither side has anything to send.
    fn settle(&mut self) -> DriveTurnReport {
        let mut total = DriveTurnReport::default();
        for _ in 0..10_000 {
            let report = self.side.drive(&self.cx, self.now).unwrap();
            let quiet = report == DriveTurnReport::default();
            total.payload_bytes_sent += report.payload_bytes_sent;
            total.payload_bytes_received += report.payload_bytes_received;
            total.newly_terminal.extend(report.newly_terminal);
            total.refused_inbound += report.refused_inbound;
            total.lost_peers.extend(report.lost_peers);
            let now_micros = self.now.as_nanos() / 1000;
            let moved = pump_app_data(
                &self.cx,
                &mut self.raw,
                &mut self.side.connection,
                PACKET,
                now_micros,
            )
            .unwrap()
                + self.side.carry(&self.cx, self.now, &mut self.raw, 0);
            if quiet && moved == 0 {
                return total;
            }
        }
        panic!("the endpoint never came to rest");
    }

    fn send_uni(&mut self, bytes: impl Into<Bytes>) -> StreamId {
        let stream = self.raw.open_uni_stream(&self.cx).unwrap();
        self.raw
            .write_stream(&self.cx, stream, bytes.into(), true)
            .unwrap();
        stream
    }

    fn send(&mut self, bytes: impl Into<Bytes>, fin: bool) -> StreamId {
        let stream = self.raw.open_bidi_stream(&self.cx).unwrap();
        self.raw
            .write_stream(&self.cx, stream, bytes.into(), fin)
            .unwrap();
        stream
    }

    /// Greet, and return the nonce of the endpoint.
    fn greet(&mut self) -> [u8; NONCE_BYTES] {
        self.send_uni(
            Hello {
                versions: ProtocolVersionRange::default(),
                nonce: NONCE,
            }
            .encode(),
        );
        self.settle();
        // The first unidirectional stream of a server.
        let hello = self.raw.read_stream(&self.cx, StreamId(3), 4096).unwrap();
        Hello::decode(&hello).unwrap().nonce
    }

    fn answer(&mut self, stream: StreamId) -> Option<Answer> {
        let bytes = self.raw.read_stream(&self.cx, stream, 4096).unwrap();
        self.raw
            .is_stream_eof(stream)
            .unwrap()
            .then(|| Answer::decode(&bytes).unwrap())
    }
}

fn signed_head(nonce: [u8; NONCE_BYTES], stream: StreamId, announced: &[u8]) -> Vec<u8> {
    let request = TransferSignatureRequest {
        protocol_version: ATP_EMBEDDED_PROTOCOL_V1,
        receiver_nonce: nonce,
        stream_id: stream.0,
        payload_len: announced.len() as u64,
        payload_sha256: sha256(announced),
    };
    let signature = HmacManifestSigner::new("raw", KEY)
        .sign_manifest(&request)
        .unwrap();
    Manifest {
        version: request.protocol_version,
        payload_len: request.payload_len,
        payload_sha256: request.payload_sha256,
        signature,
    }
    .encode()
    .unwrap()
    .to_vec()
}

fn transfer_bytes(nonce: [u8; NONCE_BYTES], stream: StreamId, payload: &[u8]) -> Vec<u8> {
    let mut bytes = signed_head(nonce, stream, payload);
    bytes.extend_from_slice(payload);
    bytes
}

// ---------------------------------------------------------------- wire format

#[test]
fn a_hello_is_read_back_and_anything_else_is_refused() {
    let hello = Hello {
        versions: ProtocolVersionRange::new(2, 5).unwrap(),
        nonce: NONCE,
    };
    let wire = hello.encode();
    assert_eq!(wire.len(), HELLO_BYTES);
    assert_eq!(Hello::decode(&wire), Some(hello));
    for end in 0..wire.len() {
        assert_eq!(Hello::decode(&wire[..end]), None, "{end} bytes");
    }
    let mut long = wire.to_vec();
    long.push(0);
    assert_eq!(Hello::decode(&long), None);
    let mut magic = wire.to_vec();
    magic[0] ^= 1;
    assert_eq!(Hello::decode(&magic), None);
    // Version 0 does not exist, and a range must not be empty.
    for (min_version, max_version) in [(0_u32, 1_u32), (3, 2)] {
        let mut range = wire.to_vec();
        range[8..12].copy_from_slice(&min_version.to_be_bytes());
        range[12..16].copy_from_slice(&max_version.to_be_bytes());
        assert_eq!(Hello::decode(&range), None);
    }
}

#[test]
fn a_manifest_says_how_many_bytes_are_missing() {
    for signature_len in [0, 32, MAX_SIGNATURE_BYTES] {
        let manifest = Manifest {
            version: 1,
            payload_len: u64::MAX,
            payload_sha256: [3; 32],
            signature: vec![5; signature_len],
        };
        let wire = manifest.encode().unwrap();
        assert_eq!(wire.len(), MANIFEST_FIXED_BYTES + signature_len);
        for end in 0..wire.len() {
            let missing = Manifest::missing(&wire[..end]).unwrap();
            assert!(missing > 0 && end + missing <= wire.len(), "{end} bytes");
        }
        assert_eq!(Manifest::missing(&wire), Some(0));
        assert_eq!(Manifest::decode(&wire), Some(manifest));
    }
    let long = Manifest {
        version: 1,
        payload_len: 0,
        payload_sha256: [3; 32],
        signature: vec![5; MAX_SIGNATURE_BYTES + 1],
    };
    assert_eq!(long.encode(), None);
    let mut head = vec![0; MANIFEST_FIXED_BYTES];
    let announced = u16::try_from(MAX_SIGNATURE_BYTES + 1).unwrap();
    head[MANIFEST_FIXED_BYTES - 2..].copy_from_slice(&announced.to_be_bytes());
    assert_eq!(Manifest::missing(&head), None);
}

#[test]
fn an_answer_is_read_back_bounded_and_without_control_characters() {
    let acknowledged = Answer::Acknowledged {
        received_bytes: 77,
        received_sha256: [4; 32],
    };
    let wire = acknowledged.encode();
    assert_eq!(Answer::decode(&wire), Some(acknowledged));
    for end in 0..wire.len() {
        assert_eq!(Answer::decode(&wire[..end]), None, "{end} bytes");
    }
    let mut long = wire.to_vec();
    long.push(0);
    assert_eq!(Answer::decode(&long), None);

    // The cut falls inside a two-byte character.
    let reason = format!("{}\u{e9}", "x".repeat(MAX_REASON_BYTES - 1));
    let wire = Answer::refused(reason).encode();
    assert_eq!(
        Answer::decode(&wire),
        Some(Answer::refused("x".repeat(MAX_REASON_BYTES - 1)))
    );
    assert_eq!(
        Answer::decode(&Answer::refused("a\r\n\x1b[31mb").encode()),
        Some(Answer::refused("a[31mb"))
    );
    assert_eq!(Answer::decode(&[]), None);
    assert_eq!(Answer::decode(&[3, 1]), None);
    assert_eq!(
        Answer::decode(&vec![ANSWER_REFUSED; MAX_ANSWER_BYTES + 1]),
        None
    );
}

#[test]
fn every_field_of_a_signature_request_is_signed() {
    let request = TransferSignatureRequest {
        protocol_version: 1,
        receiver_nonce: NONCE,
        stream_id: 4,
        payload_len: 10,
        payload_sha256: [1; 32],
    };
    let signer = HmacManifestSigner::new("signer", KEY);
    let signature = signer.sign_manifest(&request).unwrap();
    signer.verify_manifest(&request, &signature).unwrap();
    let mut changed = vec![request.clone(); 5];
    changed[0].protocol_version = 2;
    changed[1].receiver_nonce[0] ^= 1;
    changed[2].stream_id = 8;
    changed[3].payload_len = 11;
    changed[4].payload_sha256[31] ^= 1;
    for request in &changed {
        assert!(signer.verify_manifest(request, &signature).is_err());
    }
    assert!(!format!("{signer:?}").contains("7, 7"));
}

// ------------------------------------------------------------- two endpoints

#[test]
fn both_sides_send_first_and_every_payload_arrives() {
    let mut link = Link::plain();
    let sizes = [0, 1, 1000, 100_000];
    let (mut up, mut down) = (Vec::new(), Vec::new());
    for (i, size) in sizes.into_iter().enumerate() {
        let bytes = payload(i as u8, size);
        up.push((link.client.start(&link.cx, link.now, &bytes), bytes));
        let bytes = payload(100 + i as u8, size);
        down.push((link.server.start(&link.cx, link.now, &bytes), bytes));
    }
    link.settle();

    for (id, bytes) in &up {
        let outcome = link.client.endpoint.outbound_outcome(*id);
        assert_eq!(outcome, Some(&completed(bytes)));
    }
    for (id, bytes) in &down {
        let outcome = link.server.endpoint.outbound_outcome(*id);
        assert_eq!(outcome, Some(&completed(bytes)));
    }
    let sent: Vec<Vec<u8>> = up.iter().map(|(_, bytes)| bytes.to_vec()).collect();
    assert_eq!(link.server.take_all(), sent);
    let sent: Vec<Vec<u8>> = down.iter().map(|(_, bytes)| bytes.to_vec()).collect();
    assert_eq!(link.client.take_all(), sent);
    // A payload is handed out once.
    assert!(link.client.take_all().is_empty());

    // The capacity comes back with the retirement, not before.
    let held = link.client.endpoint.budget_snapshot();
    let expected = 2 * sizes.iter().map(|size| size + OVERHEAD).sum::<usize>();
    assert_eq!(held.reserved_bytes, expected);
    assert_eq!(held.pending_retirement_bytes, expected);
    assert_eq!(held.pending_retirement_transfers, 2 * sizes.len());
    link.assert_nothing_reserved();
    assert_eq!(link.client.endpoint.outbound_outcome(up[0].0), None);
}

#[test]
fn a_payload_larger_than_every_window_arrives() {
    let mut link = Link::new(Setup::default(), Setup::default(), small_windows());
    let up = payload(1, 300_000);
    let down = payload(2, 200_000);
    let up_id = link.client.start(&link.cx, link.now, &up);
    let down_id = link.server.start(&link.cx, link.now, &down);
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(up_id),
        Some(&completed(&up))
    );
    assert_eq!(
        link.server.endpoint.outbound_outcome(down_id),
        Some(&completed(&down))
    );
    assert_eq!(link.server.take_all(), [up.to_vec()]);
    assert_eq!(link.client.take_all(), [down.to_vec()]);
    link.assert_nothing_reserved();
}

#[test]
fn lost_packets_change_nothing() {
    for lose_every in 2..=9 {
        let mut link = Link::new(Setup::default(), Setup::default(), small_windows());
        link.lose_every = lose_every;
        let up = payload(1, 40_000);
        let down = payload(2, 30_000);
        let up_id = link.client.start(&link.cx, link.now, &up);
        let down_id = link.server.start(&link.cx, link.now, &down);
        let cancelled = link.client.start(&link.cx, link.now, &payload(3, 50_000));
        for _ in 0..6 {
            link.turn();
        }
        link.client
            .endpoint
            .cancel_outbound(cancelled, "enough")
            .unwrap();
        link.settle();
        assert_eq!(
            link.client.endpoint.outbound_outcome(up_id),
            Some(&completed(&up)),
            "every {lose_every}th packet lost"
        );
        assert_eq!(
            link.server.endpoint.outbound_outcome(down_id),
            Some(&completed(&down)),
            "every {lose_every}th packet lost"
        );
        assert_eq!(link.server.take_all(), [up.to_vec()]);
        assert_eq!(link.client.take_all(), [down.to_vec()]);
        link.assert_nothing_reserved();
    }
}

#[test]
fn a_connection_carries_more_transfers_than_its_first_stream_credit() {
    let slots = PeerGrant {
        max_bytes: 1 << 20,
        max_inflight_transfers: 2,
    };
    let setup = || Setup {
        grant: slots,
        ..Setup::default()
    };
    let mut link = Link::new(
        setup(),
        setup(),
        NativeQuicConnectionConfig {
            max_local_bidi: 2,
            ..NativeQuicConnectionConfig::default()
        },
    );
    for side in [&mut link.client, &mut link.server] {
        side.connection.inner_mut().set_remote_stream_limits(2, 1);
    }
    for round in 0..20 {
        let bytes = payload(round, 5000);
        let id = link.client.start(&link.cx, link.now, &bytes);
        link.settle();
        assert_eq!(
            link.client.endpoint.outbound_outcome(id),
            Some(&completed(&bytes)),
            "transfer {round}"
        );
        assert_eq!(link.server.take_all(), [bytes.to_vec()]);
        link.assert_nothing_reserved();
    }
}

/// Many more than a QUIC connection lets its peer open at first, and none of
/// their streams stays.
#[test]
fn a_connection_carries_any_number_of_transfers() {
    let mut link = Link::new(Setup::default(), Setup::default(), small_windows());
    link.lose_every = 5;
    for round in 0..500_u32 {
        let bytes = payload(round as u8, 2000);
        let up = link.client.start(&link.cx, link.now, &bytes);
        let down = link.server.start(&link.cx, link.now, &bytes);
        link.settle();
        for (side, id) in [(&link.client, up), (&link.server, down)] {
            assert_eq!(
                side.endpoint.outbound_outcome(id),
                Some(&completed(&bytes)),
                "round {round}"
            );
        }
        assert_eq!(link.server.take_all(), [bytes.to_vec()]);
        assert_eq!(link.client.take_all(), [bytes.to_vec()]);
        link.assert_nothing_reserved();
    }
}

#[test]
fn the_highest_common_version_is_used() {
    let mut link = Link::new(
        Setup::versions(1, 3),
        Setup::versions(2, 5),
        NativeQuicConnectionConfig::default(),
    );
    let version = |side: &Side| {
        side.endpoint
            .peer_budget_snapshot(PEER)
            .unwrap()
            .negotiated_version
    };
    assert_eq!(version(&link.client), None);
    let bytes = payload(1, 100);
    let id = link.client.start(&link.cx, link.now, &bytes);
    link.settle();
    assert_eq!(version(&link.client), Some(3));
    assert_eq!(version(&link.server), Some(3));
    assert_eq!(
        link.client.endpoint.outbound_outcome(id),
        Some(&completed(&bytes))
    );
}

#[test]
fn without_a_common_version_nothing_is_transferred() {
    let mut link = Link::new(
        Setup::versions(1, 1),
        Setup::versions(2, 2),
        NativeQuicConnectionConfig::default(),
    );
    let id = link.client.start(&link.cx, link.now, &payload(1, 100));
    link.settle();
    let refusal = EmbeddedAtpError::VersionRefused {
        local: ProtocolVersionRange::new(1, 1).unwrap(),
        peer: ProtocolVersionRange::new(2, 2).unwrap(),
    };
    assert_eq!(
        link.client.endpoint.outbound_outcome(id),
        Some(&failed(&refusal.to_string()))
    );
    let again = link
        .client
        .endpoint
        .start_send_at(&link.cx, link.now, PEER, payload(1, 100));
    assert_eq!(again.unwrap_err(), refusal);
    let back = link
        .server
        .endpoint
        .start_send_at(&link.cx, link.now, PEER, payload(1, 100));
    assert!(matches!(
        back.unwrap_err(),
        EmbeddedAtpError::VersionRefused { .. }
    ));
    assert!(link.server.endpoint.peers[&PEER].inbound.is_empty());
    link.assert_nothing_reserved();
}

#[test]
fn a_declined_signature_ends_the_transfer_and_the_connection_goes_on() {
    let limited = Setup {
        signer: HmacManifestSigner::new("limited", KEY).with_max_signed_payload_bytes(1000),
        ..Setup::default()
    };
    let mut link = Link::new(
        limited,
        Setup::default(),
        NativeQuicConnectionConfig::default(),
    );
    let declined = link.client.start(&link.cx, link.now, &payload(1, 1001));
    let bytes = payload(2, 1000);
    let signed = link.client.start(&link.cx, link.now, &bytes);
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(declined),
        Some(&TransferTerminalOutcome::DeclinedBySigner {
            reason: "external signer declined transfer: payload 1001 exceeds signer policy \
                     limit 1000"
                .to_owned()
        })
    );
    assert_eq!(
        link.client.endpoint.outbound_outcome(signed),
        Some(&completed(&bytes))
    );
    assert_eq!(link.server.take_all(), [bytes.to_vec()]);
    // The declined one still holds its capacity.
    let held = link.client.endpoint.budget_snapshot();
    assert_eq!(held.reserved_bytes, 1001 + 1000 + 2 * OVERHEAD);
    link.assert_nothing_reserved();
}

#[test]
fn a_signature_that_does_not_fit_the_wire_ends_the_transfer() {
    let mut link = Link::plain();
    let signer = link.client.endpoint.signer();
    *signer.signature.borrow_mut() = Some(vec![1; MAX_SIGNATURE_BYTES + 1]);
    let id = link.client.start(&link.cx, link.now, &payload(1, 100));
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(id),
        Some(&failed("the signature is longer than 128 bytes"))
    );
    assert!(link.server.endpoint.peers[&PEER].inbound.is_empty());
    link.assert_nothing_reserved();
}

#[test]
fn a_signature_with_another_key_is_refused_before_anything_is_reserved() {
    let stranger = Setup {
        signer: HmacManifestSigner::new("stranger", [8; 32]),
        ..Setup::default()
    };
    let mut link = Link::new(
        stranger,
        Setup::default(),
        NativeQuicConnectionConfig::default(),
    );
    let id = link.client.start(&link.cx, link.now, &payload(1, 100_000));
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(id),
        Some(&rejected("the manifest's signature was refused"))
    );
    assert!(link.server.endpoint.peers[&PEER].inbound.is_empty());
    assert_eq!(link.server.endpoint.budget_snapshot().reserved_bytes, 0);
    link.assert_nothing_reserved();
}

#[test]
fn a_payload_above_a_ceiling_is_refused_on_either_side() {
    let small = Setup {
        budget: CallerTransferBudget {
            total_memory_budget_bytes: 5000 + OVERHEAD,
            ..Setup::default().budget
        },
        ..Setup::default()
    };
    let mut link = Link::new(
        Setup::default(),
        small,
        NativeQuicConnectionConfig::default(),
    );
    assert_eq!(link.server.endpoint.max_accepted_transfer_bytes(), 5000);
    // The receiver's ceiling, which the sender cannot know.
    let above = link.client.start(&link.cx, link.now, &payload(1, 5001));
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(above),
        Some(&rejected(
            "payload of 5001 bytes exceeds the receiver's ceiling of 5000"
        ))
    );
    assert_eq!(link.server.endpoint.budget_snapshot().reserved_bytes, 0);
    let bytes = payload(2, 5000);
    let exact = link.client.start(&link.cx, link.now, &bytes);
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(exact),
        Some(&completed(&bytes))
    );
    // The sender's own ceiling.
    link.server.endpoint.drain_retired();
    let own = link
        .server
        .endpoint
        .start_send_at(&link.cx, link.now, PEER, payload(1, 5001));
    assert_eq!(
        own.unwrap_err(),
        EmbeddedAtpError::ExceedsCallerCeiling {
            payload_bytes: 5001,
            max_accepted_bytes: 5000
        }
    );
    link.assert_nothing_reserved();
}

#[test]
fn a_full_send_queue_refuses_and_reserves_nothing() {
    let shallow = Setup {
        budget: CallerTransferBudget {
            max_send_queue_depth: 4,
            max_chunk_payload_bytes: 1000,
            ..Setup::default().budget
        },
        ..Setup::default()
    };
    let mut link = Link::new(
        shallow,
        Setup::default(),
        NativeQuicConnectionConfig::default(),
    );
    // A manifest and two chunks.
    link.client.start(&link.cx, link.now, &payload(1, 1001));
    let before = link.client.endpoint.budget_snapshot();
    assert_eq!((before.queued_chunks, before.available_chunks), (3, 1));
    let refused = link
        .client
        .endpoint
        .start_send_at(&link.cx, link.now, PEER, payload(2, 1));
    assert_eq!(
        refused.unwrap_err(),
        EmbeddedAtpError::SendQueueFull {
            required_chunks: 2,
            available_chunks: 1
        }
    );
    assert_eq!(link.client.endpoint.budget_snapshot(), before);
    link.settle();
    let bytes = payload(2, 3000);
    let id = link.client.start(&link.cx, link.now, &bytes);
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(id),
        Some(&completed(&bytes))
    );
    link.assert_nothing_reserved();
}

#[test]
fn a_dropped_handle_ends_the_transfer_on_both_sides() {
    let mut link = Link::new(Setup::default(), Setup::default(), small_windows());
    let handle = link
        .client
        .endpoint
        .start_send_at(&link.cx, link.now, PEER, payload(1, 60_000))
        .unwrap();
    assert_eq!(handle.peer_id(), PEER);
    let id = handle.transfer_id();
    for _ in 0..8 {
        link.turn();
    }
    let inbound = link.server.only_inbound();
    assert_eq!(link.server.endpoint.inbound_outcome(inbound), None);
    drop(handle);
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(id),
        Some(&TransferTerminalOutcome::DroppedCompletion {
            reason: "caller dropped the completion handle of an active transfer".to_owned()
        })
    );
    assert_eq!(
        link.server.endpoint.inbound_outcome(inbound),
        Some(&TransferTerminalOutcome::Cancelled {
            reason: "the sender cancelled the transfer (code 1)".to_owned()
        })
    );
    for side in [&link.client, &link.server] {
        let held = side.endpoint.budget_snapshot();
        assert_eq!(held.pending_retirement_bytes, 60_000 + OVERHEAD);
        assert_eq!(held.active_transfers, 0);
    }
    link.assert_nothing_reserved();
}

#[test]
fn a_handle_dropped_after_the_end_changes_nothing() {
    let mut link = Link::plain();
    let bytes = payload(1, 1000);
    let handle = link
        .client
        .endpoint
        .start_send_at(&link.cx, link.now, PEER, bytes.clone())
        .unwrap();
    let id = handle.transfer_id();
    link.settle();
    drop(handle);
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(id),
        Some(&completed(&bytes))
    );
}

#[test]
fn either_side_can_cancel_and_the_other_one_learns_it() {
    let mut link = Link::new(Setup::default(), Setup::default(), small_windows());
    let by_sender = link.client.start(&link.cx, link.now, &payload(1, 60_000));
    for _ in 0..8 {
        link.turn();
    }
    let inbound = link.server.only_inbound();
    link.client
        .endpoint
        .cancel_outbound(by_sender, "user pressed stop")
        .unwrap();
    // The first outcome stays.
    link.client
        .endpoint
        .cancel_outbound(by_sender, "again")
        .unwrap();
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(by_sender),
        Some(&TransferTerminalOutcome::Cancelled {
            reason: "user pressed stop".to_owned()
        })
    );
    assert_eq!(
        link.server.endpoint.inbound_outcome(inbound),
        Some(&TransferTerminalOutcome::Cancelled {
            reason: "the sender cancelled the transfer (code 1)".to_owned()
        })
    );
    link.assert_nothing_reserved();

    let by_receiver = link.client.start(&link.cx, link.now, &payload(2, 60_000));
    for _ in 0..8 {
        link.turn();
    }
    let inbound = link.server.only_inbound();
    link.server
        .endpoint
        .cancel_inbound(inbound, "disk is full")
        .unwrap();
    link.settle();
    assert_eq!(
        link.server.endpoint.inbound_outcome(inbound),
        Some(&TransferTerminalOutcome::Cancelled {
            reason: "disk is full".to_owned()
        })
    );
    assert_eq!(
        link.client.endpoint.outbound_outcome(by_receiver),
        Some(&rejected("disk is full"))
    );
    link.assert_nothing_reserved();

    // Both streams are over, and the connection still works.
    let bytes = payload(3, 60_000);
    let next = link.client.start(&link.cx, link.now, &bytes);
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(next),
        Some(&completed(&bytes))
    );
    link.assert_nothing_reserved();
}

#[test]
fn an_unknown_or_active_transfer_cannot_be_retired() {
    let mut link = Link::plain();
    let id = link.client.start(&link.cx, link.now, &payload(1, 10));
    let endpoint = &mut link.client.endpoint;
    assert_eq!(
        endpoint.retire_outbound(id),
        Err(EmbeddedAtpError::TransferStillActive(
            EmbeddedTransferId::Outbound(id)
        ))
    );
    endpoint.cancel_outbound(id, "stop").unwrap();
    let retired = endpoint.retire_outbound(id).unwrap();
    assert_eq!(retired.transfer_id, EmbeddedTransferId::Outbound(id));
    // Once is enough, and a number is never used again.
    let unknown = EmbeddedAtpError::UnknownTransfer(EmbeddedTransferId::Outbound(id));
    assert_eq!(endpoint.retire_outbound(id), Err(unknown.clone()));
    assert_eq!(endpoint.cancel_outbound(id, "stop"), Err(unknown));
    let next = link.client.start(&link.cx, link.now, &payload(1, 10));
    assert_ne!(next, id);
    let missing = InboundTransferId {
        peer: PEER,
        number: next.number(),
    };
    assert_eq!(
        link.client.endpoint.retire_inbound(missing),
        Err(EmbeddedAtpError::UnknownTransfer(
            EmbeddedTransferId::Inbound(missing)
        ))
    );
}

#[test]
fn an_unclaimed_payload_comes_out_with_the_retirement() {
    let mut link = Link::plain();
    let bytes = payload(1, 1000);
    link.client.start(&link.cx, link.now, &bytes);
    link.settle();
    let inbound = link.server.only_inbound();
    let retired = link.server.endpoint.retire_inbound(inbound).unwrap();
    assert_eq!(retired.outcome, completed(&bytes));
    let unclaimed = retired.unclaimed.unwrap();
    assert_eq!(unclaimed.payload, bytes.to_vec());
    assert_eq!(unclaimed.payload_sha256, sha256(&bytes));
    assert_eq!(unclaimed.transfer_id, inbound);
    link.assert_nothing_reserved();
}

#[test]
fn a_cancelled_turn_is_taken_up_again() {
    let mut link = Link::new(Setup::default(), Setup::default(), small_windows());
    let bytes = payload(1, 30_000);
    let id = link.client.start(&link.cx, link.now, &bytes);

    // Cancelled before the turn, inside the sender's turn after the stream was
    // opened, and inside the receiver's turn after the manifest was read.
    link.cx.set_cancel_requested(true);
    assert_eq!(
        link.client.drive(&link.cx, link.now),
        Err(EmbeddedAtpError::Cancelled)
    );
    let refused = link
        .client
        .endpoint
        .start_send_at(&link.cx, link.now, PEER, bytes.clone());
    assert_eq!(refused.unwrap_err(), EmbeddedAtpError::Cancelled);
    link.cx.set_cancel_requested(false);

    for armed in ["sender", "receiver"] {
        let side = if armed == "sender" {
            &link.client
        } else {
            &link.server
        };
        *side.endpoint.signer().cancel_next.borrow_mut() = Some(link.cx.clone());
        let mut cancelled = 0;
        for _ in 0..20 {
            for side in [&mut link.client, &mut link.server] {
                if side.drive(&link.cx, link.now) == Err(EmbeddedAtpError::Cancelled) {
                    cancelled += 1;
                    link.cx.set_cancel_requested(false);
                }
            }
            if cancelled > 0 {
                break;
            }
            link.carry();
        }
        assert_eq!(cancelled, 1, "the {armed}'s turn was cancelled once");
        assert_accounts_agree(&link.client.endpoint);
        assert_accounts_agree(&link.server.endpoint);
    }
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(id),
        Some(&completed(&bytes))
    );
    assert_eq!(link.server.take_all(), [bytes.to_vec()]);
    link.assert_nothing_reserved();
}

#[test]
fn a_closed_connection_ends_its_transfers_and_the_peer_can_return() {
    let mut link = Link::new(Setup::default(), Setup::default(), small_windows());
    let id = link.client.start(&link.cx, link.now, &payload(1, 60_000));
    for _ in 0..8 {
        link.turn();
    }
    let now_micros = link.now.as_nanos() / 1000;
    link.client
        .connection
        .begin_close(&link.cx, now_micros, 0)
        .unwrap();
    let report = link.client.drive(&link.cx, link.now).unwrap();
    assert_eq!(report.newly_terminal, [EmbeddedTransferId::Outbound(id)]);
    assert_eq!(report.lost_peers, [PEER]);
    assert_eq!(
        link.client.endpoint.outbound_outcome(id),
        Some(&TransferTerminalOutcome::ConnectionLost {
            reason: "the connection was closed".to_owned()
        })
    );
    // Reported once; nothing new starts on this connection.
    assert_eq!(
        link.client.drive(&link.cx, link.now),
        Ok(DriveTurnReport::default())
    );
    let refused = link
        .client
        .endpoint
        .start_send_at(&link.cx, link.now, PEER, payload(1, 1));
    assert_eq!(refused.unwrap_err(), EmbeddedAtpError::ConnectionLost(PEER));

    // A new connection of the same peer.
    let endpoint = &mut link.client.endpoint;
    let again = endpoint.register_peer(&link.cx, PEER, cid(2), Setup::default().grant);
    assert_eq!(again, Err(EmbeddedAtpError::DuplicatePeer(PEER)));
    let retired = endpoint.remove_peer(PEER).unwrap();
    assert_eq!(retired.len(), 1);
    assert_eq!(endpoint.budget_snapshot().reserved_bytes, 0);
    assert_eq!(
        endpoint.remove_peer(PEER),
        Err(EmbeddedAtpError::UnknownPeer(PEER))
    );
    endpoint
        .register_peer(&link.cx, PEER, cid(2), Setup::default().grant)
        .unwrap();
    let duplicate = endpoint.register_peer(&link.cx, OTHER, cid(2), Setup::default().grant);
    assert_eq!(
        duplicate,
        Err(EmbeddedAtpError::DuplicateConnection(cid(2)))
    );
    link.server.endpoint.remove_peer(PEER).unwrap();
    link.server
        .endpoint
        .register_peer(&link.cx, PEER, cid(2), Setup::default().grant)
        .unwrap();
    let (client, server) = connections(&link.cx, NativeQuicConnectionConfig::default());
    link.client.connection = client;
    link.server.connection = server;
    let bytes = payload(2, 60_000);
    let next = link.client.start(&link.cx, link.now, &bytes);
    assert_ne!(next, id);
    link.settle();
    assert_eq!(
        link.client.endpoint.outbound_outcome(next),
        Some(&completed(&bytes))
    );
    link.assert_nothing_reserved();
}

#[test]
fn shutdown_ends_and_returns_every_transfer() {
    let mut link = Link::new(Setup::default(), Setup::default(), small_windows());
    let up = link.client.start(&link.cx, link.now, &payload(1, 60_000));
    link.server.start(&link.cx, link.now, &payload(2, 60_000));
    for _ in 0..8 {
        link.turn();
    }
    let inbound = link.client.only_inbound();
    let retired = link.client.endpoint.shutdown();
    let ids: Vec<EmbeddedTransferId> = retired.iter().map(|one| one.transfer_id).collect();
    assert_eq!(
        ids,
        [
            EmbeddedTransferId::Outbound(up),
            EmbeddedTransferId::Inbound(inbound)
        ]
    );
    for one in &retired {
        assert_eq!(
            one.outcome,
            TransferTerminalOutcome::Cancelled {
                reason: "endpoint shutdown".to_owned()
            }
        );
        assert_eq!(one.unclaimed, None);
    }
    let endpoint = &mut link.client.endpoint;
    assert_eq!(endpoint.budget_snapshot().reserved_bytes, 0);
    assert!(endpoint.shutdown().is_empty());
    let refused = endpoint.start_send_at(&link.cx, link.now, PEER, payload(1, 1));
    assert_eq!(refused.unwrap_err(), EmbeddedAtpError::ShutDown);
    assert_eq!(
        link.client.drive(&link.cx, link.now),
        Err(EmbeddedAtpError::ShutDown)
    );
}

#[test]
fn one_peer_cannot_use_up_the_grant_of_another() {
    let cx = Cx::for_testing();
    let config = small_windows();
    let grant = PeerGrant {
        max_bytes: 40_000,
        max_inflight_transfers: 2,
    };
    let mut hub = Setup {
        grant,
        budget: CallerTransferBudget {
            total_memory_budget_bytes: 80_000,
            max_concurrent_transfers: 4,
            ..Setup::default().budget
        },
        ..Setup::default()
    }
    .endpoint(&cx);
    hub.register_peer(&cx, OTHER, cid(2), grant).unwrap();
    let mut links: Vec<(EmbeddedPeerId, Side, QuicConnection)> = [PEER, OTHER]
        .into_iter()
        .map(|peer| {
            let (client, server) = connections(&cx, config);
            let side = Side::new(Setup::default().endpoint(&cx), client);
            (peer, side, server)
        })
        .collect();
    let run = |hub: &mut Endpoint, links: &mut Vec<(EmbeddedPeerId, Side, QuicConnection)>| {
        for _ in 0..5000 {
            let mut moved = 0;
            for (peer, side, hub_connection) in links.iter_mut() {
                side.drive(&cx, START).unwrap();
                hub.drive_at(&cx, START, *peer, hub_connection).unwrap();
                moved += side.carry(&cx, START, hub_connection, 0);
                moved +=
                    pump_app_data(&cx, hub_connection, &mut side.connection, PACKET, 0).unwrap();
            }
            assert_accounts_agree(hub);
            if moved == 0 {
                return;
            }
        }
        panic!("the hub never came to rest");
    };

    // The first peer fills its two slots; nobody retires them.
    let small = payload(1, 1000);
    let mut greedy = Vec::new();
    for _ in 0..4 {
        greedy.push(links[0].1.start(&cx, START, &small));
    }
    run(&mut hub, &mut links);
    let outcomes: Vec<_> = greedy
        .iter()
        .map(|id| links[0].1.endpoint.outbound_outcome(*id).unwrap().clone())
        .collect();
    let refused = rejected("the receiver has no capacity for this transfer now");
    assert_eq!(
        outcomes,
        [
            completed(&small),
            completed(&small),
            refused.clone(),
            refused.clone()
        ]
    );

    // The second one still has all of its own: two slots and 40,000 bytes.
    let large = payload(2, 40_000 - OVERHEAD);
    let own = links[1].1.start(&cx, START, &large);
    let above = links[1].1.start(&cx, START, &payload(3, 1));
    run(&mut hub, &mut links);
    let other = &links[1].1.endpoint;
    assert_eq!(other.outbound_outcome(own), Some(&completed(&large)));
    assert_eq!(other.outbound_outcome(above), Some(&refused));
    assert_eq!(
        hub.peer_budget_snapshot(PEER).unwrap().reserved_bytes,
        2 * (1000 + OVERHEAD)
    );
    let snapshot = hub.peer_budget_snapshot(OTHER).unwrap();
    assert_eq!(snapshot.reserved_bytes, 40_000);
    assert_eq!(snapshot.inflight_transfers, 1);

    // Retirement gives the first peer its slots back.
    hub.drain_retired();
    let again = links[0].1.start(&cx, START, &small);
    run(&mut hub, &mut links);
    assert_eq!(
        links[0].1.endpoint.outbound_outcome(again),
        Some(&completed(&small))
    );
}

#[test]
fn invalid_configurations_are_refused() {
    let base = Setup::default().budget;
    let cases = [
        CallerTransferBudget {
            total_memory_budget_bytes: OVERHEAD,
            ..base.clone()
        },
        CallerTransferBudget {
            max_send_queue_depth: 0,
            ..base.clone()
        },
        CallerTransferBudget {
            max_concurrent_transfers: 0,
            ..base.clone()
        },
        CallerTransferBudget {
            max_chunk_payload_bytes: 0,
            ..base.clone()
        },
        CallerTransferBudget {
            max_chunk_payload_bytes: MAX_EMBEDDED_CHUNK_BYTES + 1,
            ..base.clone()
        },
    ];
    let create = |budget: CallerTransferBudget, timeout, versions| {
        EmbeddedAtpEndpoint::new(HmacManifestSigner::new("s", KEY), versions, budget, timeout)
            .map(|_| ())
    };
    let versions = ProtocolVersionRange::default();
    for budget in cases {
        let result = create(budget, TIMEOUT, versions);
        assert!(matches!(result, Err(EmbeddedAtpError::InvalidConfig(_))));
    }
    assert_eq!(create(base.clone(), TIMEOUT, versions), Ok(()));
    assert!(create(base.clone(), Duration::ZERO, versions).is_err());
    // The fields are public, so a range can skip its constructor.
    let empty = ProtocolVersionRange {
        min_version: 2,
        max_version: 1,
    };
    assert!(create(base, TIMEOUT, empty).is_err());

    let cx = Cx::for_testing();
    let mut endpoint = Setup::default().endpoint(&cx);
    for (max_bytes, max_inflight_transfers) in [(0, 1), (1, 0)] {
        let grant = PeerGrant {
            max_bytes,
            max_inflight_transfers,
        };
        let result = endpoint.register_peer(&cx, OTHER, cid(2), grant);
        assert!(matches!(result, Err(EmbeddedAtpError::InvalidConfig(_))));
    }
}

// ------------------------------------------------------------------ deadlines

#[test]
fn a_deadline_names_what_was_missing() {
    let expired = |raw: &mut Raw, id: OutboundTransferId| {
        assert_eq!(
            raw.side.endpoint.next_deadline(),
            Some(deadline_after(START, TIMEOUT))
        );
        raw.now = Time::from_nanos(deadline_after(START, TIMEOUT).as_nanos() - 1);
        raw.settle();
        assert_eq!(raw.side.endpoint.outbound_outcome(id), None);
        raw.now = deadline_after(START, TIMEOUT);
        let report = raw.settle();
        assert_eq!(report.newly_terminal, [EmbeddedTransferId::Outbound(id)]);
        assert_eq!(raw.side.endpoint.next_deadline(), None);
        assert_eq!(raw.side.endpoint.budget_snapshot().queued_chunks, 0);
        match raw.side.endpoint.outbound_outcome(id) {
            Some(TransferTerminalOutcome::DeadlineExceeded { waiting_for }) => *waiting_for,
            other => panic!("{other:?}"),
        }
    };

    let mut raw = Raw::plain();
    let id = raw.side.start(&raw.cx, START, &payload(1, 10));
    assert_eq!(expired(&mut raw, id), TransferPhase::PeerHello);

    let mut raw = Raw::new(
        Setup::default(),
        NativeQuicConnectionConfig {
            max_local_bidi: 0,
            ..NativeQuicConnectionConfig::default()
        },
    );
    raw.greet();
    let id = raw.side.start(&raw.cx, START, &payload(1, 10));
    raw.settle();
    assert_eq!(expired(&mut raw, id), TransferPhase::StreamCredit);

    // The raw peer never reads, so its windows stay closed.
    let mut raw = Raw::new(Setup::default(), small_windows());
    raw.greet();
    let id = raw.side.start(&raw.cx, START, &payload(1, 20_000));
    raw.settle();
    assert_eq!(expired(&mut raw, id), TransferPhase::Payload);

    let mut raw = Raw::plain();
    raw.greet();
    let id = raw.side.start(&raw.cx, START, &payload(1, 20_000));
    raw.settle();
    assert_eq!(expired(&mut raw, id), TransferPhase::Answer);
}

#[test]
fn a_silent_sender_loses_its_transfer_at_the_deadline() {
    let mut raw = Raw::plain();
    let nonce = raw.greet();
    let bytes = payload(1, 1000);
    // Half a payload on the first stream, half a manifest on the second.
    let mut half = transfer_bytes(nonce, StreamId(0), &bytes);
    half.truncate(half.len() - 500);
    let first = raw.send(half, false);
    let second = raw.send(
        signed_head(nonce, StreamId(4), &bytes)[..50].to_vec(),
        false,
    );
    raw.settle();
    let inbound = raw.side.only_inbound();
    assert_eq!(
        raw.side.endpoint.next_deadline(),
        Some(deadline_after(START, TIMEOUT))
    );

    raw.now = deadline_after(START, TIMEOUT);
    let report = raw.settle();
    assert_eq!(
        report.newly_terminal,
        [EmbeddedTransferId::Inbound(inbound)]
    );
    assert_eq!(report.refused_inbound, 1);
    assert_eq!(
        raw.side.endpoint.inbound_outcome(inbound),
        Some(&TransferTerminalOutcome::DeadlineExceeded {
            waiting_for: TransferPhase::Payload
        })
    );
    assert_eq!(
        raw.answer(first),
        Some(Answer::refused(
            "the deadline passed before the payload was complete"
        ))
    );
    assert_eq!(
        raw.answer(second),
        Some(Answer::refused(
            "the deadline passed before the manifest was complete"
        ))
    );
    assert_eq!(raw.side.endpoint.next_deadline(), None);
    raw.side.endpoint.drain_retired();
    assert_eq!(raw.side.endpoint.budget_snapshot().reserved_bytes, 0);
}

// ---------------------------------------------------------------- hostile peer

#[test]
fn a_peer_without_a_valid_hello_gets_nothing() {
    let mut wrong = Hello {
        versions: ProtocolVersionRange::default(),
        nonce: NONCE,
    }
    .encode()
    .to_vec();
    wrong[0] ^= 1;
    for hello in [wrong, b"ATP".to_vec(), Vec::new()] {
        let mut raw = Raw::plain();
        let waiting = raw.side.start(&raw.cx, START, &payload(1, 10));
        raw.send_uni(hello);
        let early = raw.send(vec![0; 200], true);
        raw.settle();
        let malformed = EmbeddedAtpError::MalformedHello(PEER);
        assert_eq!(
            raw.side.endpoint.outbound_outcome(waiting),
            Some(&failed(&malformed.to_string()))
        );
        assert_eq!(
            raw.answer(early),
            Some(Answer::refused(malformed.to_string()))
        );
        let refused = raw
            .side
            .endpoint
            .start_send_at(&raw.cx, START, PEER, payload(1, 1));
        assert_eq!(refused.unwrap_err(), malformed);
    }
}

#[test]
fn a_transfer_that_overtakes_the_hello_waits_for_it() {
    let mut raw = Raw::plain();
    // The endpoint greets on its own; its nonce is known before ours arrives.
    raw.settle();
    let hello = raw.raw.read_stream(&raw.cx, StreamId(3), 4096).unwrap();
    let nonce = Hello::decode(&hello).unwrap().nonce;
    let bytes = payload(1, 1000);
    let stream = raw.send(transfer_bytes(nonce, StreamId(0), &bytes), true);
    raw.settle();
    assert_eq!(raw.side.endpoint.budget_snapshot().reserved_bytes, 0);
    assert!(raw.side.endpoint.next_deadline().is_some());
    raw.send_uni(
        Hello {
            versions: ProtocolVersionRange::default(),
            nonce: NONCE,
        }
        .encode(),
    );
    raw.settle();
    assert_eq!(raw.side.take_all(), [bytes.to_vec()]);
    assert_eq!(
        raw.answer(stream),
        Some(Answer::Acknowledged {
            received_bytes: 1000,
            received_sha256: sha256(&bytes)
        })
    );
}

#[test]
fn a_recorded_transfer_cannot_be_replayed() {
    let mut raw = Raw::plain();
    let nonce = raw.greet();
    let bytes = payload(1, 1000);
    let recorded = transfer_bytes(nonce, StreamId(0), &bytes);
    let first = raw.send(recorded.clone(), true);
    raw.settle();
    assert_eq!(raw.side.take_all(), [bytes.to_vec()]);
    assert!(matches!(
        raw.answer(first),
        Some(Answer::Acknowledged { .. })
    ));

    // On another stream of the same connection.
    let second = raw.send(recorded.clone(), true);
    let report = raw.settle();
    assert_eq!(report.refused_inbound, 1);
    let refused = Some(Answer::refused("the manifest's signature was refused"));
    assert_eq!(raw.answer(second), refused);

    // On the same stream of another connection: its nonce is another one.
    let mut other = Raw::plain();
    let other_nonce = [0xA5; NONCE_BYTES];
    let peer = other.side.endpoint.peers.get_mut(&PEER).unwrap();
    peer.session.nonce = other_nonce;
    assert_eq!(other.greet(), other_nonce);
    let replayed = other.send(recorded, true);
    other.settle();
    assert_eq!(other.answer(replayed), refused);
    assert!(other.side.take_all().is_empty());
}

#[test]
fn a_payload_that_is_not_what_was_announced_is_refused() {
    let announced = payload(1, 1000);
    let mut changed = announced.to_vec();
    changed[999] ^= 1;
    let mut long = announced.to_vec();
    long.push(0);
    for (sent, reason) in [
        (changed, "payload digest mismatch"),
        (
            announced[..999].to_vec(),
            "the payload ended after 999 of 1000 bytes",
        ),
        (long, "the payload is longer than the announced 1000 bytes"),
    ] {
        let mut raw = Raw::plain();
        let nonce = raw.greet();
        let mut bytes = signed_head(nonce, StreamId(0), &announced);
        bytes.extend_from_slice(&sent);
        let stream = raw.send(bytes, true);
        raw.settle();
        let inbound = raw.side.only_inbound();
        assert_eq!(
            raw.side.endpoint.inbound_outcome(inbound),
            Some(&failed(reason))
        );
        assert_eq!(raw.answer(stream), Some(Answer::refused(reason)));
        assert!(raw.side.take_all().is_empty());
        raw.side.endpoint.drain_retired();
        assert_eq!(raw.side.endpoint.budget_snapshot().reserved_bytes, 0);
    }
}

#[test]
fn a_bad_manifest_is_refused_and_nothing_is_reserved() {
    let announced = payload(1, 1000);
    let mut raw = Raw::plain();
    let nonce = raw.greet();
    let whole = signed_head(nonce, StreamId(0), &announced);
    let mut version = whole.clone();
    version[3] = 2;
    let mut signature_len = whole.clone();
    signature_len[MANIFEST_FIXED_BYTES - 1] = 200;
    let mut endless = whole.clone();
    endless[4..12].copy_from_slice(&u64::MAX.to_be_bytes());
    let cases = [
        (
            version,
            "manifest of version 2, but version 1 was agreed on".to_owned(),
        ),
        (signature_len, "the signature is too long".to_owned()),
        (
            whole[..MANIFEST_FIXED_BYTES].to_vec(),
            "the stream ended inside the manifest".to_owned(),
        ),
        (
            endless,
            format!(
                "payload of {} bytes exceeds the receiver's ceiling of {}",
                u64::MAX,
                (1 << 20) - OVERHEAD
            ),
        ),
    ];
    for (bytes, reason) in cases {
        let stream = raw.send(bytes, true);
        let report = raw.settle();
        assert_eq!(report.refused_inbound, 1, "{reason}");
        assert_eq!(raw.answer(stream), Some(Answer::refused(reason)));
        assert_eq!(raw.side.endpoint.budget_snapshot().reserved_bytes, 0);
    }
    assert!(raw.side.endpoint.peers[&PEER].inbound.is_empty());
}

#[test]
fn only_a_true_acknowledgement_completes_a_transfer() {
    let bytes = payload(1, 1000);
    let mut other = sha256(&bytes);
    other[0] ^= 1;
    let acknowledge = |received_bytes, received_sha256| {
        Answer::Acknowledged {
            received_bytes,
            received_sha256,
        }
        .encode()
    };
    let not_the_payload = |received: u64| {
        failed(&format!(
            "the receiver acknowledged {received} bytes that are not the payload of 1000 bytes"
        ))
    };
    let malformed = failed("the receiver's answer is malformed");
    let cases = [
        (acknowledge(1000, sha256(&bytes)), completed(&bytes)),
        (acknowledge(1000, other), not_the_payload(1000)),
        (acknowledge(999, sha256(&bytes)), not_the_payload(999)),
        (Bytes::new(), malformed.clone()),
        (Bytes::from_static(&[9, 9]), malformed),
        (
            Bytes::from(vec![ANSWER_REFUSED; MAX_ANSWER_BYTES + 1]),
            failed("the receiver's answer is too long"),
        ),
        (Answer::refused("no room").encode(), rejected("no room")),
    ];
    for (answer, outcome) in cases {
        let mut raw = Raw::plain();
        raw.greet();
        let id = raw.side.start(&raw.cx, START, &bytes);
        raw.settle();
        // The first bidirectional stream of a server.
        raw.raw
            .write_stream(&raw.cx, StreamId(1), answer, true)
            .unwrap();
        raw.settle();
        assert_eq!(raw.side.endpoint.outbound_outcome(id), Some(&outcome));
        raw.side.endpoint.drain_retired();
        assert_eq!(raw.side.endpoint.budget_snapshot().reserved_bytes, 0);
    }
}

#[test]
fn an_acknowledgement_before_the_payload_was_sent_is_a_lie() {
    let mut raw = Raw::new(Setup::default(), small_windows());
    raw.greet();
    let bytes = payload(1, 20_000);
    let id = raw.side.start(&raw.cx, START, &bytes);
    raw.settle();
    let lie = Answer::Acknowledged {
        received_bytes: 20_000,
        received_sha256: sha256(&bytes),
    };
    raw.raw
        .write_stream(&raw.cx, StreamId(1), lie.encode(), true)
        .unwrap();
    raw.settle();
    assert_eq!(
        raw.side.endpoint.outbound_outcome(id),
        Some(&failed(
            "the receiver acknowledged a payload that was not sent completely"
        ))
    );
}

#[test]
fn a_reset_answer_and_a_second_hello_are_harmless() {
    let mut raw = Raw::plain();
    raw.greet();
    let id = raw.side.start(&raw.cx, START, &payload(1, 1000));
    raw.settle();
    raw.raw.reset_stream(&raw.cx, StreamId(1), 77).unwrap();
    raw.send_uni(vec![0; 500]);
    raw.settle();
    assert_eq!(
        raw.side.endpoint.outbound_outcome(id),
        Some(&failed("the receiver reset its answer (code 77)"))
    );
    let bytes = payload(2, 1000);
    raw.side.start(&raw.cx, START, &bytes);
    let report = raw.settle();
    assert_eq!(report.payload_bytes_sent, 1000);
    assert!(report.lost_peers.is_empty());
}

// ------------------------------------------------------------------ accounting

#[derive(Clone, Debug)]
enum Step {
    Start { client: bool, len: usize },
    Turns(usize),
    CancelOutbound { client: bool, index: usize },
    CancelInbound { client: bool, index: usize },
    Retire { client: bool },
    Wait { millis: u64 },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => (any::<bool>(), 0_usize..70_000)
            .prop_map(|(client, len)| Step::Start { client, len }),
        4 => (1_usize..12).prop_map(Step::Turns),
        1 => (any::<bool>(), any::<usize>())
            .prop_map(|(client, index)| Step::CancelOutbound { client, index }),
        1 => (any::<bool>(), any::<usize>())
            .prop_map(|(client, index)| Step::CancelInbound { client, index }),
        2 => any::<bool>().prop_map(|client| Step::Retire { client }),
        1 => (1_u64..6_000).prop_map(|millis| Step::Wait { millis }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Whatever happens in whatever order: the ledgers agree with the
    /// transfers after every step, every transfer is retired once with one
    /// outcome, and nothing stays reserved.
    #[test]
    fn every_reservation_comes_back_exactly_once(
        steps in proptest::collection::vec(step(), 1..60),
        lose_every in prop_oneof![Just(0_usize), 2_usize..8],
    ) {
        let setup = || Setup {
            budget: CallerTransferBudget {
                total_memory_budget_bytes: 150_000,
                max_concurrent_transfers: 5,
                ..Setup::default().budget
            },
            grant: PeerGrant {
                max_bytes: 140_000,
                max_inflight_transfers: 4,
            },
            ..Setup::default()
        };
        let mut link = Link::new(setup(), setup(), small_windows());
        link.lose_every = lose_every;
        let mut started = 0;
        let mut retired = Vec::new();
        for step in steps {
            match step {
                Step::Start { client, len } => {
                    let side = if client { &mut link.client } else { &mut link.server };
                    let before = side.endpoint.budget_snapshot();
                    match side.endpoint.start_send_at(&link.cx, link.now, PEER, payload(1, len)) {
                        Ok(handle) => {
                            started += 1;
                            handle.disarm();
                        }
                        Err(_) => prop_assert_eq!(side.endpoint.budget_snapshot(), before),
                    }
                }
                Step::Turns(turns) => {
                    for _ in 0..turns {
                        link.turn();
                    }
                }
                Step::CancelOutbound { client, index } => {
                    let side = if client { &mut link.client } else { &mut link.server };
                    let ids: Vec<u64> =
                        side.endpoint.peers[&PEER].outbound.keys().copied().collect();
                    if let Some(&number) = ids.get(index % ids.len().max(1)) {
                        let id = OutboundTransferId { peer: PEER, number };
                        side.endpoint.cancel_outbound(id, "test").unwrap();
                    }
                }
                Step::CancelInbound { client, index } => {
                    let side = if client { &mut link.client } else { &mut link.server };
                    let ids: Vec<u64> =
                        side.endpoint.peers[&PEER].inbound.keys().copied().collect();
                    if let Some(&number) = ids.get(index % ids.len().max(1)) {
                        let id = InboundTransferId { peer: PEER, number };
                        side.endpoint.cancel_inbound(id, "test").unwrap();
                    }
                }
                Step::Retire { client } => {
                    let side = if client { &mut link.client } else { &mut link.server };
                    let ended = side.endpoint.drain_retired();
                    retired.extend(ended.into_iter().map(|one| (client, one)));
                }
                Step::Wait { millis } => {
                    link.now = link.now.saturating_add_nanos(millis * 1_000_000);
                }
            }
            assert_accounts_agree(&link.client.endpoint);
            assert_accounts_agree(&link.server.endpoint);
        }
        link.settle();
        link.now = deadline_after(link.now, TIMEOUT);
        link.settle();
        for client in [true, false] {
            let side = if client { &mut link.client } else { &mut link.server };
            prop_assert_eq!(side.endpoint.budget_snapshot().active_transfers, 0);
            let ended = side.endpoint.drain_retired();
            retired.extend(ended.into_iter().map(|one| (client, one)));
        }
        link.assert_nothing_reserved();

        let mut ids: Vec<(bool, EmbeddedTransferId)> =
            retired.iter().map(|(client, one)| (*client, one.transfer_id)).collect();
        ids.sort_unstable();
        let all = ids.len();
        ids.dedup();
        prop_assert_eq!(ids.len(), all, "a transfer was retired twice");
        let outbound = ids
            .iter()
            .filter(|(_, id)| matches!(id, EmbeddedTransferId::Outbound(_)))
            .count();
        prop_assert_eq!(outbound, started);
        // Whatever the sender calls complete, the receiver has verified.
        let count = |outbound: bool| {
            retired
                .iter()
                .filter(|(_, one)| {
                    matches!(one.outcome, TransferTerminalOutcome::Completed { .. })
                        && matches!(one.transfer_id, EmbeddedTransferId::Outbound(_)) == outbound
                })
                .count()
        };
        prop_assert!(count(true) <= count(false));
    }
}
