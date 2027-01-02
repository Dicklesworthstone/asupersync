use super::*;
use crate::bytes::Bytes;
use crate::net::atp::protocol::quic_frames::QuicFrame;
use crate::net::atp::protocol::varint::VarInt;
use crate::net::quic_core::UnknownTransportParameter;
use crate::net::quic_native::connection::NativeQuicConnection;
use crate::net::quic_native::connection_manager::{
    ConnectionRouter, RoutingResult, assemble_protected_1rtt_packet, unprotect_1rtt_packet,
};
use crate::net::quic_native::handshake_driver::tests::{
    CA_CERT_PEM, LEAF_CERT_PEM, leaf_key, parse_one_cert,
};
use crate::net::quic_native::handshake_driver::{client_config, close_initial, server_config};
use crate::net::quic_native::{
    FlowControlError, QuicConnectionState, QuicStreamError, QuicTlsError, StreamId,
};
use futures_lite::future::{block_on, zip};
use rustls::pki_types::ServerName;

/// A peer that omits `initial_max_stream_data_uni` (as the managed-quiet
/// loopback pair does) must keep full bidirectional windows. The previous
/// binding took the minimum over all three per-type parameters with an
/// omitted one counted as zero, which left every stream with zero send
/// credit and failed the first `write_stream` with `Flow(Exhausted)`.
#[test]
fn bind_transport_parameters_keeps_bidi_windows_when_uni_is_omitted() {
    let config = NativeQuicConnectionConfig {
        max_local_bidi: 4,
        max_local_uni: 4,
        send_window: 1 << 18,
        recv_window: 1 << 18,
        connection_send_limit: 1 << 20,
        connection_recv_limit: 1 << 20,
        ..NativeQuicConnectionConfig::default()
    };
    let peer = TransportParameters {
        initial_max_data: Some(1 << 19),
        initial_max_stream_data_bidi_local: Some(1_000),
        initial_max_stream_data_bidi_remote: Some(2_000),
        initial_max_stream_data_uni: None,
        initial_max_streams_bidi: Some(2),
        ..TransportParameters::default()
    };
    let local = TransportParameters {
        initial_max_data: Some(1 << 21),
        initial_max_stream_data_bidi_local: Some(3_000),
        initial_max_stream_data_bidi_remote: Some(1 << 20),
        initial_max_stream_data_uni: None,
        initial_max_streams_bidi: Some(4),
        ..TransportParameters::default()
    };

    let bound = bind_transport_parameters(config, &local, &peer);

    // Send side: a locally opened bidi stream sends against the peer's
    // `bidi_remote`, a peer-opened one against the peer's `bidi_local`.
    assert_eq!(
        bound.send_windows,
        StreamWindows {
            local_bidi: 2_000,
            remote_bidi: 1_000,
            uni: 0,
        }
    );
    // Receive side mirrors the mapping. The peer was told 1 MiB for
    // `bidi_remote` and may use it, although 256 KiB are configured
    // (RFC 9000 section 4.1).
    assert_eq!(
        bound.recv_windows,
        StreamWindows {
            local_bidi: 3_000,
            remote_bidi: 1 << 20,
            uni: 0,
        }
    );
    assert_eq!(bound.config.send_window, 1 << 18);
    assert_eq!(bound.config.recv_window, 1 << 18);
    assert_eq!(bound.config.max_local_bidi, 2);
    assert_eq!(bound.config.connection_send_limit, 1 << 19);
    assert_eq!(bound.config.connection_recv_limit, 1 << 21);
    // The authenticated handoff applies DATAGRAM, ACK timing and migration
    // together after this flow-control-only binding.
    assert_eq!(
        bound.config.max_datagram_frame_size,
        config.max_datagram_frame_size
    );

    // The windows reach the stream table: a client opening stream 0 gets
    // the peer's `bidi_remote` credit, not zero.
    let mut connection = QuicConnection::client(bound.config);
    let cx = Cx::for_testing();
    connection
        .inner_mut()
        .apply_peer_transport_parameters_with_datagram_cap(
            &cx,
            &peer,
            config.max_datagram_frame_size,
        )
        .unwrap();
    assert!(matches!(
        connection
            .inner_mut()
            .send_datagram(&cx, Bytes::from_static(b"no peer support")),
        Err(NativeQuicConnectionError::DatagramTooLarge {
            max_frame_size: 0,
            ..
        })
    ));
    connection
        .inner_mut()
        .set_initial_stream_windows(bound.send_windows, bound.recv_windows);
    connection.begin_handshake(&cx).unwrap();
    connection.mark_handshake_keys_available(&cx).unwrap();
    connection.mark_app_keys_available(&cx).unwrap();
    // The production handoff records the rustls-verified server identity
    // before confirming; a client cannot confirm without it.
    connection.record_verified_server_identity();
    connection.confirm_handshake(&cx).unwrap();
    let stream = connection.open_bidi_stream(&cx).unwrap();
    assert_eq!(stream, StreamId(0));
    assert_eq!(
        connection
            .inner()
            .streams()
            .stream_send_credit_remaining(stream),
        2_000
    );
    assert_eq!(
        connection
            .inner()
            .streams()
            .stream(stream)
            .unwrap()
            .recv_credit
            .limit(),
        3_000
    );
}

fn assert_reassembly_recovered(cx: &Cx, connection: &mut NativeQuicConnection) {
    assert_eq!(connection.state(), QuicConnectionState::Established);
    assert_eq!(connection.datagrams_received(), 1);
    assert_eq!(connection.recv_datagram().as_deref(), Some(&b"once"[..]));
    assert!(connection.recv_datagram().is_none());
    let mut received = Vec::new();
    while received.len() < 2 {
        let bytes = connection.read_stream_bytes(cx, StreamId(0), 2).unwrap();
        assert!(!bytes.is_empty());
        received.extend_from_slice(&bytes);
    }
    assert_eq!(received, b"hx");
    assert!(!connection.is_stream_read_eof(StreamId(0)).unwrap());
    assert_eq!(
        connection
            .streams()
            .stream(StreamId(0))
            .unwrap()
            .recv_offset,
        2
    );
}

async fn authenticated_udp_pair() -> (NativeQuicUdpConnection, NativeQuicUdpConnection) {
    let config = NativeQuicConnectionConfig::default();
    let parameters = TransportParameters {
        initial_max_data: Some(config.connection_recv_limit),
        initial_max_stream_data_bidi_local: Some(config.recv_window),
        initial_max_stream_data_bidi_remote: Some(config.recv_window),
        initial_max_streams_bidi: Some(config.max_local_bidi),
        ..TransportParameters::default()
    };
    authenticated_udp_pair_with_parameters(config, config, &parameters, &parameters).await
}

async fn authenticated_udp_pair_with_parameters(
    client_connection_config: NativeQuicConnectionConfig,
    server_connection_config: NativeQuicConnectionConfig,
    client_parameters: &TransportParameters,
    server_parameters: &TransportParameters,
) -> (NativeQuicUdpConnection, NativeQuicUdpConnection) {
    let (client, server) = udp_handshake_with_parameters(
        client_connection_config,
        server_connection_config,
        client_parameters,
        server_parameters,
    )
    .await;
    (client.unwrap(), server.unwrap())
}

/// What `connect` and `accept` each return. The client uses the connection IDs
/// `initial` and `client`, the server uses `server`.
async fn udp_handshake_with_parameters(
    client_connection_config: NativeQuicConnectionConfig,
    server_connection_config: NativeQuicConnectionConfig,
    client_parameters: &TransportParameters,
    server_parameters: &TransportParameters,
) -> (
    Result<NativeQuicUdpConnection, NativeQuicUdpConnectionError>,
    Result<NativeQuicUdpConnection, NativeQuicUdpConnectionError>,
) {
    let cx = Cx::current().unwrap_or_else(Cx::for_testing);
    let mut client_encoded = Vec::new();
    client_parameters.encode(&mut client_encoded).unwrap();
    let mut server_encoded = Vec::new();
    server_parameters.encode(&mut server_encoded).unwrap();
    let client_socket = QuicUdpEndpoint::bind(
        &cx,
        "127.0.0.1:0".parse().unwrap(),
        QuicUdpEndpointConfig::default(),
    )
    .await
    .unwrap();
    let server_socket = QuicUdpEndpoint::bind(
        &cx,
        "127.0.0.1:0".parse().unwrap(),
        QuicUdpEndpointConfig::default(),
    )
    .await
    .unwrap();
    let address = server_socket.local_addr();
    let alpn = b"pto-test";
    let client_tls = client_config(vec![parse_one_cert(CA_CERT_PEM)], vec![alpn.to_vec()]).unwrap();
    let server_tls = server_config(
        vec![parse_one_cert(LEAF_CERT_PEM)],
        leaf_key(),
        vec![alpn.to_vec()],
    )
    .unwrap();
    let initial_cid = ConnectionId::new(b"initial").unwrap();
    zip(
        NativeQuicUdpConnection::connect(
            &cx,
            client_socket,
            address,
            QuicHandshakeDriver::client(
                client_tls,
                ServerName::try_from("localhost").unwrap(),
                client_encoded,
            )
            .unwrap(),
            initial_cid,
            ConnectionId::new(b"client").unwrap(),
            client_connection_config,
            alpn,
        ),
        NativeQuicUdpConnection::accept(
            &cx,
            server_socket,
            QuicHandshakeDriver::server(server_tls, server_encoded).unwrap(),
            initial_cid,
            ConnectionId::new(b"server").unwrap(),
            server_connection_config,
            alpn,
        ),
    )
    .await
}

/// asupersync-ncbhg3: a client that refused the server's connection IDs (RFC
/// 9000 section 7.3) kept that to itself. `accept` returned a connection that
/// nobody was at the other end of, until its idle timeout. Now `accept` fails
/// with the client's TRANSPORT_PARAMETER_ERROR, and `connect` keeps the errors
/// it had.
#[test]
fn a_server_is_told_that_the_client_refused_its_connection_ids() {
    let config = NativeQuicConnectionConfig::default();
    let server_with = |id: u64, cid: &[u8]| TransportParameters {
        unknown: vec![UnknownTransportParameter {
            id,
            value: cid.to_vec(),
        }],
        ..TransportParameters::default()
    };
    block_on(async {
        let client = TransportParameters::default();
        // The right ones are accepted.
        for (id, cid) in [(0x00, b"initial".as_slice()), (0x0f, b"server".as_slice())] {
            let server = server_with(id, cid);
            authenticated_udp_pair_with_parameters(config, config, &client, &server).await;
        }
        for (id, cid, refusal) in [
            (
                0x00,
                b"another".as_slice(),
                Some("original_destination_cid_mismatch"),
            ),
            (0x0f, b"other1".as_slice(), None),
            (
                0x10,
                b"retry1".as_slice(),
                Some("retry_source_cid_without_retry"),
            ),
        ] {
            let server = server_with(id, cid);
            let (connected, accepted) =
                udp_handshake_with_parameters(config, config, &client, &server).await;
            match (connected, refusal) {
                (
                    Err(NativeQuicUdpConnectionError::Handshake(
                        QuicTlsError::CryptoProviderFailure { code, .. },
                    )),
                    Some(refusal),
                ) => assert_eq!(code, refusal, "parameter {id:#x}"),
                (Err(NativeQuicUdpConnectionError::TransportParameters(text)), None) => assert_eq!(
                    text,
                    "peer initial_source_connection_id does not match authenticated peer CID"
                ),
                (connected, _) => panic!("parameter {id:#x}: connect returned {connected:?}"),
            }
            match accepted {
                Err(NativeQuicUdpConnectionError::Handshake(
                    QuicTlsError::CryptoProviderFailure { code, .. },
                )) => assert_eq!(code, "peer_closed", "parameter {id:#x}"),
                accepted => panic!("parameter {id:#x}: accept returned {accepted:?}"),
            }
        }
    });
}

/// `connect` to a server that answers the first Initial with `error_code`.
async fn connect_and_be_closed(
    error_code: u64,
    sends_source_cid: bool,
) -> NativeQuicUdpConnectionError {
    let cx = Cx::for_testing();
    let address = "127.0.0.1:0".parse().unwrap();
    let client_socket = QuicUdpEndpoint::bind(&cx, address, QuicUdpEndpointConfig::default())
        .await
        .unwrap();
    let mut server_socket = QuicUdpEndpoint::bind(&cx, address, QuicUdpEndpointConfig::default())
        .await
        .unwrap();
    let server_addr = server_socket.local_addr();
    let alpn = b"close-test";
    let client_cid = ConnectionId::new(b"client01").unwrap();
    let mut parameters = TransportParameters::default();
    if sends_source_cid {
        parameters = parameters.with_initial_source_connection_id(client_cid);
    }
    let mut encoded = Vec::new();
    parameters.encode(&mut encoded).unwrap();
    let driver = QuicHandshakeDriver::client(
        client_config(vec![parse_one_cert(CA_CERT_PEM)], vec![alpn.to_vec()]).unwrap(),
        ServerName::try_from("localhost").unwrap(),
        encoded,
    )
    .unwrap();
    let (client, ()) = zip(
        NativeQuicUdpConnection::connect(
            &cx,
            client_socket,
            server_addr,
            driver,
            ConnectionId::new(b"initial1").unwrap(),
            client_cid,
            NativeQuicConnectionConfig::default(),
            alpn,
        ),
        async {
            let hello = server_socket.receive_batch(&cx, 1).await.unwrap().remove(0);
            let close = OutgoingPacket {
                dst_addr: hello.src_addr,
                data: close_initial(&hello.data, error_code).expect("a client Initial"),
                send_time: None,
            };
            server_socket.send_batch(&cx, &[close]).await.unwrap();
        },
    )
    .await;
    client.unwrap_err()
}

/// asupersync-bi2462.276: a standard server closes the handshake of a client
/// without `initial_source_connection_id`, and the caller only saw
/// `peer_closed`. The error names the parameter for exactly the two codes RFC
/// 9000 section 7.3 prescribes; every other refusal keeps its own code.
#[test]
fn a_close_over_the_missing_source_cid_names_the_parameter_and_its_constructor() {
    const NO_APPLICATION_PROTOCOL: u64 = 0x0178;
    block_on(async {
        for (error_code, sends_source_cid, kept_code) in [
            (TRANSPORT_PARAMETER_ERROR, false, None),
            (PROTOCOL_VIOLATION, false, None),
            (0x02, false, Some("peer_connection_refused")),
            (
                NO_APPLICATION_PROTOCOL,
                false,
                Some("peer_closed_crypto_error"),
            ),
            (TRANSPORT_PARAMETER_ERROR, true, Some("peer_closed")),
        ] {
            let error = connect_and_be_closed(error_code, sends_source_cid).await;
            match (&error, kept_code) {
                (NativeQuicUdpConnectionError::TransportParameters(text), None) => {
                    for part in [
                        format!("{error_code:#04x}").as_str(),
                        "initial_source_connection_id (0x0f)",
                        "QuicHandshakeDriver::client_for_connection_id",
                    ] {
                        assert!(text.contains(part), "{part} is missing: {text}");
                    }
                }
                (
                    NativeQuicUdpConnectionError::Handshake(QuicTlsError::CryptoProviderFailure {
                        code,
                        ..
                    }),
                    Some(kept),
                ) => assert_eq!(*code, kept),
                _ => panic!("{error_code:#x}, parameter sent: {sends_source_cid}: {error:?}"),
            }
        }
    });
}

/// Both sides say in the log that the parameter is missing, and still connect.
#[cfg(feature = "tracing-integration")]
#[test]
fn a_missing_source_cid_is_logged_by_client_and_server_and_accepted() {
    use tracing_subscriber::layer::SubscriberExt as _;

    #[derive(Clone, Default)]
    struct Log(std::sync::Arc<parking_lot::Mutex<Vec<(tracing::Level, String)>>>);

    struct Message(String);

    impl tracing::field::Visit for Message {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Log {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _context: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut message = Message(String::new());
            event.record(&mut message);
            if message.0.contains("initial_source_connection_id") {
                self.0.lock().push((*event.metadata().level(), message.0));
            }
        }
    }

    let log = Log::default();
    let subscriber = tracing_subscriber::registry().with(log.clone());
    tracing::subscriber::with_default(subscriber, || {
        block_on(async {
            let config = NativeQuicConnectionConfig::default();
            let without = TransportParameters::default();
            let with = TransportParameters::default()
                .with_initial_source_connection_id(ConnectionId::new(b"client").unwrap());
            authenticated_udp_pair_with_parameters(config, config, &with, &without).await;
            assert!(log.0.lock().is_empty(), "{:?}", log.0.lock());
            authenticated_udp_pair_with_parameters(config, config, &without, &without).await;
        });
    });
    let log = log.0.lock();
    let [(client, warning), (server, _)] = log.as_slice() else {
        panic!("one line of each side expected: {log:?}");
    };
    assert_eq!(*client, tracing::Level::WARN);
    assert!(warning.contains("client_for_connection_id"), "{warning}");
    assert_eq!(*server, tracing::Level::DEBUG);
}

/// A destination that every system refuses: the sockets have no `SO_BROADCAST`.
/// Port 0 is no substitute, because macOS reports success for it.
fn unsendable_address() -> SocketAddr {
    SocketAddr::from(([255, 255, 255, 255], 9))
}

/// The kernel refuses to send to some addresses. When the connection followed the
/// source of a valid packet (bf892e787), one packet from there ended it, and
/// the managed endpoint removed it. Now the refused PATH_CHALLENGE takes the
/// connection back to the address that the handshake verified. No socket can
/// own such an address, so the packet arrives through the buffer of early
/// packets, which both owners feed into their ordinary receive path.
#[test]
fn packet_from_an_unsendable_address_neither_ends_nor_moves_the_connection() {
    for managed in [false, true] {
        let runtime = crate::runtime::RuntimeBuilder::current_thread()
            .with_reactor(crate::runtime::reactor::create_reactor().unwrap())
            .build()
            .unwrap();
        runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().expect("native address test runtime");
            let (mut client, mut server) = authenticated_udp_pair().await;
            assert!(server.early_one_rtt_packets.is_empty());
            let peer = server.peer_addr;
            let server_cid = server.local_cid;
            let frames = [QuicFrame::Ping];
            let mut payload = BytesMut::new();
            NativeQuicConnection::encode_frames(&frames, &mut payload).unwrap();
            let data = assemble_protected_1rtt_packet(
                &cx,
                server_cid,
                client.connection.inner_mut(),
                &mut client.protection,
                &frames,
                &payload,
                1,
                true,
            )
            .await
            .unwrap();
            let arrival = |src_addr| ReceivedPacket {
                src_addr,
                data: data.clone(),
                receive_time: Instant::now(),
                transmit_time: None,
            };
            server
                .early_one_rtt_packets
                .push(arrival(unsendable_address()));
            // Output is due, so a wrong destination is used at once.
            server.connection.inner_mut().queue_ping(&cx).unwrap();
            if managed {
                let config = ManagedEndpointConfig {
                    is_server: true,
                    ..ManagedEndpointConfig::default()
                };
                let mut endpoint = server.into_managed(&cx, config).unwrap();
                let mut ticks = 0;
                let mut tick = Box::pin(crate::time::sleep(cx.now(), Duration::ZERO));
                endpoint
                    .run_event_loop_with_application(&cx, |cx, _, task| {
                        while tick.as_mut().poll(task).is_ready() {
                            ticks += 1;
                            if ticks == 10 {
                                return Poll::Ready(Ok(()));
                            }
                            tick =
                                Box::pin(crate::time::sleep(cx.now(), Duration::from_millis(10)));
                        }
                        Poll::Pending
                    })
                    .await
                    .unwrap();
                assert_eq!(endpoint.connection_stats().active_connections, 1);
                let (open, destination) = endpoint
                    .with_connection_mut(&cx, server_cid, |held| {
                        (held.can_send_app_data(), held.inner().peer_destination())
                    })
                    .expect("a foreign packet must not remove the connection");
                assert!(open);
                assert_eq!(destination, Some(peer));
                let path = endpoint.path_validation_stats();
                assert_eq!((path.addresses_validated, path.addresses_abandoned), (0, 1));
                return;
            }
            let mut received = 0;
            for _ in 0..3 {
                let progress = server
                    .drive_io_once(&cx, Duration::from_millis(100))
                    .await
                    .expect("a foreign packet must not end the connection");
                assert_eq!(progress.packets_dropped, 0);
                received += progress.packets_received;
            }
            assert_eq!(received, 1);
            assert_eq!(server.peer_addr(), peer);
            assert!(server.pending_outgoing.is_empty());
            let connection = server.connection.inner();
            assert_eq!(connection.peer_destination(), Some(peer));
            let path = connection.path_validation_stats();
            assert_eq!((path.addresses_validated, path.addresses_abandoned), (0, 1));
            // A copy of the packet is refused wherever it comes from.
            server
                .early_one_rtt_packets
                .push(arrival("127.0.0.1:1".parse().unwrap()));
            let copy = server
                .drive_io_once(&cx, Duration::from_millis(100))
                .await
                .unwrap();
            assert_eq!((copy.packets_received, copy.packets_dropped), (0, 1));
            let connection = server.connection.inner();
            assert_eq!(connection.peer_destination(), Some(peer));
            assert_eq!(connection.path_validation_stats(), path);
        }));
    }
}

async fn deliver_peer_ack(
    sender: &mut NativeQuicUdpConnection,
    receiver: &mut NativeQuicUdpConnection,
    acked: u64,
    raw_delay: u64,
    now_micros: u64,
) {
    let cx = Cx::current().expect("native ACK test runtime");
    let frames = [QuicFrame::Ack {
        largest_acknowledged: VarInt(acked),
        ack_delay: VarInt(raw_delay),
        ack_range_count: VarInt(0),
        first_ack_range: VarInt(0),
        ack_ranges: Vec::new(),
        ecn_counts: None,
    }];
    let mut payload = BytesMut::new();
    NativeQuicConnection::encode_frames(&frames, &mut payload).unwrap();
    let packet = assemble_protected_1rtt_packet(
        &cx,
        receiver.local_cid,
        sender.connection.inner_mut(),
        &mut sender.protection,
        &frames,
        &payload,
        now_micros,
        false,
    )
    .await
    .unwrap();
    let sent = sender
        .endpoint
        .send_batch(
            &cx,
            &[OutgoingPacket {
                dst_addr: receiver.local_addr(),
                data: packet,
                send_time: None,
            }],
        )
        .await
        .unwrap();
    assert_eq!(sent.packets_processed, 1);
    assert!(sent.error.is_none());
    // Receive on the real socket and authenticate with the negotiated TLS
    // keys. Only the recovery clock is deterministic, so RTT expectations
    // do not depend on machine load or loopback scheduling.
    timeout(cx.now(), Duration::from_secs(5), async {
        loop {
            for packet in receiver.endpoint.receive_batch(&cx, 8).await.unwrap() {
                if !matches!(
                    ProtectedHeaderPrefix::decode(&packet.data, receiver.local_cid.len()),
                    Ok(ProtectedHeaderPrefix::Short { .. })
                ) {
                    continue;
                }
                let decoded = unprotect_1rtt_packet(
                    &cx,
                    receiver.local_cid,
                    &mut receiver.protection,
                    &packet.data,
                )
                .await
                .unwrap();
                assert_eq!(
                    NativeQuicConnection::decode_frames(&decoded.plaintext).unwrap(),
                    frames
                );
                receiver
                    .connection
                    .inner_mut()
                    .process_packet_payload(
                        &cx,
                        PacketNumberSpace::ApplicationData,
                        decoded.header.packet_number,
                        &decoded.plaintext,
                        now_micros,
                    )
                    .unwrap();
                return;
            }
        }
    })
    .await
    .expect("authenticated ACK must arrive");
}

#[test]
fn authenticated_udp_handshake_applies_peer_ack_timing_and_migration_policy() {
    let runtime = crate::runtime::RuntimeBuilder::current_thread()
        .with_reactor(crate::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("native transport-parameter test runtime");
        let config = NativeQuicConnectionConfig::default();
        for (peer_parameters, delay, expected_adjusted, expected_max_delay) in [
            (
                TransportParameters {
                    ack_delay_exponent: Some(10),
                    max_ack_delay: Some(5),
                    disable_active_migration: true,
                    ..TransportParameters::default()
                },
                2,
                17_952,
                5_000,
            ),
            (TransportParameters::default(), 2, 19_984, 25_000),
        ] {
            let (mut client, mut server) = authenticated_udp_pair_with_parameters(
                config,
                config,
                &peer_parameters,
                &TransportParameters::default(),
            )
            .await;
            assert!(server.connection.inner().tls().handshake_confirmed());
            let migration = server.connection.inner_mut().request_path_migration(&cx, 7);
            if peer_parameters.disable_active_migration {
                assert!(matches!(
                    migration,
                    Err(NativeQuicConnectionError::InvalidState(
                        "active migration disabled by transport parameters"
                    ))
                ));
                assert_eq!(server.connection.inner().active_path_id(), 0);
            } else {
                assert_eq!(migration.unwrap(), 1);
            }
            // The client's peer omitted the migration restriction; do not
            // accidentally apply our local advertised restriction to self.
            assert_eq!(
                client
                    .connection
                    .inner_mut()
                    .request_path_migration(&cx, 8)
                    .unwrap(),
                1
            );
            for (sent_at, received_at, raw_delay, expected) in [
                (10_000, 11_000, 0, 1_000),
                (20_000, 40_000, delay, expected_adjusted),
                (50_000, 90_000, 100_000, 40_000 - expected_max_delay),
            ] {
                let pn = server
                    .connection
                    .inner_mut()
                    .on_packet_sent(
                        &cx,
                        PacketNumberSpace::ApplicationData,
                        64,
                        true,
                        true,
                        sent_at,
                    )
                    .unwrap();
                deliver_peer_ack(&mut client, &mut server, pn, raw_delay, received_at).await;
                assert_eq!(
                    server
                        .connection
                        .inner()
                        .transport()
                        .rtt()
                        .latest_rtt_micros(),
                    Some(expected)
                );
            }
            let rtt = server.connection.inner().transport().rtt();
            let base_pto =
                rtt.smoothed_rtt_micros().unwrap() + (4 * rtt.rttvar_micros().unwrap()).max(1_000);
            server
                .connection
                .inner_mut()
                .on_packet_sent(
                    &cx,
                    PacketNumberSpace::ApplicationData,
                    64,
                    true,
                    true,
                    100_000,
                )
                .unwrap();
            assert_eq!(
                server
                    .connection
                    .inner()
                    .pto_deadline_micros(&cx, 100_000)
                    .unwrap(),
                Some(100_000 + base_pto + expected_max_delay)
            );
        }
    }));
}

#[test]
fn authenticated_udp_handshake_keeps_datagram_support_directional_and_locally_capped() {
    let runtime = crate::runtime::RuntimeBuilder::current_thread()
        .with_reactor(crate::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().expect("native transport-parameter test runtime");
            let config = NativeQuicConnectionConfig {
                max_datagram_frame_size: 32,
                ..NativeQuicConnectionConfig::default()
            };
            let parameters = TransportParameters {
                max_datagram_frame_size: Some(1_200),
                ..TransportParameters::default()
            };
            for client_support in [false, true] {
                let client_parameters = if client_support {
                    parameters.clone()
                } else {
                    TransportParameters::default()
                };
                let (mut client, mut server) = authenticated_udp_pair_with_parameters(
                    config, config, &client_parameters, &parameters,
                ).await;
                for (owner, cap) in [(&mut client, 32), (&mut server, if client_support { 32 } else { 0 })] {
                    if cap != 0 {
                        owner.connection.inner_mut().send_datagram(&cx, Bytes::from_static(b"fits")).unwrap();
                    }
                    assert!(matches!(
                        owner.connection.inner_mut().send_datagram(&cx, Bytes::from(vec![0; 32])),
                        Err(NativeQuicConnectionError::DatagramTooLarge { max_frame_size, .. }) if max_frame_size == cap
                    ));
                }
            }
        }));
}

#[test]
fn udp_idle_expiry_discards_retained_output_and_respects_disabled_timeout() {
    block_on(async {
        let cx = Cx::for_testing();
        let (mut client, server) = authenticated_udp_pair().await;
        let old_activity = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
        client.last_activity = old_activity;
        assert!(client.idle_deadline().is_none());
        assert!(!client.expire_idle_at(&cx, Instant::now()).unwrap());
        assert_eq!(client.connection.state(), QuicConnectionState::Established);

        let parameters = TransportParameters {
            max_idle_timeout: Some(1),
            ..TransportParameters::default()
        };
        client
            .connection
            .inner_mut()
            .set_negotiated_idle_timeout(&parameters, &TransportParameters::default());
        let floor = client
            .connection
            .inner()
            .transport()
            .idle_timeout_floor_micros();
        assert_eq!(
            client.idle_deadline().unwrap(),
            old_activity + Duration::from_micros(floor.max(1_000))
        );
        client.pending_outgoing.push(RoutedOutgoingPacket {
            connection_id: client.local_cid,
            packet: OutgoingPacket {
                dst_addr: client.peer_addr,
                data: b"retained unsent output must not escape idle expiry".to_vec(),
                send_time: None,
            },
            final_handshake_flight: false,
            ack_eliciting: true,
        });
        assert_eq!(client.pending_outgoing.len(), 1, "retained-output witness");
        let cancelled = Cx::for_testing();
        cancelled.set_cancel_requested(true);
        assert!(matches!(
            client.flush(&cancelled).await,
            Err(NativeQuicUdpConnectionError::Cancelled)
        ));
        assert_eq!(client.pending_outgoing.len(), 1);
        assert_eq!(client.connection.state(), QuicConnectionState::Established);

        assert_eq!(client.flush(&cx).await.unwrap(), 0);
        assert_eq!(client.connection.state(), QuicConnectionState::Closed);
        assert_eq!(client.connection.inner().transport().close_code(), Some(0));
        assert!(!client.connection.close_was_peer_initiated());
        assert!(client.pending_outgoing.is_empty());
        assert!(client.final_handshake_flight.is_empty());
        assert!(client.early_one_rtt_packets.is_empty());
        assert!(client.local_close.is_none());
        client.service_due_loss_timer(&cx).unwrap();
        assert_eq!(client.flush(&cx).await.unwrap(), 0);
        assert_eq!(client.close(&cx, 7).await.unwrap(), 0);
        assert_eq!(client.connection.inner().transport().close_code(), Some(0));
        assert_eq!(
            client
                .receive_wait_duration(&cx, Duration::from_millis(25), true)
                .unwrap(),
            Duration::from_millis(25),
            "closed owners retain caller-driven pacing"
        );
        drop(server);
    });
}

#[test]
fn udp_idle_activity_uses_authenticated_input_and_one_ack_eliciting_send() {
    block_on(async {
        let cx = Cx::for_testing();
        let (mut client, mut server) = authenticated_udp_pair().await;
        let mut quiet_rounds = 0;
        for turn in 0..60 {
            let a = client
                .drive_io_once(&cx, Duration::from_millis(25))
                .await
                .unwrap();
            let b = server
                .drive_io_once(&cx, Duration::from_millis(25))
                .await
                .unwrap();
            let quiet = |p: NativeQuicUdpIoProgress| {
                p.receive_timed_out
                    && p.packets_received == 0
                    && p.packets_sent == 0
                    && p.early_packets_replayed == 0
                    && p.handshake_flights_retransmitted == 0
            };
            quiet_rounds = if quiet(a) && quiet(b) {
                quiet_rounds + 1
            } else {
                0
            };
            if quiet_rounds == 2 {
                break;
            }
            assert!(turn < 59, "handshake settle: client={a:?} server={b:?}");
        }
        let parameters = TransportParameters {
            max_idle_timeout: Some(30_000),
            ..TransportParameters::default()
        };
        client
            .connection
            .inner_mut()
            .set_negotiated_idle_timeout(&parameters, &TransportParameters::default());
        client.last_activity = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        client.sent_since_receive = false;
        let before_send = client.last_activity;
        client.connection.inner_mut().queue_ping(&cx).unwrap();
        assert!(client.flush(&cx).await.unwrap() > 0);
        assert!(client.last_activity > before_send);
        assert!(client.sent_since_receive);
        let after_first_send = client.last_activity;
        client.connection.inner_mut().queue_ping(&cx).unwrap();
        assert!(client.flush(&cx).await.unwrap() > 0);
        assert_eq!(
            client.last_activity, after_first_send,
            "repeated sends/probes cannot keep a silent peer alive"
        );

        let mut forged = vec![0x40];
        forged.extend_from_slice(client.local_cid.as_bytes());
        forged.extend_from_slice(&[0; 64]);
        server
            .endpoint
            .send_batch(
                &cx,
                &[OutgoingPacket {
                    dst_addr: client.endpoint.local_addr(),
                    data: forged,
                    send_time: None,
                }],
            )
            .await
            .unwrap();
        let rejected = client
            .drive_io_once(&cx, Duration::from_millis(100))
            .await
            .unwrap();
        assert!(rejected.packets_dropped > 0);
        assert_eq!(rejected.packets_received, 0);
        assert_eq!(client.last_activity, after_first_send);

        let accepted = server
            .drive_io_once(&cx, Duration::from_millis(100))
            .await
            .unwrap();
        assert!(
            accepted.packets_received > 0,
            "peer processed the live PINGs"
        );
        server.connection.inner_mut().queue_ping(&cx).unwrap();
        assert!(server.flush(&cx).await.unwrap() > 0);
        let accepted = client
            .drive_io_once(&cx, Duration::from_millis(100))
            .await
            .unwrap();
        assert!(accepted.packets_received > 0);
        assert!(client.last_activity > after_first_send);
        // ACK-only output is not a new liveness-initiating send.
        assert!(!client.sent_since_receive);

        // Exercise the off-Cx timeout path's ready-I/O preference: park
        // the real UDP read first, let the deadline pass without polling
        // it, then deliver a valid encrypted packet before repolling.
        // Authentication must not resurrect this expired owner.
        let parameters = TransportParameters {
            max_idle_timeout: Some(1_000),
            ..TransportParameters::default()
        };
        client
            .connection
            .inner_mut()
            .set_negotiated_idle_timeout(&parameters, &TransportParameters::default());
        let idle = Duration::from_micros(
            client
                .connection
                .inner()
                .transport()
                .idle_timeout_floor_micros()
                .max(1_000_000),
        );
        let grace = (idle / 4).min(Duration::from_millis(250));
        client.last_activity = Instant::now().checked_sub(idle).unwrap() + grace;
        let expired_activity = client.last_activity;
        let result = {
            let _ambient = Cx::set_current(None);
            let mut drive = Box::pin(client.drive_io_once(&cx, Duration::from_secs(60)));
            assert!(
                futures_lite::future::poll_once(drive.as_mut())
                    .await
                    .is_none(),
                "late-input regression must first park the UDP receive"
            );
            std::thread::sleep(grace + Duration::from_millis(50));
            server.connection.inner_mut().queue_ping(&cx).unwrap();
            assert!(
                server.flush(&cx).await.unwrap() > 0,
                "authenticated peer packet reaches the socket after idle expiry"
            );
            drive.await.unwrap()
        };
        assert!(result.receive_timed_out);
        assert_eq!(result.packets_received, 0);
        assert_eq!(result.packets_sent, 0);
        assert_eq!(client.connection.state(), QuicConnectionState::Closed);
        assert_eq!(client.last_activity, expired_activity);
    });
}

#[test]
fn udp_idle_handoff_preserves_deadline_and_send_refresh_budget() {
    block_on(async {
        let (mut client, _server) = authenticated_udp_pair().await;
        let parameters = TransportParameters {
            max_idle_timeout: Some(30_000),
            ..TransportParameters::default()
        };
        client
            .connection
            .inner_mut()
            .set_negotiated_idle_timeout(&parameters, &TransportParameters::default());
        client.last_activity = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        client.sent_since_receive = true;
        let original_activity = client.last_activity;
        let deadline = client.idle_deadline().unwrap();
        let cid = client.local_cid;
        let peer = client.peer_addr;
        let parts = client.into_managed_parts();
        let client = NativeQuicUdpConnection::from_managed_parts(parts);
        assert_eq!(client.last_activity, original_activity);
        assert!(client.sent_since_receive);
        let (mut router, _endpoint, _incoming) = ConnectionRouter::from_authenticated_parts(
            client.into_managed_parts(),
            NativeQuicConnectionConfig::default(),
            1,
            None,
            Instant::now(),
        );
        assert!(
            router
                .expired_connections(deadline.checked_sub(Duration::from_micros(1)).unwrap())
                .is_empty()
        );
        router.packet_sent(
            &RoutedOutgoingPacket {
                connection_id: cid,
                packet: OutgoingPacket {
                    dst_addr: peer,
                    data: Vec::new(),
                    send_time: None,
                },
                final_handshake_flight: false,
                ack_eliciting: true,
            },
            Some(deadline.checked_sub(Duration::from_millis(1)).unwrap()),
        );
        assert_eq!(
            router.expired_connections(deadline),
            vec![cid],
            "handoff must not reset idle or restore the consumed send refresh"
        );
    });
}

#[test]
fn udp_local_close_retains_ciphertext_and_stops_at_drain_deadline() {
    block_on(async {
        let cx = Cx::for_testing();
        let (mut client, mut server) = authenticated_udp_pair().await;
        assert!(client.close(&cx, u64::MAX).await.is_err());
        assert_eq!(
            client.connection.inner().state(),
            QuicConnectionState::Established
        );

        // Force a real socket send failure after protection and packet-number
        // commitment. Retrying must reuse that ciphertext, not encrypt again.
        let peer = client.peer_addr;
        client.pending_outgoing.push(RoutedOutgoingPacket {
            connection_id: client.local_cid,
            packet: OutgoingPacket {
                dst_addr: peer,
                data: b"must never escape after closing".to_vec(),
                send_time: None,
            },
            final_handshake_flight: false,
            ack_eliciting: true,
        });
        let unsendable = unsendable_address();
        client.connection.inner_mut().track_peer_address(unsendable);
        assert!(client.close(&cx, 42).await.is_err());
        assert!(client.pending_outgoing.is_empty());
        let retained = client.local_close.as_ref().unwrap().packet.data.clone();
        assert!(client.local_close.as_ref().unwrap().pending);
        assert!(client.local_close.as_ref().unwrap().last_sent.is_none());
        let cancelled = Cx::for_testing();
        cancelled.set_cancel_requested(true);
        assert!(matches!(
            client.flush(&cancelled).await,
            Err(NativeQuicUdpConnectionError::Cancelled)
        ));
        assert_eq!(client.local_close.as_ref().unwrap().packet.data, retained);
        client = client
            .into_managed(&cx, ManagedEndpointConfig::default())
            .expect_err("closing owner must retain standalone output")
            .into_connection();
        assert_eq!(client.local_close.as_ref().unwrap().packet.data, retained);
        client.connection.inner_mut().track_peer_address(peer);
        client.local_close.as_mut().unwrap().packet.dst_addr = peer;
        assert_eq!(client.flush(&cx).await.unwrap(), 1);
        assert_eq!(client.flush(&cx).await.unwrap(), 0);
        assert_eq!(client.local_close.as_ref().unwrap().packet.data, retained);
        let progress = server
            .drive_io_once(&cx, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(progress.packets_received, 1);
        assert_eq!(progress.packets_sent, 0);
        assert!(server.connection.close_was_peer_initiated());
        assert_eq!(server.connection.inner().transport().close_code(), Some(42));

        // The closing owner responds only to the matching short-header
        // destination, coalescing traffic into at most one send per PTO.
        let mut matching = vec![0x40];
        matching.extend_from_slice(client.local_cid.as_bytes());
        matching.extend_from_slice(&[0; 24]);
        let packet = ReceivedPacket {
            src_addr: peer,
            data: matching,
            receive_time: Instant::now(),
            transmit_time: None,
        };
        client.early_one_rtt_packets.push(packet.clone());
        let progress = client.drive_io_once(&cx, Duration::ZERO).await.unwrap();
        assert_eq!(progress.packets_dropped, 1);
        assert_eq!(progress.packets_sent, 0);
        let interval = Duration::from_micros(
            client
                .connection
                .inner()
                .transport()
                .idle_timeout_floor_micros()
                / 3,
        )
        .max(Duration::from_millis(1));
        client.local_close.as_mut().unwrap().last_sent = Some(
            Instant::now()
                .checked_sub(interval)
                .unwrap()
                .checked_sub(Duration::from_millis(1))
                .unwrap(),
        );
        let mut wrong_cid = packet.clone();
        wrong_cid.data[1] ^= 1;
        let mut wrong_peer = packet.clone();
        wrong_peer.src_addr.set_port(0);
        let mut stale_handshake = packet.clone();
        stale_handshake.data[0] = 0x80;
        client
            .early_one_rtt_packets
            .extend([wrong_cid, wrong_peer, stale_handshake]);
        let progress = client.drive_io_once(&cx, Duration::ZERO).await.unwrap();
        assert_eq!(progress.packets_sent, 0);
        assert_eq!(progress.handshake_flights_retransmitted, 0);
        let mut packet = packet;
        packet.receive_time = Instant::now();
        client
            .early_one_rtt_packets
            .extend([packet.clone(), packet]);
        let progress = client.drive_io_once(&cx, Duration::ZERO).await.unwrap();
        assert_eq!(progress.packets_sent, 1);
        assert_eq!(client.local_close.as_ref().unwrap().packet.data, retained);
        let retransmission = server.endpoint.receive_batch(&cx, 1).await.unwrap();
        assert_eq!(retransmission.len(), 1);
        assert_eq!(retransmission[0].data, retained);

        // An expired recovery timer must not produce an application probe.
        client.service_due_loss_timer(&cx).unwrap();
        assert_eq!(client.flush(&cx).await.unwrap(), 0);
        let deadline = client
            .connection
            .inner()
            .transport()
            .drain_deadline_micros()
            .unwrap();
        client.clock_origin = Instant::now()
            .checked_sub(Duration::from_micros(deadline))
            .unwrap()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        client.local_close.as_mut().unwrap().pending = true;
        assert_eq!(
            client.flush_local_close(&cx, Instant::now()).await.unwrap(),
            0
        );
        assert_eq!(
            client.connection.inner().state(),
            QuicConnectionState::Closed
        );
        assert_eq!(client.flush(&cx).await.unwrap(), 0);
        assert!(client.local_close.is_none());
        assert_eq!(
            client
                .receive_wait_duration(&cx, Duration::from_secs(1), true)
                .unwrap(),
            Duration::from_secs(1)
        );
    });
}

/// br-asupersync-tzjbn9 F3: a peer frame past the stream's receive window
/// returned the error with the connection still open and nothing sent, so
/// the peer never learned why. RFC 9000 10.2 and 4.1: the connection closes
/// with FLOW_CONTROL_ERROR in a transport CONNECTION_CLOSE.
#[test]
fn udp_peer_flow_control_violation_sends_a_transport_close() {
    block_on(async {
        let cx = Cx::for_testing();
        let (mut client, mut server) = authenticated_udp_pair().await;
        let stream = client.connection.inner_mut().open_local_bidi(&cx).unwrap();
        // Past both the stream and the connection receive limits.
        let config = NativeQuicConnectionConfig::default();
        let frames = [QuicFrame::Stream {
            stream_id: VarInt(stream.0),
            offset: Some(VarInt(config.recv_window.max(config.connection_recv_limit))),
            data: Bytes::from_static(b"x"),
            fin: false,
        }];
        let mut payload = BytesMut::new();
        NativeQuicConnection::encode_frames(&frames, &mut payload).unwrap();
        let packet = assemble_protected_1rtt_packet(
            &cx,
            server.local_cid,
            client.connection.inner_mut(),
            &mut client.protection,
            &frames,
            &payload,
            0,
            false,
        )
        .await
        .unwrap();
        let sent = client
            .endpoint
            .send_batch(
                &cx,
                &[OutgoingPacket {
                    dst_addr: server.local_addr(),
                    data: packet,
                    send_time: None,
                }],
            )
            .await
            .unwrap();
        assert_eq!(sent.packets_processed, 1);

        let error = server
            .drive_io_once(&cx, Duration::from_secs(5))
            .await
            .expect_err("the violation is still reported");
        assert!(
            matches!(error, NativeQuicUdpConnectionError::Transport(_)),
            "{error:?}"
        );
        assert_eq!(
            server.connection.inner().state(),
            QuicConnectionState::Draining
        );
        assert_eq!(
            server.connection.inner().transport().close_code(),
            Some(0x03),
            "FLOW_CONTROL_ERROR"
        );
        assert!(!server.connection.close_was_peer_initiated());
        let close = server.local_close.as_ref().expect("a close was assembled");
        assert!(!close.pending, "and sent before the error returned");

        let progress = client
            .drive_io_once(&cx, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(progress.packets_received, 1);
        assert!(client.connection.close_was_peer_initiated());
        assert_eq!(
            client.connection.inner().transport().close_code(),
            Some(0x03)
        );
    });
}

#[test]
fn udp_pto_preserves_full_flight_and_sends_one_probe() {
    block_on(async {
        let cx = Cx::for_testing();
        let config = NativeQuicConnectionConfig::default();
        let (mut client, mut server) = authenticated_udp_pair().await;
        // Seed a full flight without sleeping for a real network timeout.
        // Handshake, packet protection, and probe transmission use real UDP.
        let connection = client.connection.inner_mut();
        let window = connection.transport().congestion_window_bytes();
        let mut original = Vec::new();
        let mut remaining = window;
        while remaining > 0 {
            let bytes = remaining.min(1200);
            original.push(
                connection
                    .on_packet_sent(
                        &cx,
                        PacketNumberSpace::ApplicationData,
                        bytes,
                        true,
                        true,
                        0,
                    )
                    .unwrap(),
            );
            remaining -= bytes;
        }
        let stream = connection.open_local_bidi(&cx).unwrap();
        connection
            .write_stream_bytes(&cx, stream, Bytes::from_static(b"still queued"), false)
            .unwrap();
        let queued = connection.pending_stream_data_bytes();
        let deadline = connection.pto_deadline_micros(&cx, 0).unwrap().unwrap();
        client.clock_origin = Instant::now()
            .checked_sub(Duration::from_micros(deadline + 1))
            .unwrap();
        client.service_due_loss_timer(&cx).unwrap();
        let transport = client.connection.inner_mut().transport();
        assert_eq!(transport.bytes_in_flight(), window);
        assert_eq!(transport.congestion_window_bytes(), window);
        assert_eq!(transport.packets_lost_total(), 0);
        assert_eq!(transport.pto_count(), 1);
        let cancelled = Cx::for_testing();
        cancelled.set_cancel_requested(true);
        assert!(matches!(
            client.flush(&cancelled).await,
            Err(NativeQuicUdpConnectionError::Cancelled)
        ));
        assert_eq!(
            client.connection.inner_mut().transport().bytes_in_flight(),
            window,
            "cancelled admission must not consume the probe permit"
        );
        // Refuse an already-protected packet at the real endpoint boundary.
        // Keep the original socket alive so retry uses the same peer tuple.
        let small_endpoint = QuicUdpEndpoint::bind(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig {
                max_packet_size: 1,
                ..QuicUdpEndpointConfig::default()
            },
        )
        .await
        .unwrap();
        let original_endpoint = std::mem::replace(&mut client.endpoint, small_endpoint);
        assert!(matches!(
            client.flush(&cx).await,
            Err(NativeQuicUdpConnectionError::Endpoint(_))
        ));
        assert_eq!(client.pending_outgoing.len(), 1);
        let protected_probe = client.pending_outgoing[0].packet.data.clone();
        let accounted = client.connection.inner_mut().transport().bytes_in_flight();
        assert!(matches!(
            client.flush(&cancelled).await,
            Err(NativeQuicUdpConnectionError::Cancelled)
        ));
        client = NativeQuicUdpConnection::from_managed_parts(client.into_managed_parts());
        assert_eq!(client.pending_outgoing.len(), 1);
        assert_eq!(client.pending_outgoing[0].packet.data, protected_probe);
        let small_endpoint = std::mem::replace(&mut client.endpoint, original_endpoint);
        assert_eq!(client.flush(&cx).await.unwrap(), 1);
        assert!(client.pending_outgoing.is_empty());
        assert_eq!(
            client.connection.inner_mut().transport().bytes_in_flight(),
            accounted,
            "retry must not allocate another packet number or account twice"
        );
        assert_eq!(client.flush(&cx).await.unwrap(), 0, "permit consumed once");
        let mut received_probe = false;
        for _ in 0..4 {
            let packets = timeout(
                cx.now(),
                Duration::from_secs(1),
                server.endpoint.receive_batch(&cx, RECEIVE_BATCH_SIZE),
            )
            .await
            .expect("probe must reach the peer")
            .unwrap();
            for packet in packets {
                if !matches!(
                    ProtectedHeaderPrefix::decode(&packet.data, server.local_cid.len()),
                    Ok(ProtectedHeaderPrefix::Short { .. })
                ) {
                    // Handshake retransmissions may precede the probe.
                    continue;
                }
                let decoded = unprotect_1rtt_packet(
                    &cx,
                    server.local_cid,
                    &mut server.protection,
                    &packet.data,
                )
                .await
                .unwrap();
                assert_eq!(
                    NativeQuicConnection::decode_frames(&decoded.plaintext).unwrap(),
                    vec![QuicFrame::Ping]
                );
                assert!(!received_probe, "only one probe was authorized");
                received_probe = true;
            }
            if received_probe {
                break;
            }
        }
        assert!(received_probe, "peer authenticated the PING probe");
        let connection = client.connection.inner_mut();
        assert_eq!(connection.transport().congestion_window_bytes(), window);
        assert_eq!(connection.pending_stream_data_bytes(), queued);
        let after_probe = connection.transport().bytes_in_flight();
        assert!(after_probe > window && after_probe <= window + 1200);
        connection
            .on_ack_received(
                &cx,
                PacketNumberSpace::ApplicationData,
                &original,
                0,
                deadline + 2,
            )
            .unwrap();
        assert_eq!(
            connection.transport().bytes_in_flight(),
            after_probe - window
        );
        assert_eq!(connection.transport().packets_lost_total(), 0);
        // Send one protected packet before a real destination error, then
        // import only the unsent suffix into the router.
        connection
            .write_stream_bytes(&cx, stream, Bytes::from(vec![7; 3600]), true)
            .unwrap();
        let original_endpoint = std::mem::replace(&mut client.endpoint, small_endpoint);
        assert!(matches!(
            client.flush(&cx).await,
            Err(NativeQuicUdpConnectionError::Endpoint(
                QuicUdpEndpointError::PacketTooLarge { limit: 1, .. }
            ))
        ));
        assert!(client.pending_outgoing.len() >= 3);
        let protected_flight: Vec<_> = client
            .pending_outgoing
            .iter()
            .map(|packet| packet.packet.data.clone())
            .collect();
        let accounted = client.connection.inner_mut().transport().bytes_in_flight();
        client.pending_outgoing[1].packet.dst_addr = unsendable_address();
        client.endpoint = original_endpoint;
        assert!(matches!(
            client.flush(&cx).await,
            Err(NativeQuicUdpConnectionError::Endpoint(_))
        ));
        assert_eq!(client.pending_outgoing.len(), protected_flight.len() - 1);
        assert!(
            client
                .pending_outgoing
                .iter()
                .map(|packet| &packet.packet.data)
                .eq(protected_flight[1..].iter()),
            "the acknowledged prefix must be removed without changing the suffix"
        );
        assert_eq!(
            client.connection.inner_mut().transport().bytes_in_flight(),
            accounted,
            "a partial send must not account for protected packets twice"
        );
        let received = timeout(
            cx.now(),
            Duration::from_secs(1),
            server.endpoint.receive_batch(&cx, RECEIVE_BATCH_SIZE),
        )
        .await
        .expect("the successful prefix must reach the peer")
        .unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].data, protected_flight[0]);
        unprotect_1rtt_packet(
            &cx,
            server.local_cid,
            &mut server.protection,
            &received[0].data,
        )
        .await
        .expect("the peer must authenticate the successful prefix");
        client.pending_outgoing[0].packet.dst_addr = client.peer_addr;
        let expected_first = protected_flight[1].clone();
        let local_cid = client.local_cid;
        let now = Instant::now();
        let (mut router, _endpoint, incoming) = ConnectionRouter::from_authenticated_parts(
            client.into_managed_parts(),
            config,
            1,
            None,
            now,
        );
        assert!(incoming.is_empty());
        assert!(
            router
                .drain_deferred_output(&cx, now, 0)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            router.drain_deferred_output(&cancelled, now, 1).await,
            Err(ConnectionRouterError::Cancelled)
        ));
        let prefix = router.drain_deferred_output(&cx, now, 1).await.unwrap();
        assert_eq!(prefix.len(), 1);
        assert_eq!(prefix[0].connection_id, local_cid);
        assert_eq!(prefix[0].packet.data, expected_first);
        assert!(prefix[0].ack_eliciting);
        assert!(!prefix[0].final_handshake_flight);
        assert_eq!(router.close_all(&cx, now, 0).unwrap(), 1);
        assert!(
            router
                .drain_deferred_output(&cx, now, MAX_PACKETS_PER_FLUSH)
                .await
                .unwrap()
                .is_empty()
        );
    });
}

#[test]
fn reassembly_backpressure_recovers_in_udp_owner_and_authenticated_router() {
    block_on(async {
        for routed in [false, true] {
            let cx = Cx::for_testing();
            let config = NativeQuicConnectionConfig::default();
            let parameters = TransportParameters {
                initial_max_data: Some(config.connection_recv_limit),
                initial_max_stream_data_bidi_local: Some(config.recv_window),
                initial_max_stream_data_bidi_remote: Some(config.recv_window),
                initial_max_stream_data_uni: Some(config.recv_window),
                initial_max_streams_bidi: Some(config.max_local_bidi),
                max_datagram_frame_size: Some(1200),
                ..TransportParameters::default()
            };
            let mut parameters_bytes = Vec::new();
            parameters.encode(&mut parameters_bytes).unwrap();
            let client_socket = QuicUdpEndpoint::bind(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                QuicUdpEndpointConfig::default(),
            )
            .await
            .unwrap();
            let server_socket = QuicUdpEndpoint::bind(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                QuicUdpEndpointConfig::default(),
            )
            .await
            .unwrap();
            let address = server_socket.local_addr();
            let alpn = b"reassembly-test";
            let client_tls =
                client_config(vec![parse_one_cert(CA_CERT_PEM)], vec![alpn.to_vec()]).unwrap();
            let server_tls = server_config(
                vec![parse_one_cert(LEAF_CERT_PEM)],
                leaf_key(),
                vec![alpn.to_vec()],
            )
            .unwrap();
            let initial_cid = ConnectionId::new(b"initial").unwrap();
            let server_cid = ConnectionId::new(b"server").unwrap();
            let (client, server) = zip(
                NativeQuicUdpConnection::connect(
                    &cx,
                    client_socket,
                    address,
                    QuicHandshakeDriver::client(
                        client_tls,
                        ServerName::try_from("localhost").unwrap(),
                        parameters_bytes.clone(),
                    )
                    .unwrap(),
                    initial_cid,
                    ConnectionId::new(b"client").unwrap(),
                    config,
                    alpn,
                ),
                NativeQuicUdpConnection::accept(
                    &cx,
                    server_socket,
                    QuicHandshakeDriver::server(server_tls, parameters_bytes).unwrap(),
                    initial_cid,
                    server_cid,
                    config,
                    alpn,
                ),
            )
            .await;
            let mut client = client.unwrap();
            let mut server = server.unwrap();
            assert!(server.early_one_rtt_packets.is_empty());
            let id = StreamId(0);
            let connection = server.connection.inner_mut();
            connection.accept_remote_stream(&cx, id).unwrap();
            // Seed only the bounded capacity precondition. All three
            // admission/recovery packets use real TLS keys and UDP below.
            for fragment in 0..4095u64 {
                connection
                    .receive_stream_bytes(
                        &cx,
                        id,
                        1 + fragment * 2,
                        Bytes::from_static(b"x"),
                        false,
                    )
                    .unwrap();
            }
            connection
                .generate_frames(&cx, PacketNumberSpace::ApplicationData, 65535)
                .unwrap();
            let overflow = vec![
                QuicFrame::Datagram {
                    data: Bytes::from_static(b"once"),
                },
                QuicFrame::Stream {
                    stream_id: VarInt(id.0),
                    offset: Some(VarInt(8191)),
                    data: Bytes::from_static(b"z"),
                    fin: true,
                },
            ];
            let repair = vec![QuicFrame::Stream {
                stream_id: VarInt(id.0),
                offset: Some(VarInt(0)),
                data: Bytes::from_static(b"h"),
                fin: false,
            }];
            let mut packets = Vec::new();
            for frames in [&overflow, &repair, &overflow] {
                let mut payload = BytesMut::new();
                NativeQuicConnection::encode_frames(frames, &mut payload).unwrap();
                let data = assemble_protected_1rtt_packet(
                    &cx,
                    server_cid,
                    client.connection.inner_mut(),
                    &mut client.protection,
                    frames,
                    &payload,
                    1,
                    true,
                )
                .await
                .unwrap();
                packets.push(OutgoingPacket {
                    dst_addr: address,
                    data,
                    send_time: None,
                });
            }
            let sent = client.endpoint.send_batch(&cx, &packets).await.unwrap();
            assert_eq!(sent.packets_processed, 3);
            assert!(sent.error.is_none());
            if routed {
                let (mut router, mut endpoint, early) = ConnectionRouter::from_authenticated_parts(
                    server.into_managed_parts(),
                    config,
                    1,
                    None,
                    Instant::now(),
                );
                assert!(early.is_empty());
                let mut outcomes = Vec::new();
                while outcomes.len() < 3 {
                    let packets = timeout(
                        crate::time::wall_now(),
                        Duration::from_secs(10),
                        endpoint.receive_batch(&cx, 3 - outcomes.len()),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    for packet in packets {
                        outcomes.push(router.route_packet(&cx, packet).await.unwrap());
                    }
                }
                assert!(matches!(&outcomes[0], RoutingResult::Drop { reason }
                        if reason == "stream reassembly backpressure"));
                assert!(matches!(&outcomes[1], RoutingResult::Routed { .. }));
                assert!(matches!(&outcomes[2], RoutingResult::Routed { .. }));
                let connection = router.connection_mut_for_testing(&cx, server_cid).unwrap();
                assert_reassembly_recovered(&cx, connection);
                let frames = connection
                    .generate_frames(&cx, PacketNumberSpace::ApplicationData, 65535)
                    .unwrap();
                assert!(frames.iter().any(|frame| matches!(frame,
                        QuicFrame::Ack { largest_acknowledged, first_ack_range, ack_ranges, .. }
                            if largest_acknowledged.value() == 2 && first_ack_range.value() == 1 && ack_ranges.is_empty()
                    )), "only packets 1 and 2 were admitted");
            } else {
                let mut received = 0;
                let mut dropped = 0;
                for _ in 0..3 {
                    let progress = server
                        .drive_io_once(&cx, Duration::from_secs(10))
                        .await
                        .unwrap();
                    received += progress.packets_received;
                    dropped += progress.packets_dropped;
                    if received + dropped == 3 {
                        break;
                    }
                }
                assert_eq!((received, dropped), (2, 1));
                assert_reassembly_recovered(&cx, server.connection.inner_mut());
            }
        }
    });
}

#[test]
fn only_a_client_reads_a_reset_token_and_only_one_of_16_bytes() {
    let sent = |len: usize| TransportParameters {
        unknown: vec![UnknownTransportParameter {
            id: 0x02,
            value: vec![0xa7; len],
        }],
        ..TransportParameters::default()
    };
    let client = StreamRole::Client;
    for (role, parameters, token) in [
        (client, sent(16), Some([0xa7; 16])),
        (client, TransportParameters::default(), None),
        (StreamRole::Server, sent(16), None),
        (StreamRole::Server, sent(15), None),
    ] {
        assert_eq!(peer_reset_token(role, &parameters).unwrap(), token);
    }
    for len in [0, 15, 17] {
        assert!(matches!(
            peer_reset_token(client, &sent(len)),
            Err(NativeQuicUdpConnectionError::TransportParameters(_))
        ));
    }
}

/// RFC 9000 section 10.3.1: the token from the server's transport parameters
/// ends the connection of either owner, and nothing leaves afterwards. The
/// datagrams arrive through the buffer of early packets, which both owners feed
/// into their ordinary receive path. A PING is due when they take the reset.
#[test]
fn a_stateless_reset_ends_a_client_connection_without_another_packet() {
    async fn drain(cx: &Cx, socket: &mut QuicUdpEndpoint) -> usize {
        let mut packets = 0;
        while let Ok(received) = timeout(
            cx.now(),
            Duration::from_millis(100),
            socket.receive_batch(cx, 8),
        )
        .await
        {
            packets += received.unwrap().len();
        }
        packets
    }

    for managed in [false, true] {
        let runtime = crate::runtime::RuntimeBuilder::current_thread()
            .with_reactor(crate::runtime::reactor::create_reactor().unwrap())
            .build()
            .unwrap();
        runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().expect("native reset test runtime");
            let token = [0xa7; STATELESS_RESET_TOKEN_LEN];
            let config = NativeQuicConnectionConfig::default();
            let (mut client, mut server) = authenticated_udp_pair_with_parameters(
                config,
                config,
                &TransportParameters::default(),
                &TransportParameters {
                    unknown: vec![UnknownTransportParameter {
                        id: 0x02,
                        value: token.to_vec(),
                    }],
                    ..TransportParameters::default()
                },
            )
            .await;
            let peer = client.peer_addr;
            let mut reset = vec![0x5d; 42 - token.len()];
            reset.extend_from_slice(&token);
            let mut forged = reset.clone();
            *forged.last_mut().unwrap() ^= 1;
            let arrival = |src_addr, data: &[u8]| ReceivedPacket {
                src_addr,
                data: data.to_vec(),
                receive_time: Instant::now(),
                transmit_time: None,
            };
            client.early_one_rtt_packets.extend([
                arrival(peer, &forged),
                arrival("127.0.0.1:1".parse().unwrap(), &reset),
            ]);
            client.connection.inner_mut().queue_ping(&cx).unwrap();
            let refused = client
                .drive_io_once(&cx, Duration::from_millis(100))
                .await
                .unwrap();
            assert_eq!((refused.packets_received, refused.packets_dropped), (0, 2));
            assert!(client.connection.can_send_app_data());
            assert!(
                drain(&cx, &mut server.endpoint).await > 0,
                "an open connection sends its PING"
            );

            client.connection.inner_mut().queue_ping(&cx).unwrap();
            client.early_one_rtt_packets.push(arrival(peer, &reset));
            let ended = |connection: &QuicConnection| {
                assert_eq!(connection.state(), QuicConnectionState::Draining);
                assert!(connection.close_was_peer_initiated());
                assert!(connection.was_stateless_reset());
            };
            let left_before = if managed {
                let id = client.local_cid;
                let config = ManagedEndpointConfig {
                    is_server: false,
                    ..ManagedEndpointConfig::default()
                };
                let mut endpoint = client.into_managed(&cx, config).unwrap();
                let metrics = endpoint.udp_metrics();
                let sent = || {
                    metrics
                        .packets_sent
                        .load(crate::sync::atomic::Ordering::Relaxed)
                };
                let at_handover = sent();
                // The loop may send what is queued before it looks at the reset. The application
                // therefore queues a PING in each of its turns. It has one right before the loop
                // takes the reset, and what it queued there must stay behind.
                let mut at_last_ping = None;
                let mut at_reset = None;
                let mut ticks = 0;
                let mut tick = Box::pin(crate::time::sleep(cx.now(), Duration::ZERO));
                endpoint
                    .run_event_loop_with_application(&cx, |cx, endpoint, task| {
                        let open = endpoint.with_connection_mut(cx, id, |held| {
                            let open = held.can_send_app_data();
                            if open {
                                held.inner_mut().queue_ping(cx).unwrap();
                            } else {
                                ended(held);
                            }
                            open
                        })?;
                        if open {
                            at_last_ping = Some(sent());
                        } else if at_reset.is_none() {
                            at_reset = Some(sent());
                        }
                        while tick.as_mut().poll(task).is_ready() {
                            ticks += 1;
                            if ticks == 10 {
                                return Poll::Ready(Ok(()));
                            }
                            tick =
                                Box::pin(crate::time::sleep(cx.now(), Duration::from_millis(10)));
                        }
                        Poll::Pending
                    })
                    .await
                    .unwrap();
                endpoint
                    .with_connection_mut(&cx, id, |held| ended(held))
                    .expect("the application can still read why it ended");
                endpoint.shutdown(&cx).await.unwrap();
                assert!(at_reset.is_some(), "the loop never took the reset");
                assert_eq!(at_last_ping, at_reset, "no PING was due at the reset");
                assert_eq!(Some(sent()), at_reset, "a packet left after the reset");
                usize::try_from(sent() - at_handover).unwrap()
            } else {
                // The first pass takes the reset. The second one finds what the server had
                // sent before, however much that is, and throws it away unanswered.
                for (dropped, wait) in [(Some(1), 100), (None, 10)] {
                    let progress = client
                        .drive_io_once(&cx, Duration::from_millis(wait))
                        .await
                        .unwrap();
                    if let Some(dropped) = dropped {
                        assert_eq!(progress.packets_dropped, dropped);
                    }
                    assert_eq!((progress.packets_received, progress.packets_sent), (0, 0));
                    ended(&client.connection);
                }
                0
            };
            assert_eq!(
                drain(&cx, &mut server.endpoint).await,
                left_before,
                "the server no longer knows the connection"
            );
        }));
    }
}

/// The peer may use what it was told, whatever this endpoint is configured
/// for (RFC 9000 section 4.1). It used to be closed with FLOW_CONTROL_ERROR.
#[test]
fn a_peer_may_use_all_of_the_window_that_was_advertised() {
    block_on(async {
        const ADVERTISED: u64 = 40_000;
        let cx = Cx::for_testing();
        let client_config = NativeQuicConnectionConfig::default();
        let server_config = NativeQuicConnectionConfig {
            recv_window: 4_000,
            connection_recv_limit: 8_000,
            ..client_config
        };
        let parameters = TransportParameters {
            initial_max_data: Some(ADVERTISED),
            initial_max_stream_data_bidi_local: Some(ADVERTISED),
            initial_max_stream_data_bidi_remote: Some(ADVERTISED),
            initial_max_streams_bidi: Some(4),
            ..TransportParameters::default()
        };
        let (mut client, mut server) = authenticated_udp_pair_with_parameters(
            client_config,
            server_config,
            &parameters,
            &parameters,
        )
        .await;
        let total = usize::try_from(ADVERTISED).unwrap();
        let connection = client.connection.inner_mut();
        let stream = connection.open_local_bidi(&cx).unwrap();
        connection
            .write_stream_bytes(&cx, stream, Bytes::from(vec![7; total]), true)
            .unwrap();
        let mut received = 0;
        for _ in 0..400 {
            client
                .drive_io_once(&cx, Duration::from_millis(10))
                .await
                .unwrap();
            server
                .drive_io_once(&cx, Duration::from_millis(10))
                .await
                .expect("bytes within the advertised window are no violation");
            let connection = server.connection.inner_mut();
            if connection.streams().stream(stream).is_ok() {
                received += connection
                    .read_stream_bytes(&cx, stream, total)
                    .unwrap()
                    .len();
            }
            if received == total {
                break;
            }
        }
        assert_eq!(received, total);
        assert_eq!(
            server.connection.inner().state(),
            QuicConnectionState::Established
        );
    });
}

/// The configured send limits bound what waits in this endpoint. The peer's
/// credit is a different limit and stays as the peer stated it.
#[test]
fn a_connection_over_udp_queues_no_more_than_its_configured_send_limits() {
    block_on(async {
        let cx = Cx::for_testing();
        let server_config = NativeQuicConnectionConfig::default();
        let client_config = NativeQuicConnectionConfig {
            send_window: 4_096,
            connection_send_limit: 6_144,
            ..server_config
        };
        let parameters = TransportParameters {
            initial_max_data: Some(1 << 30),
            initial_max_stream_data_bidi_local: Some(1 << 30),
            initial_max_stream_data_bidi_remote: Some(1 << 30),
            initial_max_streams_bidi: Some(4),
            ..TransportParameters::default()
        };
        let (mut client, _server) = authenticated_udp_pair_with_parameters(
            client_config,
            server_config,
            &parameters,
            &parameters,
        )
        .await;
        let connection = client.connection.inner_mut();
        let first = connection.open_local_bidi(&cx).unwrap();
        let second = connection.open_local_bidi(&cx).unwrap();
        // Write until refused: the number of bytes taken, and the refusal.
        let fill = |connection: &mut NativeQuicConnection, stream| {
            let mut taken = 0_u64;
            loop {
                match connection.write_stream_bytes(
                    &cx,
                    stream,
                    Bytes::from_static(&[7; 1_000]),
                    false,
                ) {
                    Ok(()) => taken += 1_000,
                    Err(error) => return (taken, error),
                }
                assert!(taken < 100_000, "nothing bounds the queue");
            }
        };
        // Four writes stay below 4,096 bytes; the fifth is the last to start
        // below it. The connection has room for two more on another stream.
        let (taken, refusal) = fill(connection, first);
        assert_eq!(taken, 5_000);
        assert_eq!(
            refusal,
            NativeQuicConnectionError::Stream(QuicStreamError::Flow(FlowControlError::Exhausted {
                attempted: 1_000,
                remaining: 0,
            }))
        );
        assert_eq!(fill(connection, second).0, 2_000);
        assert_eq!(connection.stream_send_credit_remaining(first), 0);
        assert_eq!(
            connection.streams().peer_stream_credit(first),
            (1 << 30) - 5_000
        );

        // The server is never driven, so no frame of it can have made room.
        client
            .drive_io_once(&cx, Duration::from_millis(1))
            .await
            .unwrap();
        assert!(fill(client.connection.inner_mut(), first).0 > 0);
    });
}
