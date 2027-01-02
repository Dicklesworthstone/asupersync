use super::*;
use crate::net::quic_native::handshake_driver::tests::{
    CA_CERT_PEM, LEAF_CERT_PEM, leaf_key, parse_one_cert,
};
use crate::net::quic_native::handshake_driver::{client_config, server_config};
use futures_lite::future::{block_on, zip};

async fn established_loopback_links(cx: &Cx, config: &QuicConfig) -> (QuicLink, QuicLink) {
    let endpoint = bind_endpoint(cx, "127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind endpoint");
    let address = endpoint.local_addr();
    let client_tls = QuicClientTls {
        server_name: ServerName::try_from("localhost").unwrap(),
        config: client_config(
            vec![parse_one_cert(CA_CERT_PEM)],
            vec![ATP_QUIC_ALPN.to_vec()],
        )
        .unwrap(),
    };
    let server_tls = QuicServerTls {
        config: server_config(
            vec![parse_one_cert(LEAF_CERT_PEM)],
            leaf_key(),
            vec![ATP_QUIC_ALPN.to_vec()],
        )
        .unwrap(),
    };
    let (client, server) = zip(
        connect(cx, address, &client_tls, config),
        accept(cx, endpoint, &server_tls, config),
    )
    .await;
    let client = client.expect("client link");
    let (mut server, early) = server.expect("server link");
    server.ingest_packets(cx, early).expect("early packets");
    (client, server)
}

/// Keep the original packet identities alive while a retry coalesces
/// their retained STREAM copies, then deliver a delayed ACK for only the
/// original prefix. The link sends real UDP flights; ACK ordering is
/// injected directly so no packet-delay sleeps or loss lottery is needed.
// Keep emission, stale ACK, replay, and exact retirement in one sequence.
#[allow(clippy::too_many_lines)]
async fn assert_delayed_prefix_ack_preserves_coalesced_frame(tail: &'static [u8]) {
    const PREFIX: &[u8] = b"prefix";
    let cx = Cx::for_testing();
    let config = QuicConfig::default();
    let (mut client, _server) = established_loopback_links(&cx, &config).await;
    let stream = client.conn.open_local_bidi(&cx).expect("open stream");
    let prefix_len = u64::try_from(PREFIX.len()).expect("prefix length");

    client
        .conn
        .write_stream_bytes(&cx, stream, Bytes::from_static(PREFIX), false)
        .expect("queue original prefix");
    assert!(client.flush(&cx).await.expect("flush original prefix") > 0);
    let prefix_packet = client
        .in_flight_stream_frames
        .iter()
        .find_map(|(packet, frames)| {
            frames
                .iter()
                .any(|frame| {
                    frame.stream == stream
                        && frame.offset == 0
                        && frame.len == prefix_len
                        && !frame.fin
                })
                .then_some(*packet)
        })
        .expect("original non-final prefix was actually emitted");

    // With an empty tail this is a separate FIN-only frame. Coalescing
    // then changes only FIN, proving that a length-only guard is unsafe.
    client
        .conn
        .write_stream_bytes(&cx, stream, Bytes::from_static(tail), true)
        .expect("queue final tail");
    assert!(client.flush(&cx).await.expect("flush final tail") > 0);
    let originals = client
        .in_flight_stream_frames
        .values()
        .flatten()
        .filter(|frame| frame.stream == stream)
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(originals.len(), 2, "two distinct original STREAM flights");
    assert!(
        client
            .retransmit_stream_frames(&cx, &originals, "test_coalesced_prefix_ack")
            .await
            .expect("flush coalesced retry")
            > 0
    );

    let mut expected = PREFIX.to_vec();
    expected.extend_from_slice(tail);
    let expected_len = u64::try_from(expected.len()).expect("coalesced length");
    let coalesced_packet = client
        .in_flight_stream_frames
        .iter()
        .find_map(|(packet, frames)| {
            frames
                .iter()
                .any(|frame| {
                    frame.stream == stream
                        && frame.offset == 0
                        && frame.len == expected_len
                        && frame.fin
                })
                .then_some(*packet)
        })
        .expect("the retry actually coalesced the complete final frame");
    assert_ne!(prefix_packet, coalesced_packet);

    client
        .apply_source_stream_ack_ranges(
            &cx,
            &[NativeAckRange::new(prefix_packet, prefix_packet).expect("prefix ACK")],
        )
        .expect("apply delayed original-prefix ACK");
    client
        .conn
        .requeue_sent_stream_frame(&cx, stream, 0)
        .expect("requeue the still-unacknowledged coalesced frame");
    let replay = client
        .conn
        .generate_stream_frames_for(&cx, PacketNumberSpace::ApplicationData, stream, 1024)
        .expect("generate replay after prefix ACK");
    let Some(QuicFrame::Stream { data, fin, .. }) = replay.iter().find(|frame| {
            matches!(frame, QuicFrame::Stream { stream_id, .. } if stream_id.value() == stream.0)
        }) else {
            panic!("a delayed prefix ACK erased the unacknowledged coalesced frame");
        };
    assert_eq!(data.as_ref(), expected.as_slice(), "all tail bytes survive");
    assert!(*fin, "the unacknowledged FIN survives");

    client
        .apply_source_stream_ack_ranges(
            &cx,
            &[
                NativeAckRange::new(coalesced_packet, coalesced_packet)
                    .expect("complete-frame ACK"),
            ],
        )
        .expect("apply exact complete-frame ACK");
    client
        .conn
        .requeue_sent_stream_frame(&cx, stream, 0)
        .expect("an already acknowledged offset is a no-op");
    let after_ack = client
        .conn
        .generate_stream_frames_for(&cx, PacketNumberSpace::ApplicationData, stream, 1024)
        .expect("check retirement after exact ACK");
    assert!(
        !after_ack.iter().any(|frame| {
            matches!(frame, QuicFrame::Stream { stream_id, .. } if stream_id.value() == stream.0)
        }),
        "the exact payload-and-FIN ACK must release the retained copy"
    );
}

#[test]
fn delayed_prefix_ack_preserves_coalesced_stream_tail() {
    block_on(assert_delayed_prefix_ack_preserves_coalesced_frame(
        b"-tail",
    ));
}

#[test]
fn delayed_nonfinal_ack_preserves_same_length_coalesced_fin() {
    block_on(assert_delayed_prefix_ack_preserves_coalesced_frame(b""));
}

// br-asupersync-5f1fcj: a long-header datagram that fails to authenticate
// made the server's accept return an error, so anyone who could reach the
// port could end an accept with one garbage packet (ATP's Initial DCID is
// a protocol constant). It must be discarded and the handshake complete.
#[test]
fn a_garbage_long_header_datagram_does_not_end_an_accept() {
    let cx = Cx::for_testing();
    let config = QuicConfig::default();
    block_on(async {
        let endpoint = bind_endpoint(&cx, "127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind endpoint");
        let address = endpoint.local_addr();
        // An Initial-typed long header with ATP's Initial DCID and a body
        // that cannot authenticate, queued before the real client.
        let mut garbage = vec![0xc0, 0x00, 0x00, 0x00, 0x01];
        garbage.push(u8::try_from(ATP_QUIC_INITIAL_DCID.len()).expect("dcid length"));
        garbage.extend_from_slice(ATP_QUIC_INITIAL_DCID);
        garbage.extend_from_slice(&[8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x44, 0x00]);
        garbage.resize(1_200, 0xa5);
        let forger = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind forger");
        forger.send_to(&garbage, address).expect("send garbage");

        let client_tls = QuicClientTls {
            server_name: ServerName::try_from("localhost").unwrap(),
            config: client_config(
                vec![parse_one_cert(CA_CERT_PEM)],
                vec![ATP_QUIC_ALPN.to_vec()],
            )
            .unwrap(),
        };
        let server_tls = QuicServerTls {
            config: server_config(
                vec![parse_one_cert(LEAF_CERT_PEM)],
                leaf_key(),
                vec![ATP_QUIC_ALPN.to_vec()],
            )
            .unwrap(),
        };
        let (client, server) = zip(
            connect(&cx, address, &client_tls, &config),
            accept(&cx, endpoint, &server_tls, &config),
        )
        .await;
        client.expect("client link");
        server.expect("the accept survives the garbage datagram");
    });
}

// br-asupersync-bi2462.230: the listener discarded packets of an unknown version, so no probe
// could tell an idle ATP receiver from a closed firewall.
#[test]
fn a_waiting_accept_answers_a_path_probe_and_takes_the_next_client() {
    use crate::net::atp::protocol::{AtpOutcome, PeerId};
    use crate::net::atp::sdk::{AtpSdk, PathReachability, SessionConfig};

    let cx = Cx::for_testing();
    let config = QuicConfig::default();
    block_on(async {
        let endpoint = bind_endpoint(&cx, "127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind endpoint");
        let address = endpoint.local_addr();
        let client_tls = QuicClientTls {
            server_name: ServerName::try_from("localhost").unwrap(),
            config: client_config(
                vec![parse_one_cert(CA_CERT_PEM)],
                vec![ATP_QUIC_ALPN.to_vec()],
            )
            .unwrap(),
        };
        let server_tls = QuicServerTls {
            config: server_config(
                vec![parse_one_cert(LEAF_CERT_PEM)],
                leaf_key(),
                vec![ATP_QUIC_ALPN.to_vec()],
            )
            .unwrap(),
        };
        let probe_then_connect = async {
            let measured = AtpSdk::new_in_process(SessionConfig::default())
                .path_diagnose_addr(&cx, PeerId::from_label("receiver"), address)
                .await;
            (measured, connect(&cx, address, &client_tls, &config).await)
        };
        let ((measured, client), server) = zip(
            probe_then_connect,
            accept(&cx, endpoint, &server_tls, &config),
        )
        .await;
        client.expect("client link");
        server.expect("the accept takes the client after the probe");
        let AtpOutcome::Ok(measured) = measured else {
            panic!("expected a measurement, got {measured:?}");
        };
        assert_eq!(
            measured.reachability.value,
            Some(PathReachability::Answered)
        );
        let samples = measured.reachability.samples;
        assert_eq!((samples.sent, samples.answered), (5, 5));
        assert_eq!(measured.loss_percent.value, Some(0.0));
    });
}

// br-asupersync-8vrx8q (audit r8 H1): accept stashed every short-header
// datagram from any address while no peer was known, without bound. Those
// sent before the client's Initial must not reach the replayed early data.
#[test]
fn short_header_datagrams_before_the_client_is_known_are_not_stashed() {
    let cx = Cx::for_testing();
    let config = QuicConfig::default();
    block_on(async {
        let endpoint = bind_endpoint(&cx, "127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind endpoint");
        let address = endpoint.local_addr();
        let sprayer = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sprayer");
        let sprayer_addr = sprayer.local_addr().expect("sprayer address");
        for _ in 0..64 {
            sprayer
                .send_to(&[0x40; 1_200], address)
                .expect("send short header");
        }

        let client_tls = QuicClientTls {
            server_name: ServerName::try_from("localhost").unwrap(),
            config: client_config(
                vec![parse_one_cert(CA_CERT_PEM)],
                vec![ATP_QUIC_ALPN.to_vec()],
            )
            .unwrap(),
        };
        let server_tls = QuicServerTls {
            config: server_config(
                vec![parse_one_cert(LEAF_CERT_PEM)],
                leaf_key(),
                vec![ATP_QUIC_ALPN.to_vec()],
            )
            .unwrap(),
        };
        let (client, server) = zip(
            connect(&cx, address, &client_tls, &config),
            accept(&cx, endpoint, &server_tls, &config),
        )
        .await;
        client.expect("client link");
        let (_server, early) = server.expect("server link");
        let sprayed = early
            .iter()
            .filter(|packet| packet.src_addr == sprayer_addr)
            .count();
        assert_eq!(
            sprayed, 0,
            "short-header datagrams sent before the client's Initial were stashed"
        );
    });
}

// br-asupersync-8vrx8q (audit r8 H1): once the peer is known the stash is
// bounded by packet count and by bytes.
#[test]
fn the_early_one_rtt_stash_is_bounded() {
    let packet = |len: usize| ReceivedPacket {
        src_addr: "127.0.0.1:9".parse().unwrap(),
        data: vec![0x40; len],
        receive_time: Instant::now(),
        transmit_time: None,
    };
    let mut stash = EarlyOneRttStash::default();
    assert!(!stash.offer(packet(64), false), "no peer yet: dropped");
    for _ in 0..ACCEPT_EARLY_ONE_RTT_MAX_PACKETS {
        assert!(stash.offer(packet(1), true));
    }
    assert!(!stash.offer(packet(1), true), "count cap reached");

    let mut stash = EarlyOneRttStash::default();
    let big = 64 * 1024;
    for _ in 0..ACCEPT_EARLY_ONE_RTT_MAX_BYTES / big {
        assert!(stash.offer(packet(big), true));
    }
    assert!(!stash.offer(packet(1), true), "byte cap reached");
    assert_eq!(stash.bytes, ACCEPT_EARLY_ONE_RTT_MAX_BYTES);
}

// asupersync-18hhdp: the client's handshake source CID is per connection,
// not the former protocol constant, so an off-path sender cannot aim a
// forged Retry or stale-key long header at it.
#[test]
fn client_handshake_source_connection_id_is_per_connection() {
    const FORMER_CONSTANT: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let server = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind raw server");
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("raw server read timeout");
    let address = server.local_addr().expect("raw server address");
    let client_tls = QuicClientTls {
        server_name: ServerName::try_from("localhost").unwrap(),
        config: client_config(
            vec![parse_one_cert(CA_CERT_PEM)],
            vec![ATP_QUIC_ALPN.to_vec()],
        )
        .unwrap(),
    };
    let config = QuicConfig {
        handshake_timeout: Duration::from_millis(300),
        ..QuicConfig::default()
    };
    let cx = Cx::for_testing();
    let mut seen = Vec::new();
    for _ in 0..2 {
        let result = block_on(connect(&cx, address, &client_tls, &config));
        assert!(
            matches!(result, Err(QuicTransportError::Timeout { .. })),
            "no server answers: {:?}",
            result.as_ref().err()
        );
        let mut datagram = vec![0_u8; 65_536];
        let (len, _) = server.recv_from(&mut datagram).expect("client Initial");
        // Long header: flags, version (4), DCID length + DCID, SCID length + SCID.
        let dcid_len = usize::from(datagram[5]);
        let scid_len = usize::from(datagram[6 + dcid_len]);
        assert!(len > 7 + dcid_len + scid_len, "truncated client Initial");
        assert_eq!(&datagram[6..6 + dcid_len], ATP_QUIC_INITIAL_DCID);
        seen.push(datagram[7 + dcid_len..7 + dcid_len + scid_len].to_vec());
        // Discard anything else this attempt sent before the next one.
        server.set_nonblocking(true).expect("drain mode");
        while server.recv_from(&mut datagram).is_ok() {}
        server.set_nonblocking(false).expect("blocking mode");
    }
    for scid in &seen {
        assert_eq!(scid.len(), ATP_QUIC_CLIENT_SCID_LEN);
        assert_ne!(
            scid.as_slice(),
            FORMER_CONSTANT,
            "client SCID must not be a protocol constant"
        );
    }
    assert_ne!(
        seen[0], seen[1],
        "each connection draws a fresh client SCID"
    );
}

// asupersync-gsnci5: RFC 9001 §6.6 — the send path must not protect beyond
// the AEAD confidentiality limit under one key. Since 1bheeo the flush
// rotates the key before the limit, but only when no local update is still
// awaiting the peer's confirmation. While one is, it cannot rotate again, so
// it must fail closed at the limit rather than over-use the key.
#[test]
fn one_rtt_send_fails_closed_at_confidentiality_limit() {
    use crate::net::atp::quic::packet_protection::AEAD_CONFIDENTIALITY_LIMIT;
    use crate::net::quic_native::tls::PacketProtectionSpace;
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig::default();
        let (mut client, _server) = established_loopback_links(&cx, &config).await;
        // A local key update the peer never confirms: the flush's own
        // rotation steps, so the local phase moves ahead of the remote one.
        let next_phase = !client.conn.tls().local_key_phase();
        assert!(
            client
                .protection
                .ensure_next_gen_keys(&cx, PacketProtectionSpace::OneRtt, next_phase)
                .is_ok()
        );
        client.conn.request_local_key_update(&cx).unwrap();
        client.conn.commit_local_key_update(&cx).unwrap();
        client
            .protection
            .note_local_key_update(PacketProtectionSpace::OneRtt);
        assert_ne!(
            client.conn.tls().local_key_phase(),
            client.conn.tls().remote_key_phase(),
            "a key update must be awaiting the peer's confirmation"
        );
        client.protection.set_protected_packet_count_for_test(
            PacketProtectionSpace::OneRtt,
            AEAD_CONFIDENTIALITY_LIMIT,
        );
        // Queue a control-stream frame so the flush assembles a 1-RTT batch
        // and reaches the confidentiality guard.
        let mut client_control = NativeQuicFrameTransport::open(&cx, &mut client.conn).unwrap();
        let frame = Frame::empty(FrameType::KeepAlive).unwrap();
        client_control.send(&cx, &mut client.conn, &frame).unwrap();
        let result = client.flush(&cx).await;
        assert!(
            matches!(&result, Err(QuicTransportError::Quic(msg)) if msg.contains("confidentiality limit")),
            "flush must fail closed at the confidentiality limit, got {result:?}"
        );
    });
}

// asupersync-1bheeo: with no key update awaiting confirmation, the same
// preloaded limit makes the flush rotate the key instead of failing, and
// the batch goes out under the fresh key.
#[test]
fn one_rtt_send_rotates_before_the_confidentiality_limit() {
    use crate::net::atp::quic::packet_protection::AEAD_CONFIDENTIALITY_LIMIT;
    use crate::net::quic_native::tls::PacketProtectionSpace;
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig::default();
        let (mut client, _server) = established_loopback_links(&cx, &config).await;
        let phase_before = client.conn.tls().local_key_phase();
        assert_eq!(phase_before, client.conn.tls().remote_key_phase());
        client.protection.set_protected_packet_count_for_test(
            PacketProtectionSpace::OneRtt,
            AEAD_CONFIDENTIALITY_LIMIT,
        );
        let mut client_control = NativeQuicFrameTransport::open(&cx, &mut client.conn).unwrap();
        let frame = Frame::empty(FrameType::KeepAlive).unwrap();
        client_control.send(&cx, &mut client.conn, &frame).unwrap();
        let result = client.flush(&cx).await;
        assert!(result.is_ok(), "flush must rotate, not fail: {result:?}");
        assert_ne!(
            client.conn.tls().local_key_phase(),
            phase_before,
            "the send key rotated"
        );
        assert!(
            !client
                .protection
                .confidentiality_limit_reached(PacketProtectionSpace::OneRtt),
            "the fresh key starts below the limit"
        );
    });
}

// asupersync-gsnci5: RFC 9001 §6.6 — the receive path must close the
// connection once too many packets have failed authentication under one key
// (integrity limit). This bounds forgery attempts; it never fires normally.
#[test]
fn one_rtt_receive_fails_closed_at_integrity_limit() {
    use crate::net::atp::quic::packet_protection::AEAD_INTEGRITY_LIMIT;
    use crate::net::quic_native::endpoint::ReceivedPacket;
    use crate::net::quic_native::tls::PacketProtectionSpace;
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig::default();
        let (_client, mut server) = established_loopback_links(&cx, &config).await;
        server
            .protection
            .set_auth_failure_count_for_test(PacketProtectionSpace::OneRtt, AEAD_INTEGRITY_LIMIT);
        // A well-formed short-header 1-RTT packet with a high packet number
        // (past the accepted window) and undecryptable body.
        let mut data = encode_one_rtt_header(1_000_000, false).to_vec();
        data.extend_from_slice(&[0u8; ONE_RTT_TAG_LEN + 8]);
        let packet = ReceivedPacket {
            src_addr: server.peer,
            data,
            receive_time: Instant::now(),
            transmit_time: None,
        };
        let result = server.ingest_packets(&cx, vec![packet]);
        assert!(
            matches!(&result, Err(QuicTransportError::Integrity(_))),
            "ingest must fail closed at the integrity limit, got {result:?}"
        );
    });
}

// Live ATP does not yet negotiate address migration. A third-party UDP port
// must not count as an authenticated peer or spend the established path's
// integrity budget; the same invalid packet from the peer still fails closed.
#[test]
fn foreign_address_cannot_exhaust_established_one_rtt_integrity_budget() {
    use crate::net::atp::quic::packet_protection::AEAD_INTEGRITY_LIMIT;
    use crate::net::quic_native::endpoint::ReceivedPacket;
    use crate::net::quic_native::tls::PacketProtectionSpace;

    block_on(async {
        let cx = Cx::for_testing();
        let (client, mut server) =
            established_loopback_links(&cx, &QuicConfig::default()).await;
        let attacker = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let attacker_addr = attacker.local_addr().unwrap();
        assert_ne!(attacker_addr, server.peer);
        let peer = server.peer;
        assert_eq!(peer.port(), client.endpoint.local_addr().port());

        let mut payload = encode_one_rtt_header(1_000_000, false).to_vec();
        payload.extend_from_slice(&[0u8; ONE_RTT_TAG_LEN + 8]);
        let packet = |src_addr| ReceivedPacket {
            src_addr,
            data: payload.clone(),
            receive_time: Instant::now(),
            transmit_time: None,
        };
        server.protection.set_auth_failure_count_for_test(
            PacketProtectionSpace::OneRtt,
            AEAD_INTEGRITY_LIMIT,
        );
        let dropped = server.ingest_packets(&cx, vec![packet(attacker_addr)]);
        assert!(dropped.is_ok(), "foreign UDP traffic cannot close the link: {dropped:?}");
        let report = dropped.unwrap();
        assert_eq!(report.one_rtt_packets_processed, 0);
        assert_eq!(report.packets_consumed, 1);
        assert_eq!(server.peer, peer, "a foreign packet must not move the peer");

        // The ordinary peer's traffic still reaches the cryptographic guard.
        let same_path = server.ingest_packets(&cx, vec![packet(server.peer)]);
        assert!(
            matches!(&same_path, Err(QuicTransportError::Integrity(_))),
            "bad traffic on the authenticated path must still fail closed: {same_path:?}"
        );
    });
}

// asupersync-1bheeo (RFC 9001 §6.3/§6.5): with a lowered soft key-update
// threshold, a long-lived bidirectional 1-RTT exchange crosses the
// confidentiality threshold repeatedly, so BOTH endpoints rotate their keys
// several times (alternating phases). Each endpoint's flush initiates a
// local update (Part 1) and each receive path installs the peer's
// next-generation keys and decrypts the rotated traffic (Part 2). Every
// control frame must survive intact — its AEAD tag verifies only under the
// correct rotated keys — and neither side may fall back to the hard
// confidentiality-limit fail-closed. The `>= 3` rotation asserts make this
// non-vacuous: without the rotation wiring the remote key phase never moves
// and the test fails.
#[test]
fn bidirectional_key_rotation_over_real_udp() {
    use crate::net::quic_native::tls::PacketProtectionSpace;

    // Deliver `frame` over the control stream, rotating keys as the soft
    // threshold trips, pumping until it authenticates and decodes. Returns
    // the received frame type so the caller can assert byte-intactness.
    async fn ping(
        cx: &Cx,
        from: &mut QuicLink,
        from_control: &mut NativeQuicFrameTransport,
        to: &mut QuicLink,
        to_control: &mut NativeQuicFrameTransport,
        frame: &Frame,
    ) -> FrameType {
        from_control.send(cx, &mut from.conn, frame).unwrap();
        from.flush(cx).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            to.pump_inbound_for(cx, Duration::from_secs(2))
                .await
                .unwrap();
            if let Some(received) = to_control.try_recv(cx, &mut to.conn).unwrap() {
                return received.frame_type();
            }
            assert!(
                Instant::now() < deadline,
                "rotated control frame never arrived"
            );
        }
    }

    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig::default();
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;

        // A tiny soft threshold forces a key update every few sent packets;
        // production uses the RFC 9001 §6.6 default (millions of packets).
        client
            .protection
            .set_key_update_confidentiality_threshold(2);
        server
            .protection
            .set_key_update_confidentiality_threshold(2);

        let (mut client_control, mut server_control) =
            opened_control_streams(&cx, &mut client, &mut server).await;

        let mut client_remote_phases = vec![client.conn.tls().remote_key_phase()];
        let mut server_remote_phases = vec![server.conn.tls().remote_key_phase()];

        for round in 0..14u32 {
            // Alternate frame types so a decrypt under the wrong key would
            // surface as a wrong or absent frame, not a silent pass.
            let c2s = if round % 2 == 0 {
                Frame::empty(FrameType::KeepAlive).unwrap()
            } else {
                Frame::empty(FrameType::Proof).unwrap()
            };
            let got = ping(
                &cx,
                &mut client,
                &mut client_control,
                &mut server,
                &mut server_control,
                &c2s,
            )
            .await;
            assert_eq!(
                got,
                c2s.frame_type(),
                "client->server frame corrupted in round {round}"
            );
            server_remote_phases.push(server.conn.tls().remote_key_phase());

            let s2c = if round % 2 == 0 {
                Frame::empty(FrameType::Proof).unwrap()
            } else {
                Frame::empty(FrameType::KeepAlive).unwrap()
            };
            let got = ping(
                &cx,
                &mut server,
                &mut server_control,
                &mut client,
                &mut client_control,
                &s2c,
            )
            .await;
            assert_eq!(
                got,
                s2c.frame_type(),
                "server->client frame corrupted in round {round}"
            );
            client_remote_phases.push(client.conn.tls().remote_key_phase());

            // Rotation must keep each key's packet count below the hard
            // limit; a fail-closed here means Part 1 never rotated.
            assert!(
                !client
                    .protection
                    .confidentiality_limit_reached(PacketProtectionSpace::OneRtt),
                "client hit the hard confidentiality limit instead of rotating",
            );
            assert!(
                !server
                    .protection
                    .confidentiality_limit_reached(PacketProtectionSpace::OneRtt),
                "server hit the hard confidentiality limit instead of rotating",
            );
        }

        // Count accepted peer rotations on each side (adjacent phase flips of
        // the remote key phase). Both receive paths must have installed and
        // committed several peer key updates.
        let count_flips = |phases: &[bool]| phases.windows(2).filter(|w| w[0] != w[1]).count();
        let client_rotations = count_flips(&client_remote_phases);
        let server_rotations = count_flips(&server_remote_phases);
        assert!(
            client_rotations >= 3,
            "client should accept several peer key updates, saw {client_rotations}: {client_remote_phases:?}",
        );
        assert!(
            server_rotations >= 3,
            "server should accept several peer key updates, saw {server_rotations}: {server_remote_phases:?}",
        );
    });
}

#[test]
fn stream_pto_budget_counts_consecutive_silent_windows() {
    assert_eq!(stream_pto_attempts_after_pump(0, 0), 1);
    assert_eq!(stream_pto_attempts_after_pump(5, 0), 6);
    assert_eq!(
        stream_pto_attempts_after_pump(5, 1),
        0,
        "any 1-RTT packet from the peer restarts the silent-window count"
    );
    assert_eq!(stream_pto_attempts_after_pump(u32::MAX, 0), u32::MAX);
}

/// br-asupersync-bi2462.319: the window is repeated a few times, however long
/// the probe timeout of the path is. Then a peer that says nothing gets probes,
/// and its first packet, whatever is in it, gives it the window back.
#[test]
fn a_silent_peer_gets_probes_until_its_next_packet() {
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig::default();
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let window = QUIC_SOURCE_STREAM_PTO_RETRANSMIT_MAX_PACKETS;
        let probe = QUIC_SOURCE_STREAM_FAST_RETRANSMIT_MAX_PACKETS;
        assert!(probe < window);

        for _ in 0..MAX_UNANSWERED_WINDOW_RESENDS {
            assert!(!client.peer_is_silent());
            assert_eq!(client.window_resend_packet_cap(), window);
            client.note_window_resend();
        }
        assert!(client.peer_is_silent());
        assert_eq!(client.window_resend_packet_cap(), probe);
        client.note_window_resend();
        assert_eq!(
            client.window_resend_packet_cap(),
            probe,
            "a probe does not start the count again"
        );

        server.conn.queue_ping(&cx).unwrap();
        assert!(server.flush(&cx).await.unwrap() > 0);
        let answered = client
            .pump_inbound_for(&cx, Duration::from_secs(30))
            .await
            .unwrap();
        assert!(answered > 0, "the ping of the peer arrives");
        assert!(!client.peer_is_silent());
        assert_eq!(client.window_resend_packet_cap(), window);
    });
}

#[test]
fn local_work_keep_alive_fires_once_per_cadence() {
    let start = Instant::now();
    let cadence = Duration::from_millis(200);
    let mut keep_alive = LocalWorkKeepAlive::new(start);
    assert!(!keep_alive.due(start, cadence));
    assert!(!keep_alive.due(start + Duration::from_millis(199), cadence));
    assert!(keep_alive.due(start + Duration::from_millis(200), cadence));
    assert!(
        !keep_alive.due(start + Duration::from_millis(399), cadence),
        "re-based on the emission, not on the poll"
    );
    assert!(keep_alive.due(start + Duration::from_millis(400), cadence));
}

/// Sender side: with a 3 s idle budget (two 1.5 s windows) the proof wait
/// used to give up after ANY three silent windows in total, even with a
/// keep-alive between each pair. The peer here pings every 2.2 s (one
/// silent window per gap, three gaps) and then answers at ~8 s; the
/// cumulative count died in the third gap (~5.9 s).
#[test]
fn proof_wait_survives_a_slow_but_pinging_peer_over_real_udp() {
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig {
            idle_timeout: Duration::from_secs(3),
            ..QuicConfig::default()
        };
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let control_stream = super::super::first_client_bidi_stream();
        // The client opens its control stream (as the sender's Hello does)
        // and writes on it so the server can answer on the same stream.
        let mut client_control = NativeQuicFrameTransport::open(&cx, &mut client.conn).unwrap();
        assert_eq!(client_control.stream, control_stream);
        let mut server_control = NativeQuicFrameTransport::for_stream(control_stream);
        let opener = Frame::empty(FrameType::KeepAlive).unwrap();
        client_control.send(&cx, &mut client.conn, &opener).unwrap();
        client.flush(&cx).await.unwrap();
        let opened_at = Instant::now();
        loop {
            server
                .pump_inbound_for(&cx, Duration::from_secs(2))
                .await
                .unwrap();
            if server_control
                .try_recv(&cx, &mut server.conn)
                .unwrap()
                .is_some()
            {
                break;
            }
            assert!(
                opened_at.elapsed() < Duration::from_secs(10),
                "control stream never opened"
            );
        }

        let placeholder = [SentControlStreamFrame {
            stream: control_stream,
            offset: 0,
            len: 1,
            fin: false,
        }];
        let client_wait = async {
            let started = Instant::now();
            let frame = client
                .next_control_frame_with_stream_pto(
                    &cx,
                    &mut client_control,
                    "gh67 proof wait",
                    &placeholder,
                    "gh67_test_pto",
                )
                .await;
            (started.elapsed(), frame.map(|frame| frame.frame_type()))
        };
        let server_pinger = async {
            for _ in 0..3 {
                crate::time::sleep(cx.now(), Duration::from_millis(2200)).await;
                send_and_flush_native_keep_alive(&cx, &mut server, &mut server_control)
                    .await
                    .unwrap();
            }
            crate::time::sleep(cx.now(), Duration::from_millis(1400)).await;
            let proof = Frame::empty(FrameType::Proof).unwrap();
            server_control.send(&cx, &mut server.conn, &proof).unwrap();
            server.flush(&cx).await.unwrap();
        };
        let ((elapsed, frame), ()) = zip(client_wait, server_pinger).await;
        assert_eq!(
            frame.expect("proof after three keep-alives"),
            FrameType::Proof
        );
        assert!(
            elapsed >= Duration::from_millis(7500),
            "the wait must have outlived the cumulative budget (~5.9 s): {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(12), "{elapsed:?}");
    });
}

/// Opens the client's control stream (as the sender's Hello does) and
/// pumps the server until it holds the opener, returning both ends.
async fn opened_control_streams(
    cx: &Cx,
    client: &mut QuicLink,
    server: &mut QuicLink,
) -> (NativeQuicFrameTransport, NativeQuicFrameTransport) {
    let control_stream = super::super::first_client_bidi_stream();
    let mut client_control = NativeQuicFrameTransport::open(cx, &mut client.conn).unwrap();
    assert_eq!(client_control.stream, control_stream);
    let mut server_control = NativeQuicFrameTransport::for_stream(control_stream);
    let opener = Frame::empty(FrameType::KeepAlive).unwrap();
    client_control.send(cx, &mut client.conn, &opener).unwrap();
    client.flush(cx).await.unwrap();
    let opened_at = Instant::now();
    loop {
        server
            .pump_inbound_for(cx, Duration::from_secs(2))
            .await
            .unwrap();
        if server_control
            .try_recv(cx, &mut server.conn)
            .unwrap()
            .is_some()
        {
            break;
        }
        assert!(
            opened_at.elapsed() < Duration::from_secs(10),
            "control stream never opened"
        );
    }
    (client_control, server_control)
}

/// asupersync-io5r88: a packet that arrives before the request's ACK must
/// not retire that request's flight. The peer withholds its ACK until its
/// earlier KeepAlive has been acknowledged, proving the delivery gate
/// consumed unrelated traffic first. Its explicit clock never reaches PTO.
#[test]
fn request_delivery_does_not_retransmit_on_unrelated_inbound_traffic() {
    use crate::observability::{LogCollector, LogLevel};
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    block_on(async {
        let watchdog = Cx::for_testing();
        let config = QuicConfig {
            idle_timeout: Duration::from_secs(3),
            ..QuicConfig::default()
        };
        let (mut client, mut server) = established_loopback_links(&watchdog, &config).await;
        let (mut client_control, mut server_control) =
            opened_control_streams(&watchdog, &mut client, &mut server).await;
        let keep_alive = Frame::empty(FrameType::KeepAlive).unwrap();
        client_control
            .send(&watchdog, &mut client.conn, &keep_alive)
            .unwrap();
        client.flush(&watchdog).await.unwrap();
        let ping_frames = client.last_flushed_stream_frames();
        assert!(!ping_frames.is_empty(), "the earlier ping is in flight");

        let request = Frame::empty(FrameType::ObjectRequest).unwrap();
        server_control
            .send(&watchdog, &mut server.conn, &request)
            .unwrap();
        server.flush(&watchdog).await.unwrap();
        let mut request_frames = server.last_flushed_stream_frames();
        assert!(!request_frames.is_empty(), "the request is in flight");

        let timer = TimerDriverHandle::with_virtual_clock(Arc::new(VirtualClock::new()));
        let cx = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 0),
            Budget::INFINITE,
            None,
            None,
            None,
            Some(timer),
            None,
        );
        let collector = LogCollector::new(512).with_min_level(LogLevel::Trace);
        cx.set_log_collector(collector.clone());
        let _current = Cx::set_current(Some(cx.clone()));
        let receiver = server.wait_for_stream_frames_acked(
            &cx,
            &mut request_frames,
            "io5r88 request delivery",
            "io5r88_delivery_pto",
        );
        let peer = async {
            // Pump without flushing: the request is received, but its ACK
            // cannot reach the receiver until the state witness below.
            while client.stream_frames_still_in_flight(&ping_frames) {
                client.pump_inbound_for(&cx, Duration::ZERO).await.unwrap();
                crate::runtime::yield_now().await;
            }
            assert!(
                collector.peek().iter().all(|entry| {
                    entry.message() != "atp_quic.control_stream.retransmit"
                        || entry.get_field("reason") != Some("io5r88_delivery_pto")
                }),
                "unrelated traffic must not expire the request's PTO"
            );
            assert_eq!(
                client_control.try_recv(&cx, &mut client.conn).unwrap(),
                Some(request),
                "the peer received the original request"
            );
            client.flush(&cx).await.unwrap();
        };
        let wall_deadline = Instant::now() + Duration::from_secs(5);
        let (result, ()) = futures_lite::future::or(zip(receiver, peer), async {
            // This deadline only bounds a broken test. The request's PTO
            // is controlled by the frozen clock, not by scheduling speed.
            while Instant::now() < wall_deadline {
                crate::runtime::yield_now().await;
            }
            panic!("request delivery did not consume the peer's real UDP ACK");
        })
        .await;
        result.expect("the original request ACK completes delivery");
        assert!(!server.stream_frames_still_in_flight(&request_frames));
    });
}

/// Sender side, pure-stream path (asupersync-ybczmx): the source-stream
/// proof wait measured its idle budget from the start of the wait, so a
/// receiver that pinged every 200 ms through a long packed-tree commit
/// was declared dead the moment the budget elapsed (149 pumped windows on
/// record when the 45 s budget fired). The peer here pings every 400 ms
/// for 4.4 s against a 2 s budget and then answers; the old clock died
/// at 2 s.
#[test]
fn source_stream_proof_wait_survives_a_slow_but_pinging_peer_over_real_udp() {
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig {
            idle_timeout: Duration::from_secs(2),
            ..QuicConfig::default()
        };
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let (mut client_control, mut server_control) =
            opened_control_streams(&cx, &mut client, &mut server).await;
        let client_wait = async {
            let started = Instant::now();
            let frame = client
                .next_control_frame_with_source_stream_recovery(
                    &cx,
                    &mut client_control,
                    "ybczmx proof wait",
                )
                .await;
            (started.elapsed(), frame.map(|frame| frame.frame_type()))
        };
        let server_pinger = async {
            for _ in 0..11 {
                crate::time::sleep(cx.now(), Duration::from_millis(400)).await;
                send_and_flush_native_keep_alive(&cx, &mut server, &mut server_control)
                    .await
                    .unwrap();
            }
            let proof = Frame::empty(FrameType::Proof).unwrap();
            server_control.send(&cx, &mut server.conn, &proof).unwrap();
            server.flush(&cx).await.unwrap();
        };
        let ((elapsed, frame), ()) = zip(client_wait, server_pinger).await;
        assert_eq!(
            frame.expect("proof after eleven keep-alives"),
            FrameType::Proof
        );
        assert!(
            elapsed >= Duration::from_millis(4000),
            "the wait must have outlived the 2 s budget measured from its start: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(12), "{elapsed:?}");
    });
}

/// A peer that stays silent still fails closed after one idle budget of
/// silence, well before the liveness cap.
#[test]
fn source_stream_proof_wait_fails_closed_after_an_idle_budget_of_silence() {
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig {
            idle_timeout: Duration::from_secs(1),
            ..QuicConfig::default()
        };
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let (mut client_control, _server_control) =
            opened_control_streams(&cx, &mut client, &mut server).await;
        let started = Instant::now();
        let result = client
            .next_control_frame_with_source_stream_recovery(
                &cx,
                &mut client_control,
                "ybczmx silent peer",
            )
            .await;
        let elapsed = started.elapsed();
        match result {
            Err(QuicTransportError::Quic(message)) => assert!(
                message.contains("source_stream_proof_timeout"),
                "silence must expire on the idle clock: {message}"
            ),
            Err(other) => panic!("unexpected error class: {other:?}"),
            Ok(frame) => panic!("a silent peer delivered {:?}", frame.frame_type()),
        }
        assert!(
            elapsed >= Duration::from_secs(1) && elapsed < Duration::from_secs(6),
            "one idle budget of silence, not the 8 s liveness cap: {elapsed:?}"
        );
    });
}

/// A peer that keeps pinging but never delivers the Proof is bounded by
/// the absolute liveness cap (eight idle budgets), not held forever.
#[test]
fn source_stream_proof_wait_caps_a_live_peer_that_never_answers_over_real_udp() {
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig {
            idle_timeout: Duration::from_millis(500),
            ..QuicConfig::default()
        };
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let (mut client_control, mut server_control) =
            opened_control_streams(&cx, &mut client, &mut server).await;
        let client_wait = async {
            let started = Instant::now();
            let result = client
                .next_control_frame_with_source_stream_recovery(
                    &cx,
                    &mut client_control,
                    "ybczmx capped wait",
                )
                .await;
            (started.elapsed(), result)
        };
        let server_pinger = async {
            for _ in 0..70 {
                crate::time::sleep(cx.now(), Duration::from_millis(100)).await;
                send_and_flush_native_keep_alive(&cx, &mut server, &mut server_control)
                    .await
                    .unwrap();
            }
        };
        let ((elapsed, result), ()) = zip(client_wait, server_pinger).await;
        match result {
            Err(QuicTransportError::Quic(message)) => assert!(
                message.contains("source_stream_proof_liveness_cap"),
                "a live peer that never answers must hit the cap: {message}"
            ),
            Err(other) => panic!("unexpected error class: {other:?}"),
            Ok(frame) => panic!("the peer never sent a frame, got {:?}", frame.frame_type()),
        }
        assert!(
            elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(7),
            "cap = 8 x 500 ms: {elapsed:?}"
        );
    });
}

/// Receiver side: a long blocking step raced with the keep-alive pinger
/// keeps the peer fed at the cadence (and drains the socket) until the
/// step completes; the step's result is returned unchanged.
#[test]
fn long_blocking_step_keeps_pinging_the_peer_over_real_udp() {
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig::default();
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let mut server_control =
            NativeQuicFrameTransport::for_stream(super::super::first_client_bidi_stream());
        let work = async {
            let started = crate::runtime::spawn_blocking_io(|| {
                std::thread::sleep(Duration::from_millis(1100));
                Ok::<Instant, std::io::Error>(Instant::now())
            })
            .await
            .expect("blocking step");
            Ok::<Instant, QuicTransportError>(started)
        };
        let server_side = async {
            let began = Instant::now();
            let finished = keep_peer_alive_while(&cx, &mut server, &mut server_control, work)
                .await
                .expect("raced step result");
            (began, finished)
        };
        let client_listener = async {
            let started = Instant::now();
            let mut packets = 0usize;
            while started.elapsed() < Duration::from_millis(1700) {
                packets += client
                    .pump_inbound_for(&cx, Duration::from_millis(200))
                    .await
                    .unwrap();
            }
            packets
        };
        let ((began, finished), packets) = zip(server_side, client_listener).await;
        assert!(finished.saturating_duration_since(began) >= Duration::from_millis(1000));
        assert!(
            (4..=8).contains(&packets),
            "expected roughly one keep-alive per 200 ms over 1.1 s, got {packets}"
        );
    });
}

/// While the receiver saves something, it acknowledges what arrives within the
/// 25 ms that a peer may count on (RFC 9000 section 13.2.1), not only with its
/// keep-alive every 200 ms. A sender's retransmission timer has the same 200 ms.
#[test]
fn a_receiver_with_local_work_acknowledges_before_its_next_keep_alive_over_real_udp() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Poll;
    const ROUNDS: u64 = 20;

    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig::default();
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let (mut client_control, mut server_control) =
            opened_control_streams(&cx, &mut client, &mut server).await;
        server.flush(&cx).await.unwrap();
        let answered = AtomicBool::new(false);
        // Polled again with each turn of the receiver, so it needs no waker.
        let work = std::future::poll_fn(|_| {
            if answered.load(Ordering::Acquire) {
                Poll::Ready(Ok::<(), QuicTransportError>(()))
            } else {
                Poll::Pending
            }
        });
        let receiver = keep_peer_alive_while(&cx, &mut server, &mut server_control, work);
        let sender = async {
            let started = Instant::now();
            let packets_before = client.udp_packets_received;
            for round in 0..ROUNDS {
                let frame = Frame::empty(FrameType::KeepAlive).unwrap();
                client_control.send(&cx, &mut client.conn, &frame).unwrap();
                client.flush(&cx).await.unwrap();
                let sent = client.last_flushed_stream_frames();
                assert!(!sent.is_empty());
                while client.stream_frames_still_in_flight(&sent) {
                    assert!(
                        started.elapsed() < Duration::from_secs(20),
                        "round {round} was never acknowledged"
                    );
                    client
                        .pump_inbound_for(&cx, Duration::from_millis(50))
                        .await
                        .unwrap();
                }
            }
            answered.store(true, Ordering::Release);
            (
                started.elapsed(),
                client.udp_packets_received - packets_before,
            )
        };
        let (finished, (elapsed, packets)) = zip(receiver, sender).await;
        finished.expect("the local work ends well");
        // With the keep-alives alone every round waits for the next one: about 4 s.
        assert!(
            elapsed < Duration::from_secs(2),
            "{ROUNDS} acknowledgements took {elapsed:?}"
        );
        // One packet for each round and for each keep-alive, and none in answer to an ACK.
        let keep_alives = u64::try_from(elapsed.as_millis() / 200).unwrap() + 1;
        assert!(
            packets <= ROUNDS + keep_alives + 1,
            "{packets} packets for {ROUNDS} rounds in {elapsed:?}"
        );
    });
}

/// Symbols have no window that bounds what waits unread. While the receiver
/// saves something, it leaves them in the socket until its next keep-alive.
#[test]
fn a_receiver_with_local_work_leaves_symbols_in_the_socket_until_its_keep_alive_over_real_udp() {
    use std::task::Poll;
    const SYMBOLS: u64 = 10;
    // The first keep-alive is due after 200 ms.
    const LOCAL_WORK: Duration = Duration::from_millis(100);

    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig::default();
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let mut server_control =
            NativeQuicFrameTransport::for_stream(super::super::first_client_bidi_stream());
        for sent in 0..=SYMBOLS {
            client
                .conn
                .send_datagram(&cx, Bytes::from_static(b"symbol"))
                .unwrap();
            assert!(client.flush(&cx).await.unwrap() > 0);
            if sent == 0 {
                // The receiver knows now that this sender sends symbols.
                server
                    .pump_inbound_for(&cx, Duration::from_secs(10))
                    .await
                    .unwrap();
                assert_eq!(server.conn.datagrams_received(), 1);
            }
        }
        let started = Instant::now();
        // Polled again with each turn of the receiver, so it needs no waker.
        let work = std::future::poll_fn(|_| {
            if started.elapsed() < LOCAL_WORK {
                Poll::Pending
            } else {
                Poll::Ready(Ok::<(), QuicTransportError>(()))
            }
        });
        keep_peer_alive_while(&cx, &mut server, &mut server_control, work)
            .await
            .expect("the local work ends well");
        assert_eq!(server.conn.datagrams_received(), 1, "read while it saved");

        // They were there all the time, and a keep-alive takes them in.
        emit_keep_alive(&cx, &mut server, &mut server_control)
            .await
            .unwrap();
        assert_eq!(server.conn.datagrams_received(), 1 + SYMBOLS);
    });
}

fn committed_receipt() -> ReceiveReceipt {
    ReceiveReceipt {
        committed: true,
        bytes_received: 1,
        files: 1,
        sha_ok: true,
        merkle_ok: true,
        symbols_accepted: 0,
        feedback_rounds: 0,
        decode_count: 0,
        decode_micros: 0,
        reason: None,
        committed_paths: vec!["payload.bin".to_string()],
    }
}

/// What the peer has sent, read off the socket without handing it to the connection.
async fn take_packets(cx: &Cx, link: &mut QuicLink) -> Vec<ReceivedPacket> {
    let mut packets = Vec::new();
    while let Ok(batch) = crate::time::timeout(
        crate::time::wall_now(),
        Duration::from_millis(300),
        link.endpoint.receive_batch(cx, 64),
    )
    .await
    {
        packets.extend(
            batch
                .expect("read the socket")
                .into_iter()
                .filter(|packet| !is_long_header(&packet.data)),
        );
    }
    packets
}

/// br-asupersync-bi2462.352: nobody can ask a sender that has left for its Close again, so each
/// of its last three packets ends the receiver on its own.
#[test]
fn one_of_three_packets_with_the_close_ends_the_receiver_over_real_udp() {
    block_on(async {
        for kept in 0..3 {
            let cx = Cx::for_testing();
            let config = QuicConfig::default();
            let (mut client, mut server) = established_loopback_links(&cx, &config).await;
            let (mut client_control, mut server_control) =
                opened_control_streams(&cx, &mut client, &mut server).await;
            let receipt = committed_receipt();
            let proof = super::super::json_frame(FrameType::Proof, &receipt).unwrap();
            server_control.send(&cx, &mut server.conn, &proof).unwrap();
            server.flush(&cx).await.unwrap();
            let received = client
                .next_control_frame(&cx, &mut client_control, "receive the Proof")
                .await
                .unwrap();
            assert_eq!(received.frame_type(), FrameType::Proof);
            // The acknowledgement of the Proof is not part of the Close.
            client.flush(&cx).await.unwrap();
            let acknowledgement = take_packets(&cx, &mut server).await;
            server.ingest_packets(&cx, acknowledgement).unwrap();
            assert!(server.stream_is_acknowledged(server_control.stream));

            close_after_sender_proof(
                &cx,
                &mut client,
                &mut client_control,
                "lost-close",
                &receipt,
            )
            .await;
            let mut close = take_packets(&cx, &mut server).await;
            assert!(
                close.len() > kept,
                "the Close went out in {} packets only",
                close.len()
            );
            let arrived = close.swap_remove(kept);
            server.ingest_packets(&cx, vec![arrived]).unwrap();
            let frame = server_control.try_recv(&cx, &mut server.conn).unwrap();
            assert_eq!(
                frame.map(|frame| frame.frame_type()),
                Some(FrameType::Close),
                "packet {kept} did not carry the Close"
            );
        }
    });
}

/// How long a receiver that has committed stays with a sender whose Close never comes.
async fn wait_for_a_lost_close(idle_timeout: Duration, proof_arrives: bool) -> Duration {
    let cx = Cx::for_testing();
    let config = QuicConfig {
        idle_timeout,
        ..QuicConfig::default()
    };
    let (mut client, mut server) = established_loopback_links(&cx, &config).await;
    let (mut client_control, mut server_control) =
        opened_control_streams(&cx, &mut client, &mut server).await;
    let receipt = committed_receipt();
    let receiver = async {
        let started = Instant::now();
        send_native_proof_until_close(
            &cx,
            &mut server,
            &mut server_control,
            &receipt,
            &receipt,
            &config,
        )
        .await
        .expect("a lost Close does not undo the commit");
        started.elapsed()
    };
    let sender = async {
        if proof_arrives {
            let frame = client
                .next_control_frame(&cx, &mut client_control, "receive the Proof")
                .await
                .unwrap();
            assert_eq!(frame.frame_type(), FrameType::Proof);
            client.flush(&cx).await.unwrap();
        }
    };
    let (waited, ()) = zip(receiver, sender).await;
    waited
}

/// br-asupersync-bi2462.352: a receiver whose Proof is acknowledged has nothing left to offer, so
/// a lost Close costs it a short wait. The idle timeout is for a Proof that may not have arrived
/// (asupersync-r02ssd).
#[test]
fn a_lost_close_costs_the_idle_timeout_only_while_the_proof_is_open_over_real_udp() {
    let idle_timeout = Duration::from_secs(12);
    let (arrived, open) = block_on(zip(
        wait_for_a_lost_close(idle_timeout, true),
        wait_for_a_lost_close(idle_timeout, false),
    ));
    let slack = Duration::from_millis(250);
    assert!(
        arrived >= LOST_CLOSE_WAIT.saturating_sub(slack)
            && arrived < LOST_CLOSE_WAIT + Duration::from_secs(2),
        "the Proof had arrived, and the receiver waited {arrived:?}"
    );
    assert!(
        open >= idle_timeout.saturating_sub(slack),
        "the Proof may not have arrived, and the receiver left after {open:?}"
    );
}

/// asupersync-nnm3gw (review MEDIUMs 1 and 3): a refusing receiver waits
/// its whole bound for the sender's Close however busy the sender is, and
/// sends the Proof alone. This sender keeps the receiver's socket busy and
/// reads control only at the end, as a v0.4.x source-stream sender does.
/// Each packet used to end a wait round, so the receiver left within
/// milliseconds, and the Close it sent behind the Proof made a spray sender
/// that read both in one pass fail on the Close instead of the reason.
#[test]
fn a_refusing_receiver_waits_its_bound_for_a_busy_sender_and_sends_only_the_proof() {
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig::default();
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let (mut client_control, mut server_control) =
            opened_control_streams(&cx, &mut client, &mut server).await;
        let bound = NEEDMORE_PTO * REFUSAL_CLOSE_WAIT_ROUNDS;
        let receiver = async {
            let started = Instant::now();
            let reason = "nnm3gw test refusal".to_string();
            refuse_transfer_in_band(&cx, &mut server, &mut server_control, reason, None).await;
            started.elapsed()
        };
        let busy_sender = async {
            let started = Instant::now();
            while started.elapsed() < bound + Duration::from_secs(1) {
                send_and_flush_native_keep_alive(&cx, &mut client, &mut client_control)
                    .await
                    .unwrap();
                client
                    .pump_inbound_for(&cx, Duration::from_millis(50))
                    .await
                    .unwrap();
            }
            let mut frames = Vec::new();
            while let Some(frame) = client_control.try_recv(&cx, &mut client.conn).unwrap() {
                frames.push(frame);
            }
            frames
        };
        let (waited, frames) = zip(receiver, busy_sender).await;
        assert!(
            waited >= bound.saturating_sub(Duration::from_millis(250)),
            "a busy sender cut the refusal wait short: {waited:?} of {bound:?}"
        );
        assert!(waited < bound + Duration::from_secs(2), "{waited:?}");
        let kinds: Vec<FrameType> = frames.iter().map(Frame::frame_type).collect();
        assert_eq!(
            kinds,
            vec![FrameType::Proof],
            "the refusal Proof alone, no Close"
        );
        let receipt = super::super::parse_json::<ReceiveReceipt>(&frames[0]).unwrap();
        assert!(!receipt.committed);
        assert_eq!(receipt.reason.as_deref(), Some("nnm3gw test refusal"));
    });
}

async fn expect_uncommitted_refusal(
    cx: &Cx,
    client: &mut QuicLink,
    control: &mut NativeQuicFrameTransport,
    reason: &str,
) {
    let frame = client
        .next_control_frame(cx, control, "receive precommit refusal")
        .await
        .expect("receiver sends a refusal instead of leaving the sender idle");
    assert_eq!(frame.frame_type(), FrameType::Proof);
    let receipt = super::super::parse_json::<ReceiveReceipt>(&frame).expect("refusal receipt");
    assert!(!receipt.committed);
    assert!(!receipt.sha_ok);
    assert!(!receipt.merkle_ok);
    assert!(receipt.committed_paths.is_empty());
    assert_eq!(receipt.bytes_received, 0);
    assert_eq!(receipt.reason.as_deref(), Some(reason));
    super::super::send_native_close(cx, &mut client.conn, control).expect("acknowledge refusal");
    client.flush(cx).await.expect("flush refusal Close");
}

/// asupersync-nnm3gw: a destination can pass the initial root check but become
/// unusable when staging is created. Keep the local error, notify the peer,
/// and never expose the receiver's private filesystem path in its Proof.
#[test]
fn a_staging_creation_failure_reaches_the_sender_without_paths() {
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig {
            idle_timeout: Duration::from_secs(3),
            ..QuicConfig::default()
        };
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let (mut client_control, mut server_control) =
            opened_control_streams(&cx, &mut client, &mut server).await;
        let temp = tempfile::tempdir().expect("temporary destination");
        let destination = temp.path().join("receiver-private-destination");
        std::fs::write(&destination, b"keep destination").expect("unusable staging parent");

        let (result, ()) = zip(
            prepare_native_receiver_staging(
                &cx,
                &mut server,
                &mut server_control,
                &destination,
                "known-transfer",
            ),
            expect_uncommitted_refusal(
                &cx,
                &mut client,
                &mut client_control,
                "receiver could not prepare its staging directory",
            ),
        )
        .await;
        assert!(matches!(result, Err(QuicTransportError::Io(_))));
        assert_eq!(std::fs::read(&destination).unwrap(), b"keep destination");
        // macOS keeps metadata in "._NAME" files on some volumes.
        let entries: Vec<_> = std::fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| !name.to_string_lossy().starts_with("._"))
            .collect();
        assert_eq!(entries, ["receiver-private-destination"]);
    });
}

async fn assert_source_intake_failure_reaches_the_sender(staging_failure: bool) {
    let cx = Cx::for_testing();
    let config = QuicConfig {
        idle_timeout: Duration::from_secs(3),
        ..QuicConfig::default()
    }
    .use_transport_authenticated_symbols();
    let (mut client, mut server) = established_loopback_links(&cx, &config).await;
    let (mut client_control, mut server_control) =
        opened_control_streams(&cx, &mut client, &mut server).await;
    let source = client.conn.open_local_bidi(&cx).expect("source stream");
    server.paced_source_stream = Some(source);
    let manifest = super::super::manifest_from_entries(
        "entry.bin",
        false,
        &[("entry.bin".to_string(), vec![1, 2, 3, 4])],
    );
    let temp = tempfile::tempdir().expect("temporary destination");
    let staging_dir = temp.path().join("owned-staging");
    std::fs::create_dir(&staging_dir).expect("staging directory");
    let guard = QuicStagingDirGuard::new(staging_dir.clone());
    let path = if staging_failure {
        let parent = staging_dir.join("receiver-private-blocker");
        std::fs::write(&parent, b"not a directory").expect("unusable staging parent");
        parent.join("entry")
    } else {
        staging_dir.join("entry")
    };
    let mut staged = vec![QuicStagedEntryReceive::new(path, manifest.total_bytes, 1)];
    let bytes = if staging_failure { &[1, 2, 3, 4][..] } else { &[1][..] };
    client
        .conn
        .write_stream_bytes(&cx, source, Bytes::copy_from_slice(bytes), true)
        .expect("queue source bytes and FIN");
    client.flush(&cx).await.expect("send source bytes");

    let (result, ()) = zip(
        receive_native_source_stream_before_commit(
            &cx,
            &mut server,
            &mut server_control,
            source,
            manifest.total_bytes,
            &manifest,
            &mut staged,
            &config,
            None,
        ),
        expect_uncommitted_refusal(
            &cx,
            &mut client,
            &mut client_control,
            "receiver could not receive source data",
        ),
    )
    .await;
    if staging_failure {
        assert!(matches!(result, Err(QuicTransportError::Io(_))));
        assert!(!staged[0].created);
    } else {
        assert!(matches!(
            result,
            Err(QuicTransportError::Integrity(reason))
                if reason.contains("ended before entry 0 completed (1 of 4 bytes)")
        ));
        assert!(staged[0].created, "the partial source was staged before EOF");
    }
    assert!(!temp.path().join("entry.bin").exists(), "nothing published");
    drop(staged);
    drop(guard);
    assert!(!staging_dir.exists(), "owned partial staging is reclaimed");
}

/// br-asupersync-bi2462.355: every blocking job is a hand-off to another thread and back, and the
/// receiver made several of them for each small file of a pack.
#[cfg(unix)]
#[test]
fn a_quic_pack_of_small_files_takes_far_fewer_blocking_jobs_than_files() {
    use std::os::unix::fs::PermissionsExt as _;

    const FILES: usize = 400;
    let files: Vec<(String, Vec<u8>)> = (0..FILES)
        .map(|index| {
            let name = format!("dir{}/{index:03}.txt", index % 4);
            (name, format!("file {index}\n").into_bytes())
        })
        .collect();
    let pack: Vec<u8> = files.iter().flat_map(|(_, bytes)| bytes.clone()).collect();
    let metadata = EntryMetadata {
        unix_mode: Some(0o640),
        ..EntryMetadata::default()
    };
    let mut manifest = super::super::manifest_from_entries("tree", true, &files);
    let mut offset = 0;
    let members = std::mem::take(&mut manifest.entries)
        .into_iter()
        .map(|entry| {
            offset += entry.size;
            crate::net::atp::transport_tcp::PackedMember {
                rel_path: entry.rel_path,
                offset: offset - entry.size,
                len: entry.size,
                sha256_hex: entry.sha256_hex,
                metadata: Some(metadata.clone()),
            }
        })
        .collect();
    manifest.entries = vec![super::super::ManifestEntry {
        index: 0,
        rel_path: ".atp-pack-0".to_string(),
        size: pack.len() as u64,
        sha256_hex: hex_encode(&Sha256::digest(&pack)),
        metadata: None,
        members,
    }];
    manifest.metadata_root_hex = super::super::manifest_metadata_commitment(&manifest);

    let temp = tempfile::tempdir().expect("temporary destination");
    let dest = temp.path().canonicalize().unwrap();
    let staging = dest.join("staging");
    std::fs::create_dir(&staging).unwrap();
    std::fs::write(staging.join("0"), &pack).unwrap();
    let mut staged = [QuicStagedEntryReceive::new(
        staging.join("0"),
        pack.len() as u64,
        1,
    )];
    staged[0].created = true;

    let pool = crate::runtime::BlockingPool::new(0, 32);
    let cx = Cx::for_testing().with_blocking_pool_handle(Some(pool.handle()));
    let _current = Cx::set_current(Some(cx.clone()));
    let (receipt, paths, jobs) = block_on(async {
        let config = QuicConfig::default();
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let (_, mut control) = opened_control_streams(&cx, &mut client, &mut server).await;
        let before = pool.handle().submitted_jobs();
        let (receipt, paths) = publish_staged_entries(
            &cx,
            &mut server,
            &mut control,
            &dest,
            &manifest,
            &mut staged,
            &config,
            &QuicReceiveOptions::default(),
        )
        .await
        .expect("publish the pack");
        (receipt, paths, pool.handle().submitted_jobs() - before)
    });
    assert!(receipt.committed, "{:?}", receipt.reason);
    let expected: Vec<_> = files
        .iter()
        .map(|(name, _)| dest.join("tree").join(name))
        .collect();
    assert_eq!(paths, expected, "in the order of the manifest");
    for (path, (_, bytes)) in paths.iter().zip(&files) {
        assert_eq!(&std::fs::read(path).unwrap(), bytes);
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o640, "{}", path.display());
    }
    println!("PACK505 quic {jobs} blocking jobs for {FILES} files");
    assert!(
        jobs < FILES as u64 / 4,
        "{jobs} blocking jobs for {FILES} files"
    );
}

/// One read takes in as many members as its buffer holds, and a member that does not follow the
/// one before it starts anew.
#[test]
fn members_of_a_quic_pack_are_hashed_from_any_buffer_in_any_order() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let pack = temp.path().join("pack");
    // The two dashes belong to nobody.
    std::fs::write(&pack, b"alphabeta--gamma").unwrap();
    let member =
        |rel_path: &str, offset, text: &str| crate::net::atp::transport_tcp::PackedMember {
            rel_path: rel_path.to_string(),
            offset,
            len: text.len() as u64,
            sha256_hex: hex_encode(&Sha256::digest(text)),
            metadata: None,
        };
    let (a, b) = (member("a", 0, "alpha"), member("b", 5, "beta"));
    let (empty, c) = (member("empty", 9, ""), member("c", 11, "gamma"));
    let mut wrong = b.clone();
    wrong.sha256_hex.clone_from(&a.sha256_hex);
    let hash = |members: &[crate::net::atp::transport_tcp::PackedMember], size: usize| {
        let mut digests = Vec::new();
        let mut buffer = vec![0; size];
        let hashing = hash_quic_packed_members_streaming(&pack, members, &mut digests, &mut buffer);
        let right = block_on(hashing)?;
        let hashes: Vec<_> = digests
            .iter()
            .map(|digest| hex_encode(&digest.content_sha256))
            .collect();
        Ok::<_, QuicTransportError>((right, hashes))
    };
    let in_order = [a.clone(), b.clone(), empty.clone(), c.clone()];
    let backwards = [c.clone(), empty, b.clone(), a.clone()];
    for size in [1, 3, 5, 64] {
        for members in [&in_order, &backwards] {
            let expected: Vec<_> = members
                .iter()
                .map(|member| member.sha256_hex.clone())
                .collect();
            assert_eq!(hash(members, size).unwrap(), (true, expected), "{size}");
        }
        let (right, _) = hash(&[a.clone(), wrong.clone(), c.clone()], size).unwrap();
        assert!(!right, "a wrong hash with a buffer of {size}");
        let mut beyond = c.clone();
        beyond.len += 1;
        let error = hash(&[a.clone(), beyond], size).expect_err("the pack ends before");
        assert!(error.to_string().contains("short read"), "{error}");
    }
}

#[test]
fn a_source_staging_write_failure_reaches_the_sender() {
    block_on(assert_source_intake_failure_reaches_the_sender(true));
}

#[test]
fn a_truncated_source_stream_reaches_the_sender_as_a_refusal() {
    block_on(assert_source_intake_failure_reaches_the_sender(false));
}

#[test]
fn cancelled_precommit_receive_does_not_queue_a_refusal() {
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig::default().use_transport_authenticated_symbols();
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let (_, mut control) = opened_control_streams(&cx, &mut client, &mut server).await;
        let source = client.conn.open_local_bidi(&cx).expect("source stream");
        let manifest = super::super::manifest_from_entries(
            "entry.bin",
            false,
            &[("entry.bin".to_string(), vec![1])],
        );
        let temp = tempfile::tempdir().expect("temporary destination");
        let mut staged = vec![QuicStagedEntryReceive::new(temp.path().join("entry"), 1, 1)];
        let pending = server.conn.pending_stream_frame_count();
        cx.cancel_with_reason(crate::types::CancelReason::user("stop receive"));

        assert!(matches!(
            prepare_native_receiver_staging(
                &cx,
                &mut server,
                &mut control,
                temp.path(),
                &manifest.transfer_id,
            )
            .await,
            Err(QuicTransportError::Cancelled)
        ));
        assert!(matches!(
            receive_native_source_stream_before_commit(
                &cx,
                &mut server,
                &mut control,
                source,
                manifest.total_bytes,
                &manifest,
                &mut staged,
                &config,
                None,
            )
            .await,
            Err(QuicTransportError::Cancelled)
        ));
        assert_eq!(server.conn.pending_stream_frame_count(), pending);
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
    });
}

/// The actual fountain receiver must report intake failures too: it previously
/// cleaned staging and left its peer waiting for Proof or NeedMore until timeout.
#[test]
fn a_fountain_datagram_decode_failure_reaches_the_sender() {
    block_on(async {
        let cx = Cx::for_testing();
        let mut config = QuicConfig {
            idle_timeout: Duration::from_secs(3),
            ..QuicConfig::default()
        }
        .use_transport_authenticated_symbols();
        config.max_block_size = usize::from(config.symbol_size) * 4;
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let manifest = super::super::manifest_from_entries(
            "entry.bin",
            false,
            &[("entry.bin".to_string(), vec![1, 2, 3, 4])],
        );
        let malformed = Bytes::from_static(b"short symbol");
        let original_error = super::super::decode_native_symbol_envelope(malformed.clone(), false)
            .expect_err("fixture must fail symbol decoding")
            .to_string();
        let destination = tempfile::tempdir().expect("temporary destination");
        let options = QuicReceiveOptions::default();
        let receiver = run_receiver_session(
            &cx,
            &mut server,
            destination.path(),
            &config,
            "fountain-receiver",
            &options,
        );
        let sender = async {
            let mut control = NativeQuicFrameTransport::open(&cx, &mut client.conn).unwrap();
            let hello = super::super::sender_hello_with_source_stream(
                "fountain-sender",
                &config,
                false,
                None,
                manifest.total_bytes,
                None,
            );
            let frame = super::super::json_frame(FrameType::Handshake, &hello).unwrap();
            control.send(&cx, &mut client.conn, &frame).unwrap();
            client.flush(&cx).await.unwrap();
            let ack = client
                .next_control_frame(&cx, &mut control, "receive fountain HelloAck")
                .await
                .unwrap();
            assert!(!parse_hello_ack(&ack).unwrap().source_stream);
            let frame = super::super::json_frame(FrameType::ObjectManifest, &manifest).unwrap();
            control.send(&cx, &mut client.conn, &frame).unwrap();
            client.flush(&cx).await.unwrap();
            assert_eq!(
                super::super::send_native_symbol_batch(&cx, &mut client.conn, [malformed])
                    .unwrap(),
                1
            );
            client.flush(&cx).await.unwrap();
            expect_uncommitted_refusal(
                &cx,
                &mut client,
                &mut control,
                "receiver could not receive fountain data",
            )
            .await;
        };
        let (result, ()) = zip(receiver, sender).await;
        assert_eq!(result.expect_err("intake must fail").to_string(), original_error);
        assert_eq!(
            std::fs::read_dir(destination.path()).unwrap().count(),
            0,
            "no destination is published and owned staging is reclaimed"
        );
    });
}

#[test]
fn a_repair_spray_stops_on_refusal_and_preserves_successful_proof_for_validation() {
    block_on(async {
        for committed in [false, true] {
            let cx = Cx::for_testing();
            let config = QuicConfig {
                idle_timeout: Duration::from_secs(3),
                max_spray_symbols_per_flush: 1,
                ..QuicConfig::default()
            }
            .use_transport_authenticated_symbols();
            let (mut client, mut server) = established_loopback_links(&cx, &config).await;
            let (mut client_control, mut server_control) =
                opened_control_streams(&cx, &mut client, &mut server).await;
            let receipt = ReceiveReceipt {
                committed,
                bytes_received: 0,
                files: 0,
                // A committed flag alone must not bypass later integrity checks.
                sha_ok: false,
                merkle_ok: false,
                symbols_accepted: 0,
                feedback_rounds: 0,
                decode_count: 0,
                decode_micros: 0,
                reason: (!committed).then(|| "receiver stopped fountain intake".to_string()),
                committed_paths: Vec::new(),
            };
            let proof = super::super::json_frame(FrameType::Proof, &receipt).unwrap();
            server_control.send(&cx, &mut server.conn, &proof).unwrap();
            server.flush(&cx).await.unwrap();
            if committed {
                client
                    .service_spray_liveness(&cx, &mut client_control)
                    .await
                    .unwrap();
                assert_eq!(client.pending_control_frames.pop_front(), Some(proof));
                continue;
            }

            let bytes = vec![7; usize::from(config.symbol_size)];
            let manifest = super::super::manifest_from_entries(
                "entry.bin",
                false,
                &[("entry.bin".to_string(), bytes.clone())],
            );
            let object_id = super::super::entry_object_id(&manifest.transfer_id, 0);
            let mut encoders = vec![QuicEntryEncoder::memory(0, object_id, bytes, &config)];
            let requests = [QuicBlockRepairRequest {
                entry: 0,
                sbn: 0,
                symbols: 64,
            }];
            let mut aimd = NativeQuicAimdPacer::default();
            let result = spray_block_repair_requests(
                &cx,
                &mut client,
                &mut client_control,
                &manifest,
                &mut encoders,
                &requests,
                1,
                &config,
                None,
                &mut aimd,
            )
            .await;
            assert!(matches!(
                result,
                Err(QuicTransportError::Integrity(reason))
                    if reason == "receiver stopped fountain intake"
            ));
            assert_eq!(encoders[0].repair_cursor(0), 0, "repair round did not finish");
            assert!(client.pending_control_frames.is_empty());
            let closed = server
                .next_control_frame(&cx, &mut server_control, "receive refusal Close")
                .await
                .unwrap();
            assert_eq!(closed.frame_type(), FrameType::Close);
        }
    });
}

/// asupersync-nnm3gw (review MEDIUM 2): a source-stream sender held by its
/// unacked-bytes cap, with credit to spare, reads control too. A refusing
/// receiver that has stopped acknowledging leaves a sender exactly there,
/// and it used to read control only while credit-blocked, so it waited out
/// its idle timeout without the receiver's reason.
#[test]
fn a_sender_held_by_its_unacked_cap_hears_a_refusal() {
    block_on(async {
        let cx = Cx::for_testing();
        let config = QuicConfig {
            idle_timeout: Duration::from_secs(3),
            ..QuicConfig::default()
        };
        let (mut client, mut server) = established_loopback_links(&cx, &config).await;
        let (mut client_control, mut server_control) =
            opened_control_streams(&cx, &mut client, &mut server).await;
        let refusal = ReceiveReceipt {
            committed: false,
            bytes_received: 0,
            files: 0,
            sha_ok: false,
            merkle_ok: false,
            symbols_accepted: 0,
            feedback_rounds: 0,
            decode_count: 0,
            decode_micros: 0,
            reason: Some("nnm3gw unacked refusal".to_string()),
            committed_paths: Vec::new(),
        };
        let proof = super::super::json_frame(FrameType::Proof, &refusal).unwrap();
        server_control.send(&cx, &mut server.conn, &proof).unwrap();
        server.flush(&cx).await.unwrap();
        // No credit minimum, but more bytes in flight than the cap admits.
        client.stream_unacked_bytes = client
            .source_stream_unacked_admission_max()
            .saturating_add(1);
        let stream = client_control.stream;
        let mut early = None;
        let started = Instant::now();
        let result = wait_source_stream_send_admission(
            &cx,
            &mut client,
            &mut client_control,
            &mut early,
            stream,
            0,
            &config,
            None,
        )
        .await;
        let elapsed = started.elapsed();
        match result {
            Err(QuicTransportError::Integrity(reason)) => {
                assert_eq!(reason, "nnm3gw unacked refusal");
            }
            other => {
                panic!("the held sender must report the refusal: {other:?} after {elapsed:?}")
            }
        }
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert!(early.is_none());
    });
}

#[test]
fn traffic_on_another_stream_does_not_extend_the_source_read_deadline() {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    block_on(async {
        let io = Cx::for_testing();
        let (mut client, mut server) =
            established_loopback_links(&io, &QuicConfig::default()).await;
        let (mut control, _) = opened_control_streams(&io, &mut client, &mut server).await;
        let source = client.conn.open_local_bidi(&io).unwrap();
        // The socket wait inside the read is a timeout on the process clock. A
        // clock that starts at zero puts its deadline into the past as soon as
        // the test process is 30 seconds old.
        let clock = Arc::new(VirtualClock::starting_at(crate::time::wall_now()));
        let cx = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 0),
            Budget::INFINITE,
            None,
            None,
            None,
            Some(TimerDriverHandle::with_virtual_clock(Arc::clone(&clock))),
            None,
        );
        let idle = Duration::from_secs(30);
        let mut waiting = Box::pin(read_native_source_stream_chunk(
            &cx,
            &mut server,
            source,
            16,
            idle,
        ));
        let early = futures_lite::future::poll_once(&mut waiting).await;
        assert!(early.is_none(), "an empty source must wait: {early:?}");

        // Only the read's explicit clock expires. A real, authenticated
        // KeepAlive then wakes the pending UDP pump while the source stays empty.
        clock.advance(30_000_000_000);
        control
            .send(
                &io,
                &mut client.conn,
                &Frame::empty(FrameType::KeepAlive).unwrap(),
            )
            .unwrap();
        assert!(client.flush(&io).await.unwrap() > 0);
        let result = crate::time::timeout(crate::time::wall_now(), Duration::from_secs(3), waiting)
            .await
            .expect("unrelated traffic must not buy another 30-second read window");
        assert!(
            matches!(result, Err(QuicTransportError::Quic(message)) if message.contains("receive QUIC source stream"))
        );

        // New reads get new budgets, including a final short read and EOF.
        for part in [b"first".as_slice(), b"tail"] {
            clock.advance(30_000_000_000);
            client
                .conn
                .write_stream_bytes(&io, source, Bytes::copy_from_slice(part), part == b"tail")
                .unwrap();
            client.flush(&io).await.unwrap();
            let read = read_native_source_stream_chunk(&cx, &mut server, source, 16, idle)
                .await
                .unwrap();
            assert_eq!(&read[..], part);
        }
        assert!(
            read_native_source_stream_chunk(&cx, &mut server, source, 16, idle)
                .await
                .unwrap()
                .is_empty()
        );
        cx.cancel_with_reason(crate::types::CancelReason::user("stop source read"));
        assert!(matches!(
            read_native_source_stream_chunk(&cx, &mut server, source, 16, idle).await,
            Err(QuicTransportError::Cancelled)
        ));
    });
}
