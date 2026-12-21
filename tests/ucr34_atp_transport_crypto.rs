//! FrankenOS UCR-34 qualification suite:
//! Joint authenticated encryption for ATP TCP control and UDP data symbols
//! under one authenticated session.

use std::net::{TcpStream, UdpSocket};
use std::thread;

use asupersync::net::atp::crypto::{
    ATP_JOINT_CRYPTO_VERSION_V1, JointTransportSession, ProtectedDualTransportReceiver,
    ProtectedPayloadKind, ProtectedTransferManifest, ProtectedTransferReceipt, ProtectedWirePacket,
    SessionRole, SessionRootKey, TransportChannel, TransportCipherSuite, TransportCryptoError,
    TransportProtectionPolicy, bind_loopback_dual_transports, encode_symbol_chunk,
    read_tcp_protected_packet, write_tcp_protected_packet,
};
use sha2::{Digest, Sha256};

fn synthetic_payload(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 3)) as u8))
        .collect()
}

fn run_loopback_transfer(
    suite: TransportCipherSuite,
    session_id: [u8; 16],
    transfer_id: &str,
    root_secret: [u8; 32],
    payload: &[u8],
    reorder_udp: bool,
    inject_duplicate_udp: bool,
    trigger_rekey_midway: bool,
) -> Result<(Vec<u8>, ProtectedTransferReceipt, u64, u64), TransportCryptoError> {
    let chunk_size = 256usize;
    let chunks: Vec<&[u8]> = payload.chunks(chunk_size).collect();
    let chunk_count = chunks.len() as u32;
    let payload_sha256: [u8; 32] = Sha256::digest(payload).into();

    let policy = TransportProtectionPolicy {
        required_suite: suite,
        min_version: ATP_JOINT_CRYPTO_VERSION_V1,
        max_version: ATP_JOINT_CRYPTO_VERSION_V1,
        max_records_per_epoch: if trigger_rekey_midway { 2 } else { 1024 },
        max_packet_payload_bytes: 4096,
    };
    let root_key = SessionRootKey::new(root_secret)?;

    let mut sender = JointTransportSession::establish(
        SessionRole::Initiator,
        session_id,
        transfer_id,
        ATP_JOINT_CRYPTO_VERSION_V1,
        Some(suite),
        policy.clone(),
        &root_key,
    )?;
    let receiver_session = JointTransportSession::establish(
        SessionRole::Responder,
        session_id,
        transfer_id,
        ATP_JOINT_CRYPTO_VERSION_V1,
        Some(suite),
        policy,
        &root_key,
    )?;

    let (tcp_listener, tcp_addr, recv_udp, udp_addr) = bind_loopback_dual_transports()?;
    let send_udp =
        UdpSocket::bind("127.0.0.1:0").map_err(|e| TransportCryptoError::Io(e.to_string()))?;

    let expected_chunks = chunk_count;
    let server_thread = thread::spawn(
        move || -> Result<(Vec<u8>, ProtectedTransferReceipt, u64, u64), TransportCryptoError> {
            let (mut tcp_stream, _) = tcp_listener
                .accept()
                .map_err(|e| TransportCryptoError::Io(e.to_string()))?;
            let mut receiver = ProtectedDualTransportReceiver::new(receiver_session);

            // 1. Receive encrypted TCP control manifest.
            let manifest_pkt = read_tcp_protected_packet(&mut tcp_stream, 8192)?;
            receiver.ingest_control_packet(&manifest_pkt)?;

            // 2. Receive UDP symbols (handling reordering, duplicates, and optional rekey).
            let mut received_unique = 0u32;
            let mut udp_buf = [0u8; 4096];
            let mut duplicate_rejects = 0u64;
            let mut expired_rejects = 0u64;
            let mut rekeyed = false;
            while received_unique < expected_chunks {
                if trigger_rekey_midway && !rekeyed && received_unique == 2 {
                    let rekey_pkt = read_tcp_protected_packet(&mut tcp_stream, 8192)?;
                    receiver.ingest_control_packet(&rekey_pkt)?;
                    rekeyed = true;
                }
                let (n, _) = recv_udp
                    .recv_from(&mut udp_buf)
                    .map_err(|e| TransportCryptoError::Io(e.to_string()))?;
                let wire = ProtectedWirePacket::from_bytes(&udp_buf[..n])?;
                match receiver.ingest_symbol_packet(&wire, false) {
                    Ok(_) => received_unique += 1,
                    Err(TransportCryptoError::ReplayDetected { .. }) => {
                        duplicate_rejects += 1;
                    }
                    Err(TransportCryptoError::KeyExpired { .. }) => {
                        expired_rejects += 1;
                    }
                    Err(other) => return Err(other),
                }
            }

            if trigger_rekey_midway {
                assert!(
                    expired_rejects >= 1,
                    "must reject late stale-epoch UDP packet after live rekey"
                );
            }

            // 3. Receive encrypted TCP control completion notice & send sealed receipt.
            let complete_pkt = read_tcp_protected_packet(&mut tcp_stream, 8192)?;
            receiver.ingest_control_packet(&complete_pkt)?;
            let (receipt, receipt_pkt) = receiver.finalize_and_seal_receipt()?;
            write_tcp_protected_packet(&mut tcp_stream, &receipt_pkt)?;
            let published = receiver
                .published_payload()
                .ok_or(TransportCryptoError::IntegrityMismatch)?
                .to_vec();
            let rekey_count = receiver.stats().rekey_count;
            receiver.session_mut().shutdown();
            Ok((published, receipt, duplicate_rejects, rekey_count))
        },
    );

    let mut tcp_client =
        TcpStream::connect(tcp_addr).map_err(|e| TransportCryptoError::Io(e.to_string()))?;

    // Send encrypted manifest on TCP control.
    let manifest = ProtectedTransferManifest {
        chunk_count,
        total_bytes: payload.len() as u64,
        payload_sha256,
    };
    let manifest_pkt = sender.seal(
        TransportChannel::TcpControl,
        ProtectedPayloadKind::ControlManifest,
        &manifest.to_bytes(),
    )?;
    // Verify plaintext manifest digest does NOT appear in ciphertext.
    assert_ne!(manifest_pkt.ciphertext, manifest.to_bytes());
    write_tcp_protected_packet(&mut tcp_client, &manifest_pkt)?;

    // Build encrypted UDP symbol packets (triggering key expiry & rekey if configured).
    let mut symbol_packets = Vec::with_capacity(chunks.len());
    let mut rekey_pkt_opt: Option<ProtectedWirePacket> = None;
    for (idx, chunk) in chunks.iter().enumerate() {
        let sym_plain = encode_symbol_chunk(idx as u32, chunk);
        let pkt = match sender.seal(
            TransportChannel::UdpSymbols,
            ProtectedPayloadKind::DataSymbol,
            &sym_plain,
        ) {
            Ok(pkt) => pkt,
            Err(TransportCryptoError::KeyExpired { epoch }) => {
                assert!(
                    trigger_rekey_midway,
                    "unexpected key expiry at epoch {epoch}"
                );
                let (_next_epoch, rekey_notice) = sender.seal_rekey_and_advance(true)?;
                rekey_pkt_opt = Some(rekey_notice);
                sender.seal(
                    TransportChannel::UdpSymbols,
                    ProtectedPayloadKind::DataSymbol,
                    &sym_plain,
                )?
            }
            Err(err) => return Err(err),
        };
        assert_ne!(pkt.ciphertext, sym_plain);
        symbol_packets.push(pkt);
    }

    // Send first 2 symbols (reordered + duplicate BEFORE epoch transition),
    // then send ControlRekey + a stale epoch-0 packet (verifying post-rekey
    // KeyExpired rejection) + epoch-1 symbols (reordered + duplicated).
    if trigger_rekey_midway {
        if reorder_udp && symbol_packets.len() >= 2 {
            let _ = send_udp.send_to(&symbol_packets[1].to_bytes(), udp_addr);
            if inject_duplicate_udp {
                let _ = send_udp.send_to(&symbol_packets[1].to_bytes(), udp_addr);
            }
            let _ = send_udp.send_to(&symbol_packets[0].to_bytes(), udp_addr);
        } else {
            for pkt in symbol_packets.iter().take(2) {
                let _ = send_udp.send_to(&pkt.to_bytes(), udp_addr);
            }
        }
        if let Some(rekey_pkt) = rekey_pkt_opt {
            write_tcp_protected_packet(&mut tcp_client, &rekey_pkt)?;
        }
        // Inject one late epoch-0 UDP datagram after rekey to verify fail-closed KeyExpired.
        let _ = send_udp.send_to(&symbol_packets[0].to_bytes(), udp_addr);
        let rest = &symbol_packets[2..];
        let indices: Vec<usize> = if reorder_udp {
            (0..rest.len()).rev().collect()
        } else {
            (0..rest.len()).collect()
        };
        for i in indices {
            let _ = send_udp.send_to(&rest[i].to_bytes(), udp_addr);
            if inject_duplicate_udp && i == 1 {
                let _ = send_udp.send_to(&rest[i].to_bytes(), udp_addr);
            }
        }
    } else {
        let mut order: Vec<usize> = (0..symbol_packets.len()).collect();
        if reorder_udp {
            order.reverse();
        }
        for i in order {
            let _ = send_udp.send_to(&symbol_packets[i].to_bytes(), udp_addr);
            if inject_duplicate_udp && i == 0 {
                let _ = send_udp.send_to(&symbol_packets[i].to_bytes(), udp_addr);
            }
        }
    }

    // Send encrypted ObjectComplete on TCP control and verify encrypted receipt.
    let complete_pkt = sender.seal(
        TransportChannel::TcpControl,
        ProtectedPayloadKind::ControlComplete,
        b"done",
    )?;
    write_tcp_protected_packet(&mut tcp_client, &complete_pkt)?;
    let receipt_wire = read_tcp_protected_packet(&mut tcp_client, 8192)?;
    let receipt_pt = sender.open(TransportChannel::TcpControl, &receipt_wire)?;
    let client_receipt = ProtectedTransferReceipt::from_bytes(&receipt_pt)?;
    sender.shutdown();
    assert!(sender.is_closed());
    assert!(matches!(
        sender.seal(
            TransportChannel::TcpControl,
            ProtectedPayloadKind::ControlCustom,
            b"after-shutdown"
        ),
        Err(TransportCryptoError::SessionClosed)
    ));

    let (published, server_receipt, dup_rejects, rekey_count) = server_thread
        .join()
        .map_err(|_| TransportCryptoError::Io("receiver thread panicked".to_owned()))??;
    assert_eq!(client_receipt, server_receipt);
    Ok((published, client_receipt, dup_rejects, rekey_count))
}

#[test]
fn ucr34_dual_transport_aead_rejects_downgrade_corruption_replay_and_cross_session_substitution() {
    let policy = TransportProtectionPolicy::default();
    let root_a = SessionRootKey::new([0x41u8; 32]).expect("key A");
    let root_b = SessionRootKey::new([0x42u8; 32]).expect("key B");

    // Verify keys are redacted in Debug output.
    assert_eq!(format!("{root_a:?}"), "SessionRootKey(<redacted>)");

    // 1. Deny unprotected downgrade (plaintext / None / suite mismatch / bad wire magic).
    assert!(matches!(
        JointTransportSession::establish(
            SessionRole::Initiator,
            [1u8; 16],
            "tx-downgrade",
            ATP_JOINT_CRYPTO_VERSION_V1,
            None,
            policy.clone(),
            &root_a,
        ),
        Err(TransportCryptoError::UnprotectedDowngradeDenied(_))
    ));
    assert!(matches!(
        JointTransportSession::establish(
            SessionRole::Initiator,
            [1u8; 16],
            "tx-suite-mismatch",
            ATP_JOINT_CRYPTO_VERSION_V1,
            Some(TransportCipherSuite::Aes256Gcm),
            policy.clone(),
            &root_a,
        ),
        Err(TransportCryptoError::UnprotectedDowngradeDenied(_))
    ));
    assert!(matches!(
        ProtectedWirePacket::from_bytes(
            b"PLAINTEXT_UNPROTECTED_FRAME_0000000000000000000000000000000000000000"
        ),
        Err(TransportCryptoError::UnprotectedDowngradeDenied(_))
    ));

    // 2. Establish two sessions (A and B) over both ChaCha20Poly1305 and Aes256Gcm.
    let mut tx_a = JointTransportSession::establish(
        SessionRole::Initiator,
        [0xAAu8; 16],
        "transfer-alpha",
        ATP_JOINT_CRYPTO_VERSION_V1,
        Some(TransportCipherSuite::ChaCha20Poly1305),
        policy.clone(),
        &root_a,
    )
    .expect("tx A");
    let mut rx_a = JointTransportSession::establish(
        SessionRole::Responder,
        [0xAAu8; 16],
        "transfer-alpha",
        ATP_JOINT_CRYPTO_VERSION_V1,
        Some(TransportCipherSuite::ChaCha20Poly1305),
        policy.clone(),
        &root_a,
    )
    .expect("rx A");
    let mut tx_b = JointTransportSession::establish(
        SessionRole::Initiator,
        [0xBBu8; 16],
        "transfer-beta",
        ATP_JOINT_CRYPTO_VERSION_V1,
        Some(TransportCipherSuite::ChaCha20Poly1305),
        policy.clone(),
        &root_b,
    )
    .expect("tx B");
    // Session C shares the SAME root key AND session_id as A, but different transfer_id!
    let mut tx_same_key_diff_transfer = JointTransportSession::establish(
        SessionRole::Initiator,
        [0xAAu8; 16],
        "transfer-different",
        ATP_JOINT_CRYPTO_VERSION_V1,
        Some(TransportCipherSuite::ChaCha20Poly1305),
        policy,
        &root_a,
    )
    .expect("tx C");

    let ctrl_a = tx_a
        .seal(
            TransportChannel::TcpControl,
            ProtectedPayloadKind::ControlCustom,
            b"secret-control-metadata",
        )
        .expect("seal ctrl A");
    let sym_a = tx_a
        .seal(
            TransportChannel::UdpSymbols,
            ProtectedPayloadKind::DataSymbol,
            &encode_symbol_chunk(0, b"secret-symbol-payload"),
        )
        .expect("seal sym A");
    let sym_b = tx_b
        .seal(
            TransportChannel::UdpSymbols,
            ProtectedPayloadKind::DataSymbol,
            &encode_symbol_chunk(0, b"other-session-symbol"),
        )
        .expect("seal sym B");
    let sym_diff_tx = tx_same_key_diff_transfer
        .seal(
            TransportChannel::UdpSymbols,
            ProtectedPayloadKind::DataSymbol,
            &encode_symbol_chunk(0, b"other-transfer-symbol"),
        )
        .expect("seal sym C");

    // 2a. Reject ciphertext corruption and tag corruption BEFORE releasing plaintext.
    let mut corrupt_ct = sym_a.clone();
    corrupt_ct.ciphertext[0] ^= 0x01;
    assert_eq!(
        rx_a.open(TransportChannel::UdpSymbols, &corrupt_ct),
        Err(TransportCryptoError::AuthenticationFailed)
    );
    let mut corrupt_tag = ctrl_a.clone();
    corrupt_tag.auth_tag[15] ^= 0x80;
    assert_eq!(
        rx_a.open(TransportChannel::TcpControl, &corrupt_tag),
        Err(TransportCryptoError::AuthenticationFailed)
    );

    // 2b. Reject cross-channel substitution (TCP control packet fed to UDP symbols & vice versa).
    assert!(matches!(
        rx_a.open(TransportChannel::UdpSymbols, &ctrl_a),
        Err(TransportCryptoError::ChannelDirectionMismatch(_))
    ));
    assert!(matches!(
        rx_a.open(TransportChannel::TcpControl, &sym_a),
        Err(TransportCryptoError::ChannelDirectionMismatch(_))
    ));
    // Reject reflection (initiator packet fed back to initiator).
    assert!(matches!(
        tx_a.open(TransportChannel::TcpControl, &ctrl_a),
        Err(TransportCryptoError::ChannelDirectionMismatch(_))
    ));

    // 2c. Reject cross-session AND cross-transfer symbol substitution.
    assert!(matches!(
        rx_a.open(TransportChannel::UdpSymbols, &sym_b),
        Err(TransportCryptoError::SessionBindingMismatch(_))
    ));
    // Same root key & session_id, different transfer_id -> AEAD authentication fails!
    assert_eq!(
        rx_a.open(TransportChannel::UdpSymbols, &sym_diff_tx),
        Err(TransportCryptoError::AuthenticationFailed)
    );

    // 2d. Valid packets still succeed (corrupted attempts did NOT poison replay state!).
    assert_eq!(
        rx_a.open(TransportChannel::TcpControl, &ctrl_a)
            .expect("open ctrl A"),
        b"secret-control-metadata"
    );
    assert_eq!(
        rx_a.open(TransportChannel::UdpSymbols, &sym_a)
            .expect("open sym A"),
        encode_symbol_chunk(0, b"secret-symbol-payload")
    );

    // 2e. Replay of BOTH TCP control and UDP symbol packets MUST be rejected.
    assert_eq!(
        rx_a.open(TransportChannel::TcpControl, &ctrl_a),
        Err(TransportCryptoError::ReplayDetected {
            channel: TransportChannel::TcpControl,
            sequence: 0,
        })
    );
    assert_eq!(
        rx_a.open(TransportChannel::UdpSymbols, &sym_a),
        Err(TransportCryptoError::ReplayDetected {
            channel: TransportChannel::UdpSymbols,
            sequence: 0,
        })
    );

    // 2f. Verify live dual-transport loopback with AES-256-GCM too.
    let payload = synthetic_payload(0x5A, 1024);
    let (published, receipt, _, _) = run_loopback_transfer(
        TransportCipherSuite::Aes256Gcm,
        [0x77u8; 16],
        "aes256gcm-loopback",
        [0x99u8; 32],
        &payload,
        false,
        false,
        false,
    )
    .expect("AES-256-GCM dual-transport loopback");
    assert_eq!(published, payload);
    assert_eq!(receipt.verified_bytes, 1024);
}

#[test]
fn ucr34_two_simultaneous_sessions_reordering_duplicates_expired_key_rekey_reconnect_and_no_leak() {
    let payload_1 = synthetic_payload(0x11, 1024);
    let payload_2 = synthetic_payload(0x22, 1024);

    // Run TWO simultaneous dual-transport sessions concurrently in parallel threads
    // with UDP reordering, duplicate packets, key expiry at 2 records, and live rekey!
    let p1 = payload_1.clone();
    let t1 = thread::spawn(move || {
        run_loopback_transfer(
            TransportCipherSuite::ChaCha20Poly1305,
            [0x11u8; 16],
            "simultaneous-session-1",
            [0x31u8; 32],
            &p1,
            true,
            true,
            true,
        )
    });
    let p2 = payload_2.clone();
    let t2 = thread::spawn(move || {
        run_loopback_transfer(
            TransportCipherSuite::Aes256Gcm,
            [0x22u8; 16],
            "simultaneous-session-2",
            [0x32u8; 32],
            &p2,
            true,
            true,
            true,
        )
    });

    let (pub1, rec1, dup1, rekey1) = t1.join().expect("thread 1").expect("session 1");
    let (pub2, rec2, dup2, rekey2) = t2.join().expect("thread 2").expect("session 2");
    assert_eq!(pub1, payload_1);
    assert_eq!(pub2, payload_2);
    assert_eq!(rec1.verified_bytes, 1024);
    assert_eq!(rec2.verified_bytes, 1024);
    assert!(
        dup1 >= 2 && dup2 >= 2,
        "must exercise duplicate UDP rejections"
    );
    assert_eq!(rekey1, 1);
    assert_eq!(rekey2, 1);

    // Verify expired key rejection + failed authentication publishes NO data or receipt.
    let policy = TransportProtectionPolicy {
        required_suite: TransportCipherSuite::ChaCha20Poly1305,
        max_records_per_epoch: 1,
        ..TransportProtectionPolicy::default()
    };
    let root = SessionRootKey::new([0x55u8; 32]).expect("key");
    let mut tx = JointTransportSession::establish(
        SessionRole::Initiator,
        [0x55u8; 16],
        "expired-key-check",
        ATP_JOINT_CRYPTO_VERSION_V1,
        Some(TransportCipherSuite::ChaCha20Poly1305),
        policy.clone(),
        &root,
    )
    .expect("tx");
    let rx_sess = JointTransportSession::establish(
        SessionRole::Responder,
        [0x55u8; 16],
        "expired-key-check",
        ATP_JOINT_CRYPTO_VERSION_V1,
        Some(TransportCipherSuite::ChaCha20Poly1305),
        policy.clone(),
        &root,
    )
    .expect("rx");
    let mut receiver = ProtectedDualTransportReceiver::new(rx_sess);

    let sym0 = tx
        .seal(
            TransportChannel::UdpSymbols,
            ProtectedPayloadKind::DataSymbol,
            &encode_symbol_chunk(0, b"epoch-0-chunk"),
        )
        .expect("epoch 0 symbol 0");
    // Second symbol on epoch 0 MUST fail closed with KeyExpired!
    assert_eq!(
        tx.seal(
            TransportChannel::UdpSymbols,
            ProtectedPayloadKind::DataSymbol,
            &encode_symbol_chunk(1, b"epoch-0-overflow"),
        ),
        Err(TransportCryptoError::KeyExpired { epoch: 0 })
    );

    // Rekey both peers expiring epoch 0 -> epoch 0 packet MUST be rejected and
    // receiver MUST publish no data and no success receipt!
    let next_epoch = tx.rekey(true).expect("tx rekey");
    assert_eq!(next_epoch, 1);
    receiver.session_mut().rekey(true).expect("rx rekey");
    assert_eq!(
        receiver.ingest_symbol_packet(&sym0, true),
        Err(TransportCryptoError::KeyExpired { epoch: 0 })
    );
    assert!(receiver.published_payload().is_none());
    assert!(receiver.finalize_and_seal_receipt().is_err());
    assert!(receiver.published_payload().is_none());

    // Reconnect: establish a brand-new authenticated session with fresh session_id
    // and verify full end-to-end transfer succeeds cleanly.
    let reconnect_payload = synthetic_payload(0x88, 768);
    let (reconn_pub, reconn_rec, _, _) = run_loopback_transfer(
        TransportCipherSuite::ChaCha20Poly1305,
        [0x88u8; 16],
        "reconnected-session",
        [0x89u8; 32],
        &reconnect_payload,
        true,
        false,
        false,
    )
    .expect("reconnected session must succeed");
    assert_eq!(reconn_pub, reconnect_payload);
    assert_eq!(reconn_rec.verified_bytes, 768);
}
