//! Real TCP/UDP regressions for the additive authenticated RQ control surface.

use super::*;
use asupersync::bytes::BytesMut;
use asupersync::codec::Decoder;
use asupersync::net::atp::protocol::codec::AtpFrameCodec;
use asupersync::net::atp::protocol::frames::{Frame, FrameType};
use asupersync::net::atp::protocol::varint::VarInt;
use asupersync::net::atp::transport_rq::send_path_with_authenticated_control;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CONTROL_AUTH_EXTENSION: u16 = 0x5251;

fn strict_config(drop_one_in: u32) -> RqConfig {
    RqConfig {
        enable_delta: true,
        symbol_size: 256,
        max_block_size: 4 * 1024,
        udp_fanout: 1,
        repair_overhead: 1.0,
        round0_loss_target: 0.0,
        source_retransmit_rounds: 8,
        debug_drop_one_in: drop_one_in,
        delta_control_timeout: Duration::from_secs(5),
        accept_timeout: Duration::from_secs(5),
        ..auth_test_config()
    }
}

fn strict_sender(
    addr: SocketAddr,
    source: PathBuf,
    config: RqConfig,
) -> Result<SendReport, RqError> {
    let runtime = RuntimeBuilder::multi_thread()
        .worker_threads(2)
        .enable_platform_reactor(true)
        .build()
        .expect("strict sender runtime");
    runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("strict sender context");
        asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(20),
            send_path_with_authenticated_control(&cx, addr, &source, config, "sender"),
        )
        .await
        .expect("strict sender finishes within its test deadline")
    }))
}

fn fixture(label: &str) -> (TestDir, PathBuf, PathBuf, Vec<u8>, Vec<u8>) {
    let root = unique_tmp(label);
    let source_dir = root.join("source");
    let destination = root.join("destination");
    std::fs::create_dir_all(&source_dir).unwrap();
    std::fs::create_dir_all(&destination).unwrap();
    let payload: Vec<u8> = (0..16_519u32)
        .map(|i| i.wrapping_mul(1_664_525).rotate_left(3) as u8)
        .collect();
    let original = vec![0xA5; payload.len()];
    let source = source_dir.join("payload.bin");
    std::fs::write(&source, &payload).unwrap();
    std::fs::write(destination.join("payload.bin"), &original).unwrap();
    (root, source, destination, payload, original)
}

#[derive(Clone)]
enum RelayAction {
    Pass,
    OmitDirectoryReuse,
    /// Changes the first sequenced frame of a type.
    Tamper(FrameType),
    /// Changes one character after a field name, in the first frame of a type.
    Alter(FrameType, &'static str),
    Capture(FrameType, Arc<Mutex<Option<Frame>>>),
    Replay(FrameType, Frame),
    /// Binds the UDP port that the receiver names, at the address of the relay.
    TakeSymbols(mpsc::Sender<std::net::UdpSocket>),
}

impl RelayAction {
    fn target(&self) -> Option<FrameType> {
        match self {
            Self::Pass | Self::OmitDirectoryReuse => None,
            Self::Tamper(kind)
            | Self::Alter(kind, _)
            | Self::Capture(kind, _)
            | Self::Replay(kind, _) => Some(*kind),
            Self::TakeSymbols(_) => Some(FrameType::ObjectRequest),
        }
    }
}

/// Every other byte stays as it was, so that only the signature can notice.
fn alter_value(payload: &mut [u8], field: &str) {
    let start = payload
        .windows(field.len())
        .position(|window| window == field.as_bytes())
        .expect("the frame has the field");
    let value = &mut payload[start + field.len()];
    *value = if *value == b'1' { b'2' } else { b'1' };
}

/// A real on-path relay changes a frame after its peer signed it. It retains
/// canonical codec framing so failures must come from authentication.
fn relay_direction(
    mut from: std::net::TcpStream,
    mut to: std::net::TcpStream,
    action: RelayAction,
    handled: &AtomicBool,
) {
    let mut codec = AtpFrameCodec::new();
    let mut buffered = BytesMut::new();
    let mut input = [0u8; 4096];
    let result = (|| -> std::io::Result<()> {
        loop {
            while let Some(mut frame) =
                codec.decode(&mut buffered).map_err(std::io::Error::other)?
            {
                if matches!(action, RelayAction::OmitDirectoryReuse)
                    && frame.frame_type() == FrameType::ObjectManifest
                    && frame.header.extensions.remove(&0x5257).is_some()
                {
                    handled.store(true, Ordering::SeqCst);
                }
                if action.target() == Some(frame.frame_type())
                    && (!matches!(action, RelayAction::Tamper(_))
                        || frame
                            .header
                            .extensions
                            .contains_key(&CONTROL_AUTH_EXTENSION))
                    && !handled.swap(true, Ordering::SeqCst)
                {
                    match &action {
                        RelayAction::Pass | RelayAction::OmitDirectoryReuse => {}
                        RelayAction::Alter(_, field) => alter_value(&mut frame.payload, field),
                        RelayAction::Capture(_, slot) => {
                            *slot.lock().unwrap() = Some(frame.clone());
                        }
                        RelayAction::Replay(_, captured) => frame = captured.clone(),
                        RelayAction::TakeSymbols(sockets) => {
                            let body: serde_json::Value =
                                serde_json::from_slice(frame.payload()).unwrap();
                            let port = body["udp_port"].as_u64().expect("a UDP port");
                            let port = u16::try_from(port).unwrap();
                            // The sender sends its symbols to the host that it connected to.
                            let ip = to.local_addr().unwrap().ip();
                            let socket = std::net::UdpSocket::bind((ip, port)).unwrap();
                            sockets.send(socket).unwrap();
                        }
                        RelayAction::Tamper(kind) => {
                            let mut body: serde_json::Value =
                                serde_json::from_slice(frame.payload()).unwrap();
                            match kind {
                                FrameType::ObjectRequest => {
                                    body["round_loss_fraction"] = serde_json::json!(0.99);
                                }
                                FrameType::Proof => {
                                    body["committed"] = serde_json::json!(false);
                                }
                                FrameType::ObjectComplete => {
                                    body["round_symbols_sent"] = serde_json::json!(
                                        body["round_symbols_sent"].as_u64().unwrap_or(0) + 1
                                    );
                                }
                                _ => unreachable!(),
                            }
                            frame.payload = serde_json::to_vec(&body).unwrap();
                            frame.header.payload_length =
                                VarInt::new(frame.payload.len() as u64).unwrap();
                        }
                    }
                }
                to.write_all(&frame.to_wire_bytes().map_err(std::io::Error::other)?)?;
            }
            let read = from.read(&mut input)?;
            if read == 0 {
                return Ok(());
            }
            buffered.extend_from_slice(&input[..read]);
        }
    })();
    // A terminal peer/error closes both relay halves so the other endpoint
    // cannot stay parked after the attack or test deadline.
    let _ = result;
    let _ = from.shutdown(std::net::Shutdown::Both);
    let _ = to.shutdown(std::net::Shutdown::Both);
}

fn proxy(
    receiver: SocketAddr,
    action: RelayAction,
) -> (SocketAddr, thread::JoinHandle<()>, Arc<AtomicBool>) {
    proxy_at("127.0.0.1", receiver, action)
}

fn proxy_at(
    host: &str,
    receiver: SocketAddr,
    action: RelayAction,
) -> (SocketAddr, thread::JoinHandle<()>, Arc<AtomicBool>) {
    let listener = std::net::TcpListener::bind((host, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let handled = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&handled);
    let handle = thread::spawn(move || {
        let (client, _) = listener.accept().unwrap();
        let server = std::net::TcpStream::connect(receiver).unwrap();
        for stream in [&client, &server] {
            stream
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            stream.set_nodelay(true).unwrap();
        }
        let client_read = client.try_clone().unwrap();
        let server_write = server.try_clone().unwrap();
        let action_out = action.clone();
        let observed_out = Arc::clone(&observed);
        let outbound = thread::spawn(move || {
            relay_direction(client_read, server_write, action_out, &observed_out);
        });
        relay_direction(server, client, action, &observed);
        outbound.join().unwrap();
    });
    (addr, handle, handled)
}

/// Relays UDP symbols to the receiver until the relay of the control stream ends, and returns how
/// many there were. `change` gives what goes on in place of each.
fn relay_symbols(
    sockets: mpsc::Receiver<std::net::UdpSocket>,
    receiver: std::net::IpAddr,
    mut change: impl FnMut(Vec<u8>) -> Vec<u8> + Send + 'static,
) -> thread::JoinHandle<usize> {
    use std::io::ErrorKind;

    thread::spawn(move || {
        let socket = sockets.recv().expect("the receiver names a UDP port");
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let receiver = SocketAddr::new(receiver, socket.local_addr().unwrap().port());
        let mut buffer = [0u8; 2048];
        let mut relayed = 0;
        loop {
            match socket.recv(&mut buffer) {
                Ok(length) => {
                    let symbol = change(buffer[..length].to_vec());
                    socket.send_to(&symbol, receiver).unwrap();
                    relayed += 1;
                }
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    if matches!(sockets.try_recv(), Err(mpsc::TryRecvError::Disconnected)) {
                        return relayed;
                    }
                }
                Err(error) => panic!("receive a symbol: {error}"),
            }
        }
    })
}

/// One transfer through a relay that sits in the path of the control stream and of the symbols.
fn transfer_through_symbol_relay(
    source: &Path,
    destination: &Path,
    strict: bool,
    change: impl FnMut(Vec<u8>) -> Vec<u8> + Send + 'static,
) -> (Result<SendReport, RqError>, Result<ReceiveReport, RqError>) {
    let config = RqConfig {
        // Without the option, a link without loss would carry the file in the control stream.
        round0_loss_target: 0.02,
        max_feedback_rounds: 4,
        // The symbols take a detour through the thread of the relay.
        round_tail_drain: Duration::from_millis(200),
        ..strict_config(0)
    };
    let (receiver_addr, receiver) = spawn_receiver_with_options(
        destination.to_path_buf(),
        config.clone(),
        RqReceiveOptions::new().with_authenticated_control(strict),
    );
    let (socket_tx, sockets) = mpsc::channel();
    let symbols = relay_symbols(sockets, receiver_addr.ip(), change);
    let (addr, relay, _) = proxy_at(
        "127.0.0.2",
        receiver_addr,
        RelayAction::TakeSymbols(socket_tx),
    );
    let sent = run_sender_with_options(
        addr,
        source.to_path_buf(),
        config,
        RqSendOptions::new().with_authenticated_control(strict),
    );
    let received = receiver.join().unwrap();
    relay.join().unwrap();
    assert!(symbols.join().unwrap() > 0, "the relay had the symbols");
    (sent, received)
}

fn strict_receiver(
    destination: PathBuf,
    config: RqConfig,
) -> (
    SocketAddr,
    thread::JoinHandle<Result<ReceiveReport, RqError>>,
) {
    spawn_receiver_with_options(
        destination,
        config,
        RqReceiveOptions::new().with_authenticated_control(true),
    )
}

#[test]
fn strict_full_object_roundtrips_with_loss_and_existing_legacy_mode_still_works() {
    for drop_one_in in [0, 3] {
        let (_root, source, destination, payload, _) = fixture("strict_roundtrip");
        let (receiver_addr, receiver) = strict_receiver(destination.clone(), strict_config(0));
        let (addr, relay, _) = proxy(receiver_addr, RelayAction::Pass);
        let send = strict_sender(addr, source, strict_config(drop_one_in)).unwrap();
        let received = receiver.join().unwrap().unwrap();
        relay.join().unwrap();
        assert!(send.receipt.committed && send.receipt.sha_ok && send.receipt.merkle_ok);
        assert!(received.committed);
        assert!(send.symbols_sent > 0 && received.symbols_accepted > 0);
        if drop_one_in > 0 {
            assert!(send.feedback_rounds > 0, "a repair round really occurred");
        }
        assert_eq!(
            std::fs::read(destination.join("payload.bin")).unwrap(),
            payload
        );
    }

    let (_root, source, destination, payload, _) = fixture("legacy_roundtrip");
    let (addr, receiver) = spawn_receiver(destination.clone(), strict_config(0));
    let send = run_sender(addr, source, strict_config(0)).unwrap();
    assert!(receiver.join().unwrap().unwrap().committed);
    assert!(send.receipt.committed);
    assert_eq!(
        std::fs::read(destination.join("payload.bin")).unwrap(),
        payload
    );
}

#[test]
fn authenticated_tree_requires_capability_and_transfers_packed_members() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("tree");
    let destination = temp.path().join("received");
    std::fs::create_dir_all(source.join("nested/empty")).unwrap();
    std::fs::create_dir(&destination).unwrap();
    let first = vec![0x51; 8192];
    let second = vec![0x1c; 5123];
    std::fs::write(source.join("first"), &first).unwrap();
    std::fs::write(source.join("nested/second"), &second).unwrap();

    let (addr, legacy) = spawn_receiver(destination.clone(), strict_config(0));
    assert!(matches!(
        strict_sender(addr, source.clone(), strict_config(0)),
        Err(RqError::Authentication(_))
    ));
    assert!(legacy.join().unwrap().is_err());
    assert!(!destination.join("tree").exists());

    let (addr, receiver) = strict_receiver(destination.clone(), strict_config(0));
    let sent = strict_sender(addr, source, strict_config(0)).unwrap();
    let received = receiver.join().unwrap().unwrap();
    assert!(
        received.committed
            && sent.receipt.committed
            && sent.receipt.sha_ok
            && sent.receipt.merkle_ok
    );
    assert_eq!(sent.transfer_id, received.transfer_id);
    assert_eq!(sent.files, 2);
    assert_eq!(received.files, 2);
    assert!(sent.symbols_sent > 0 && received.symbols_accepted > 0);
    assert_eq!(received.bytes_received, (first.len() + second.len()) as u64);
    let tree = destination.join("tree");
    assert_eq!(std::fs::read(tree.join("first")).unwrap(), first);
    assert_eq!(std::fs::read(tree.join("nested/second")).unwrap(), second);
    assert!(tree.join("nested/empty").is_dir());
}

#[test]
fn authenticated_directory_reuse_rechecks_contents_and_negotiates_with_older_peers() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let dest = dir.path().join("inbox");
    std::fs::create_dir_all(source.join("nested/empty")).unwrap();
    std::fs::create_dir(&dest).unwrap();
    let bytes = vec![0x42; 16385];
    std::fs::write(source.join("one"), &bytes).unwrap();
    std::fs::write(source.join("nested/two"), b"second").unwrap();
    let transfer = || {
        let (addr, rx) = strict_receiver(dest.clone(), strict_config(0));
        let send = strict_sender(addr, source.clone(), strict_config(0)).unwrap();
        let received = rx.join().unwrap().unwrap();
        assert!(send.receipt.committed && send.receipt.sha_ok && send.receipt.merkle_ok);
        assert_eq!(received.transfer_id, send.transfer_id);
        assert_eq!(received.files, 2);
        assert_eq!(send.files, 2);
        assert_eq!(send.bytes_sent, received.bytes_received);
        (send, received)
    };
    assert!(transfer().0.symbols_sent > 0);
    let file = dest.join("source/one");
    // The link is outside the transfer root; its inode survives a genuine no-op.
    #[cfg(unix)]
    std::fs::hard_link(&file, dir.path().join("retained-link")).unwrap();
    let (repeat, rx) = transfer();
    assert_eq!(
        (repeat.bytes_sent, repeat.symbols_sent, rx.symbols_accepted),
        (0, 0, 0)
    );
    assert!(repeat.receipt.committed_paths.is_empty());
    assert!(rx.committed_paths.contains(&file));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            file.metadata().unwrap().ino(),
            dir.path().join("retained-link").metadata().unwrap().ino()
        );
    }
    // Old full-manifest senders omit the optional extension and must still
    // complete. Their strict full-object request is authenticated as before.
    let (receiver_addr, rx) = strict_receiver(dest.clone(), strict_config(0));
    let (addr, relay, omitted) = proxy(receiver_addr, RelayAction::OmitDirectoryReuse);
    let full = strict_sender(addr, source.clone(), strict_config(0)).unwrap();
    assert!(rx.join().unwrap().unwrap().committed);
    relay.join().unwrap();
    assert!(omitted.load(Ordering::SeqCst));
    assert!(full.symbols_sent > 0);
    std::fs::write(&file, vec![0x24; bytes.len()]).unwrap();
    assert!(transfer().0.symbols_sent > 0);
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    assert!(dest.join("source/nested/empty").is_dir());
}

#[test]
fn strict_control_refuses_legacy_selection_and_preserves_signed_noop() {
    let (_root, source, destination, payload, original) = fixture("strict_legacy_refusal");
    let (addr, receiver) = spawn_receiver(destination.clone(), strict_config(0));
    assert!(matches!(
        strict_sender(addr, source.clone(), strict_config(0)),
        Err(RqError::Authentication(_))
    ));
    assert!(receiver.join().unwrap().is_err());
    assert_eq!(
        std::fs::read(destination.join("payload.bin")).unwrap(),
        original
    );

    std::fs::write(destination.join("payload.bin"), &payload).unwrap();
    let (addr, receiver) = strict_receiver(destination.clone(), strict_config(0));
    let send = strict_sender(addr, source, strict_config(0)).unwrap();
    assert!(receiver.join().unwrap().unwrap().committed);
    assert_eq!(send.bytes_sent, 0);
    assert_eq!(send.symbols_sent, 0);
    assert!(send.receipt.committed_paths.is_empty());
    assert_eq!(
        std::fs::read(destination.join("payload.bin")).unwrap(),
        payload
    );
}

#[test]
fn strict_control_rejects_real_mitm_round_feedback_and_proof_tampering() {
    for target in [
        FrameType::ObjectComplete,
        FrameType::ObjectRequest,
        FrameType::Proof,
    ] {
        let (_root, source, destination, payload, original) = fixture("strict_mitm");
        let (receiver_addr, receiver) = strict_receiver(destination.clone(), strict_config(0));
        let (addr, relay, attacked) = proxy(receiver_addr, RelayAction::Tamper(target));
        let send = strict_sender(addr, source, strict_config(3));
        let received = receiver.join().unwrap();
        relay.join().unwrap();
        assert!(attacked.load(Ordering::SeqCst), "target frame was reached");
        match target {
            FrameType::ObjectComplete => {
                assert!(matches!(received, Err(RqError::Authentication(_))));
                assert!(send.is_err());
                assert_eq!(
                    std::fs::read(destination.join("payload.bin")).unwrap(),
                    original
                );
            }
            FrameType::ObjectRequest => {
                assert!(matches!(send, Err(RqError::Authentication(_))));
                assert!(received.is_err());
                assert_eq!(
                    std::fs::read(destination.join("payload.bin")).unwrap(),
                    original
                );
            }
            FrameType::Proof => {
                assert!(matches!(send, Err(RqError::Authentication(_))));
                // The peer committed before its genuine proof was tampered.
                assert!(received.unwrap().committed);
                assert_eq!(
                    std::fs::read(destination.join("payload.bin")).unwrap(),
                    payload
                );
            }
            _ => unreachable!(),
        }
    }
}

/// The frames before the first symbol say who speaks, what is sent and to which UDP port. Each has
/// a signature of its own, and no sequence number yet.
#[test]
fn strict_control_rejects_a_changed_handshake_manifest_or_request() {
    for directory in [false, true] {
        for (target, field) in [
            (FrameType::Handshake, r#""peer_id":""#),
            (FrameType::HandshakeAck, r#""peer_id":""#),
            (FrameType::ObjectManifest, r#""sha256_hex":""#),
            (FrameType::ObjectRequest, r#""udp_port":"#),
        ] {
            let (_root, mut source, destination, _, original) = fixture("strict_first_frames");
            if directory {
                assert!(source.pop());
            }
            let (receiver_addr, receiver) = strict_receiver(destination.clone(), strict_config(0));
            let (addr, relay, altered) = proxy(receiver_addr, RelayAction::Alter(target, field));
            let sent = strict_sender(addr, source, strict_config(0));
            let received = receiver.join().unwrap();
            relay.join().unwrap();
            assert!(altered.load(Ordering::SeqCst), "{target:?} was reached");
            let context = format!("{target:?}, directory {directory}: {sent:?}, {received:?}");
            // The reader of the frame refuses it, and the other side fails with it.
            let (refusal, other_failed) = match target {
                FrameType::Handshake | FrameType::ObjectManifest => (received.err(), sent.is_err()),
                _ => (sent.err(), received.is_err()),
            };
            assert!(
                matches!(
                    refusal,
                    Some(RqError::Authentication(_) | RqError::HandshakeRejected(_))
                ),
                "{context}"
            );
            assert!(other_failed, "{context}");
            assert!(!destination.join("source").exists(), "{context}");
            assert_eq!(
                std::fs::read(destination.join("payload.bin")).unwrap(),
                original,
                "{context}"
            );
        }
    }
}

/// Sends a file twice and puts a frame of the first session in the place of the one in the second.
fn replay_into_a_fresh_session(
    target: FrameType,
) -> (Result<SendReport, RqError>, Result<ReceiveReport, RqError>) {
    let (_root, source, destination, payload, original) = fixture("strict_session_replay");
    let captured = Arc::new(Mutex::new(None));
    let (receiver_addr, receiver) = strict_receiver(destination.clone(), strict_config(0));
    let (addr, relay, observed) = proxy(
        receiver_addr,
        RelayAction::Capture(target, Arc::clone(&captured)),
    );
    strict_sender(addr, source.clone(), strict_config(0)).unwrap();
    assert!(receiver.join().unwrap().unwrap().committed);
    relay.join().unwrap();
    assert!(observed.load(Ordering::SeqCst));
    assert_eq!(
        std::fs::read(destination.join("payload.bin")).unwrap(),
        payload
    );
    let old_frame = captured
        .lock()
        .unwrap()
        .clone()
        .expect("genuine signed frame");

    // Force FullObject again with identical source/path/key. Fresh session
    // challenges must still make the first transfer's valid tag unusable.
    std::fs::write(destination.join("payload.bin"), &original).unwrap();
    let (receiver_addr, receiver) = strict_receiver(destination.clone(), strict_config(0));
    let (addr, relay, replayed) = proxy(receiver_addr, RelayAction::Replay(target, old_frame));
    let sent = strict_sender(addr, source, strict_config(0));
    let received = receiver.join().unwrap();
    relay.join().unwrap();
    assert!(replayed.load(Ordering::SeqCst));
    assert_eq!(
        std::fs::read(destination.join("payload.bin")).unwrap(),
        original
    );
    (sent, received)
}

#[test]
fn strict_control_rejects_a_genuine_completion_replayed_into_a_fresh_session() {
    let (sent, received) = replay_into_a_fresh_session(FrameType::ObjectComplete);
    assert!(sent.is_err());
    assert!(matches!(received, Err(RqError::Authentication(_))));
}

#[test]
fn strict_control_rejects_genuine_first_frames_replayed_into_a_fresh_session() {
    for target in [
        FrameType::Handshake,
        FrameType::HandshakeAck,
        FrameType::ObjectManifest,
        FrameType::ObjectRequest,
    ] {
        let (sent, received) = replay_into_a_fresh_session(target);
        let context = format!("{target:?}: {sent:?}, {received:?}");
        // A receiver cannot know that an offer is old. The sender sees it in the answer.
        let (refusal, other_failed) = match target {
            FrameType::ObjectManifest => (received.err(), sent.is_err()),
            _ => (sent.err(), received.is_err()),
        };
        assert!(
            matches!(
                (target, refusal),
                (
                    FrameType::Handshake | FrameType::HandshakeAck,
                    Some(RqError::Authentication(_))
                ) | (
                    FrameType::ObjectManifest,
                    Some(RqError::HandshakeRejected(_))
                ) | (FrameType::ObjectRequest, Some(RqError::Control(_)))
            ),
            "{context}"
        );
        assert!(other_failed, "{context}");
    }
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "the relay needs 127.0.0.2, which only Linux has without setup"
)]
fn strict_symbols_changed_on_the_way_are_dropped_and_sent_again() {
    const CHANGED: usize = 20;

    let (_root, source, destination, payload, _) = fixture("strict_changed_symbols");
    let mut seen = 0;
    let (sent, received) =
        transfer_through_symbol_relay(&source, &destination, true, move |mut symbol| {
            seen += 1;
            if seen <= CHANGED {
                *symbol.last_mut().expect("a symbol has bytes") ^= 1;
            }
            symbol
        });
    let sent = sent.expect("the sender repairs what the receiver dropped");
    assert!(sent.receipt.committed && received.unwrap().committed);
    assert!(sent.symbols_sent > CHANGED as u64);
    assert!(sent.feedback_rounds > 0, "the receiver asked again");
    assert_eq!(
        std::fs::read(destination.join("payload.bin")).unwrap(),
        payload
    );
}

/// Symbols of an earlier transfer of the same file are complete and correct. Without the option
/// they carry the same signature every time, so the relay can finish a later transfer with them.
/// That run also shows that the relay replaces every symbol.
#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "the relay needs 127.0.0.2, which only Linux has without setup"
)]
fn strict_symbols_of_an_earlier_session_do_not_finish_a_later_one() {
    for strict in [false, true] {
        let (_root, source, destination, payload, original) = fixture("strict_old_symbols");
        let target = destination.join("payload.bin");
        let kept = Arc::new(Mutex::new(Vec::new()));
        let keep = Arc::clone(&kept);
        let (sent, received) =
            transfer_through_symbol_relay(&source, &destination, strict, move |symbol| {
                keep.lock().unwrap().push(symbol.clone());
                symbol
            });
        assert!(sent.unwrap().receipt.committed && received.unwrap().committed);
        assert_eq!(std::fs::read(&target).unwrap(), payload);

        std::fs::write(&target, &original).unwrap();
        let old = kept.lock().unwrap().clone();
        let mut old = old.into_iter().cycle();
        let (sent, received) =
            transfer_through_symbol_relay(&source, &destination, strict, move |_| {
                old.next().expect("the first transfer had symbols")
            });
        let context = format!("strict {strict}: {sent:?}, {received:?}");
        if strict {
            assert!(
                matches!(received, Err(RqError::NoConvergence { .. })),
                "{context}"
            );
            assert!(
                !sent.is_ok_and(|report| report.receipt.committed),
                "{context}"
            );
            assert_eq!(std::fs::read(&target).unwrap(), original);
        } else {
            assert!(received.is_ok_and(|report| report.committed), "{context}");
            assert_eq!(std::fs::read(&target).unwrap(), payload);
        }
    }
}
