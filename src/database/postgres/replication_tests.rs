use super::super::parse_startup_message;
use super::super::pgoutput::{
    PgOutputEvent, PgOutputMessage, PgOutputProtocolVersion, PgTupleValue,
};
use super::*;
use crate::runtime::{Runtime, RuntimeBuilder};
use crate::types::{Budget, RegionId, TaskId};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::Waker;
use std::time::Instant;

fn runtime(workers: usize) -> Runtime {
    let builder = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread().worker_threads(workers)
    };
    builder
        .with_reactor(crate::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap()
}

/// The owned cancellation-Waker registrations on `cx`, by token.
///
/// `Runtime::block_on` registers its caller's cancellation wake on the root
/// it drives for exactly the length of the drive. Inside a drive, a stream
/// that leaks nothing therefore leaves that one entry, not an empty registry.
fn cancel_waker_tokens(cx: &Cx) -> Vec<u64> {
    let mut tokens: Vec<u64> = cx
        .inner
        .read()
        .cancel_waker_registrations
        .iter()
        .map(|registration| registration.token)
        .collect();
    tokens.sort_unstable();
    tokens
}

fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!(
        "postgres://replica@{}/application?sslmode=disable",
        listener.local_addr().unwrap()
    );
    (listener, url)
}

fn accept(listener: &TcpListener) -> TcpStream {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                return socket;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("native replication peer did not connect: {error}"),
        }
    }
}

fn frame(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![tag];
    frame.extend_from_slice(&(i32::try_from(data.len()).unwrap() + 4).to_be_bytes());
    frame.extend_from_slice(data);
    frame
}

fn receive(socket: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut header = [0u8; 5];
    socket.read_exact(&mut header).unwrap();
    let len = i32::from_be_bytes(header[1..].try_into().unwrap());
    assert!((4..=65_540).contains(&len));
    let mut data = vec![0; len as usize - 4];
    socket.read_exact(&mut data).unwrap();
    (header[0], data)
}

fn startup(socket: &mut TcpStream) {
    let mut length = [0; 4];
    socket.read_exact(&mut length).unwrap();
    let len = i32::from_be_bytes(length);
    assert!((8..4096).contains(&len));
    let mut bytes = length.to_vec();
    bytes.resize(len as usize, 0);
    socket.read_exact(&mut bytes[4..]).unwrap();
    let startup = parse_startup_message(&bytes).unwrap();
    assert_eq!(
        startup.parameters.get("replication").map(String::as_str),
        Some("database")
    );
    assert_eq!(
        startup.parameters.get("database").map(String::as_str),
        Some("application")
    );
    assert_eq!(
        startup.parameters.get("user").map(String::as_str),
        Some("replica")
    );
}

fn authenticate(socket: &mut TcpStream) {
    let mut bytes = frame(b'R', &0i32.to_be_bytes());
    let mut key = 1234i32.to_be_bytes().to_vec();
    key.extend_from_slice(&5678i32.to_be_bytes());
    bytes.extend(frame(b'K', &key));
    bytes.extend(frame(b'S', b"client_encoding\0UTF8\0"));
    bytes.extend(frame(b'Z', b"I"));
    socket.write_all(&bytes).unwrap();
}

fn start(socket: &mut TcpStream) {
    startup(socket);
    authenticate(socket);
    let (tag, data) = receive(socket);
    assert_eq!(tag, b'Q', "replication uses only simple query framing");
    assert_eq!(data, b"START_REPLICATION SLOT \"slot_1\" LOGICAL 0/10 (proto_version '1', publication_names '\"pub\"')\0");
    socket.write_all(&frame(b'W', &[0, 0, 0])).unwrap();
}

fn start_streaming(socket: &mut TcpStream) {
    startup(socket);
    authenticate(socket);
    let (tag, data) = receive(socket);
    assert_eq!(tag, b'Q');
    assert_eq!(data, b"START_REPLICATION SLOT \"slot_1\" LOGICAL 0/10 (proto_version '2', publication_names '\"pub\"', streaming 'on')\0");
    socket.write_all(&frame(b'W', &[0, 0, 0])).unwrap();
}

fn start_parallel_streaming(socket: &mut TcpStream) {
    startup(socket);
    authenticate(socket);
    let (tag, data) = receive(socket);
    assert_eq!(tag, b'Q');
    assert_eq!(data, b"START_REPLICATION SLOT \"slot_1\" LOGICAL 0/10 (proto_version '4', publication_names '\"pub\"', streaming 'parallel')\0");
    socket.write_all(&frame(b'W', &[0, 0, 0])).unwrap();
}

fn config() -> PgReplicationConfig {
    PgReplicationConfig::new("slot_1", ["pub"], PgLsn::new(0x10)).unwrap()
}

fn keepalive(wal_end: u64, requested: bool) -> Vec<u8> {
    let mut data = vec![b'k'];
    data.extend_from_slice(&wal_end.to_be_bytes());
    data.extend_from_slice(&(-5i64).to_be_bytes());
    data.push(u8::from(requested));
    frame(b'd', &data)
}

fn begin() -> Vec<u8> {
    let mut data = vec![b'B'];
    data.extend_from_slice(&0x30u64.to_be_bytes());
    data.extend_from_slice(&(-7i64).to_be_bytes());
    data.extend_from_slice(&42u32.to_be_bytes());
    data
}

fn wal(payload: &[u8]) -> Vec<u8> {
    let mut data = vec![b'w'];
    data.extend_from_slice(&0x10u64.to_be_bytes());
    data.extend_from_slice(&0x200u64.to_be_bytes());
    data.extend_from_slice(&(-5i64).to_be_bytes());
    data.extend_from_slice(payload);
    frame(b'd', &data)
}

fn assert_feedback(socket: &mut TcpStream, positions: [u64; 3]) {
    let (tag, data) = receive(socket);
    assert_eq!(tag, b'd');
    assert_eq!(data.len(), 34);
    assert_eq!(data[0], b'r');
    for (index, expected) in positions.into_iter().enumerate() {
        let begin = 1 + 8 * index;
        assert_eq!(
            u64::from_be_bytes(data[begin..begin + 8].try_into().unwrap()),
            expected
        );
    }
    assert_eq!(data[33], 0);
}

fn finish_peer(socket: &mut TcpStream) {
    assert_eq!(receive(socket), (b'c', Vec::new()));
    let mut end = frame(b'c', &[]);
    end.extend(frame(b'C', b"COPY 0\0"));
    end.extend(frame(b'C', b"START_REPLICATION\0"));
    end.extend(frame(b'Z', b"I"));
    socket.write_all(&end).unwrap();
    closed(socket);
}

fn closed(socket: &mut TcpStream) {
    let mut byte = [0];
    match socket.read(&mut byte) {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("replication socket remained live or emitted unexpected bytes: {other:?}"),
    }
}

fn ok<T: fmt::Debug>(outcome: Outcome<T, PgError>) -> T {
    match outcome {
        Outcome::Ok(value) => value,
        other => panic!("unexpected replication result: {other:?}"),
    }
}

#[test]
fn lsn_configuration_and_feedback_validate_without_sql_injection() {
    for (text, value) in [
        ("0/0", 0),
        ("1/0", 1u64 << 32),
        ("FFFFFFFF/FFFFFFFF", u64::MAX),
    ] {
        assert_eq!(text.parse::<PgLsn>().unwrap().as_u64(), value);
        assert_eq!(PgLsn::new(value).to_string(), text);
    }
    for invalid in [
        "",
        "/",
        "+1/0",
        "0/100000000",
        "0/0/0",
        " 0/1",
        "0/1\0",
        "G/0",
    ] {
        assert!(invalid.parse::<PgLsn>().is_err(), "{invalid:?}");
    }
    for invalid in ["", "UPPER", "slot;DROP", "slot\0name"] {
        assert!(PgReplicationConfig::new(invalid, ["pub"], PgLsn::new(0)).is_err());
    }
    let command = PgReplicationConfig::new("safe", ["pub,one", "a\"b's\\c"], PgLsn::new(0))
        .unwrap()
        .binary(true)
        .messages(true)
        .start_command()
        .unwrap();
    assert_eq!(
        command,
        "START_REPLICATION SLOT \"safe\" LOGICAL 0/0 (proto_version '1', publication_names '\"pub,one\",\"a\"\"b''s\\c\"', binary 'true', messages 'true')"
    );
    assert_eq!(
        config().pgoutput_decoder().protocol_version(),
        PgOutputProtocolVersion::V1
    );
    let streaming = config().streaming(true).binary(true).messages(true);
    assert_eq!(
        streaming.pgoutput_decoder().protocol_version(),
        PgOutputProtocolVersion::V2
    );
    assert_eq!(
        streaming.start_command().unwrap(),
        "START_REPLICATION SLOT \"slot_1\" LOGICAL 0/10 (proto_version '2', publication_names '\"pub\"', binary 'true', messages 'true', streaming 'on')"
    );
    assert_eq!(
        config()
            .streaming(true)
            .streaming(false)
            .start_command()
            .unwrap(),
        config().start_command().unwrap()
    );
    let two_phase = config().two_phase(true);
    assert_eq!(two_phase.pgoutput_decoder().protocol_version(), PgOutputProtocolVersion::V3);
    assert!(two_phase.start_command().unwrap().ends_with("two_phase 'on')"));
    let both = two_phase.streaming(true);
    assert!(both.start_command().unwrap().contains("proto_version '3'"));
    assert!(both.start_command().unwrap().ends_with("streaming 'on', two_phase 'on')"));
    assert_eq!(both.two_phase(false).start_command().unwrap(), config().streaming(true).start_command().unwrap());
    assert!(config().with_max_message_bytes(24).is_err());
    assert!(
        config()
            .with_max_message_bytes(MAX_BACKEND_MESSAGE_LEN as usize)
            .is_err()
    );
    assert!(PgReplicationFeedback::new(PgLsn::new(1), PgLsn::new(2), PgLsn::new(0)).is_err());
    assert!(PgReplicationFeedback::new(PgLsn::new(2), PgLsn::new(1), PgLsn::new(2)).is_err());
}

#[test]
fn parallel_replication_configuration_selects_exact_wire_mode_and_composes_with_two_phase() {
    let parallel = config().parallel_streaming(true);
    let decoder = parallel.pgoutput_decoder();
    assert_eq!(decoder.protocol_version(), PgOutputProtocolVersion::V4);
    assert!(decoder.is_parallel_streaming());
    assert_eq!(
        parallel.start_command().unwrap(),
        "START_REPLICATION SLOT \"slot_1\" LOGICAL 0/10 (proto_version '4', publication_names '\"pub\"', streaming 'parallel')"
    );

    let all = parallel.clone().two_phase(true).binary(true).messages(true);
    assert_eq!(
        all.start_command().unwrap(),
        "START_REPLICATION SLOT \"slot_1\" LOGICAL 0/10 (proto_version '4', publication_names '\"pub\"', binary 'true', messages 'true', streaming 'parallel', two_phase 'on')"
    );
    assert!(all.pgoutput_decoder().is_parallel_streaming());
    assert_eq!(
        config()
            .two_phase(true)
            .parallel_streaming(true)
            .two_phase(false)
            .start_command()
            .unwrap(),
        parallel.start_command().unwrap()
    );

    // The latest streaming selector wins; disabling parallel retains streaming.
    for ordinary in [
        parallel.clone().parallel_streaming(false),
        parallel.clone().streaming(true),
    ] {
        assert_eq!(
            ordinary.start_command().unwrap(),
            config().streaming(true).start_command().unwrap()
        );
        assert!(!ordinary.pgoutput_decoder().is_parallel_streaming());
    }
    for disabled in [
        config().parallel_streaming(false),
        parallel.clone().streaming(false),
    ] {
        assert_eq!(
            disabled.start_command().unwrap(),
            config().start_command().unwrap()
        );
        assert_eq!(
            disabled.pgoutput_decoder().protocol_version(),
            PgOutputProtocolVersion::V1
        );
        assert!(!disabled.pgoutput_decoder().is_parallel_streaming());
    }
    assert_eq!(
        parallel
            .clone()
            .two_phase(true)
            .parallel_streaming(false)
            .start_command()
            .unwrap(),
        config()
            .streaming(true)
            .two_phase(true)
            .start_command()
            .unwrap()
    );
    assert_eq!(
        parallel
            .two_phase(true)
            .streaming(false)
            .start_command()
            .unwrap(),
        config().two_phase(true).start_command().unwrap()
    );
}

#[test]
fn replication_envelopes_are_strict_and_retain_signed_timestamps() {
    let wal = wal(&begin());
    let data = wal[5..].to_vec();
    for length in 0..25 {
        assert!(parse_event(data[..length].to_vec()).is_err());
    }
    let event = parse_event(data).unwrap();
    assert!(matches!(&event, PgReplicationEvent::XLogData {
        wal_start, wal_end, server_time_micros: -5, ..
    } if *wal_start == PgLsn::new(0x10) && *wal_end == PgLsn::new(0x200)));
    assert!(matches!(
        event.pgoutput().unwrap(),
        Some(PgOutputMessage::Begin {
            xid: 42,
            commit_time_micros: -7,
            ..
        })
    ));
    let keepalive = keepalive(0x300, true);
    let data = &keepalive[5..];
    for length in 0..data.len() {
        assert!(parse_event(data[..length].to_vec()).is_err());
    }
    let event = parse_event(data.to_vec()).unwrap();
    assert!(matches!(
        event,
        PgReplicationEvent::PrimaryKeepAlive {
            reply_requested: true,
            server_time_micros: -5,
            ..
        }
    ));
    let mut bad = data.to_vec();
    bad[17] = 2;
    assert!(parse_event(bad).is_err());
    let mut trailing = data.to_vec();
    trailing.push(0);
    assert!(parse_event(trailing).is_err());
}

struct ShortWriter {
    output: Vec<u8>,
    calls: usize,
    park_write: bool,
    park_flush: bool,
}

impl AsyncWrite for ShortWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.calls += 1;
        if self.calls == 2 && self.park_write {
            return Poll::Pending;
        }
        let count = bytes.len().min(3);
        self.output.extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.park_flush {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn pending_feedback_resumes_short_writes_and_flush_without_replaying_bytes() {
    let expected = frame(b'd', b"r0123456789");
    let mut pending = PendingWrite::new(
        expected.clone(),
        WriteKind::Feedback(PgReplicationFeedback::default()),
    );
    let mut writer = ShortWriter {
        output: Vec::new(),
        calls: 0,
        park_write: true,
        park_flush: true,
    };
    let mut task = Context::from_waker(Waker::noop());
    {
        let mut first = Box::pin(poll_fn(|cx| {
            poll_pending_write(&mut pending, &mut writer, cx)
        }));
        assert!(first.as_mut().poll(&mut task).is_pending());
    }
    assert_eq!(pending.offset, 3);
    writer.park_write = false;
    {
        let mut second = Box::pin(poll_fn(|cx| {
            poll_pending_write(&mut pending, &mut writer, cx)
        }));
        assert!(second.as_mut().poll(&mut task).is_pending());
    }
    assert_eq!(pending.offset, expected.len());
    assert_eq!(writer.output, expected);
    writer.park_flush = false;
    assert!(matches!(
        poll_pending_write(&mut pending, &mut writer, &mut task),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(
        writer.output, expected,
        "resuming a pending flush cannot resend its frame"
    );
}

#[test]
fn native_replication_negotiates_mode_decodes_changes_and_acknowledges_only_confirmed_progress() {
    for workers in [1, 2] {
        let (listener, url) = listener();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            start(&mut socket);
            let mut data = frame(b'S', b"application_name\0replica\0");
            data.extend(wal(&begin()));
            data.extend(keepalive(0x200, true));
            socket.write_all(&data).unwrap();
            assert_feedback(&mut socket, [0, 0, 0]);
            assert_feedback(&mut socket, [0x30, 0x30, 0x20]);
            finish_peer(&mut socket);
        });
        let runtime = runtime(workers);
        let cx = runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let driver_wake = cancel_waker_tokens(&cx);
            assert_eq!(
                driver_wake.len(),
                1,
                "the drive registers only its caller wake"
            );
            let connection = ok(PgReplicationConnection::connect(&cx, &url).await);
            let mut stream = ok(connection.start(&cx, config()).await);
            let event = ok(stream.next(&cx).await).unwrap();
            assert!(matches!(
                event.pgoutput().unwrap(),
                Some(PgOutputMessage::Begin { xid: 42, .. })
            ));
            assert_eq!(stream.feedback(), PgReplicationFeedback::default());
            assert!(matches!(
                ok(stream.next(&cx).await),
                Some(PgReplicationEvent::PrimaryKeepAlive {
                    reply_requested: true,
                    ..
                })
            ));
            assert_eq!(stream.feedback().flushed(), PgLsn::new(0));
            let feedback =
                PgReplicationFeedback::new(PgLsn::new(0x30), PgLsn::new(0x30), PgLsn::new(0x20))
                    .unwrap();
            ok(stream.send_feedback(&cx, feedback).await);
            assert_eq!(stream.feedback(), feedback);
            assert!(matches!(
                stream
                    .send_feedback(&cx, PgReplicationFeedback::default())
                    .await,
                Outcome::Err(PgError::Protocol(_))
            ));
            ok(stream.finish(&cx).await);
            assert_eq!(cancel_waker_tokens(&cx), driver_wake);
            cx
        });
        assert!(cx.inner.read().cancel_waker_registrations.is_empty());
        drop(cx);
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn native_streamed_replication_preserves_abort_ownership_and_explicit_commit_feedback() {
    for (workers, parallel) in [(1, false), (2, false), (1, true), (2, true)] {
        let (listener, url) = listener();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            if parallel {
                start_parallel_streaming(&mut socket);
            } else {
                start_streaming(&mut socket);
            }
            let mut data = wal(b"S\0\0\0\x2a\x01");
            // XID 44 owns this provisional row inside top-level XID 42.
            data.extend(wal(b"I\0\0\0\x2c\0\0\0\x07N\0\x01t\0\0\0\x03old"));
            data.extend(wal(b"E"));
            data.extend(keepalive(0x200, true));
            socket.write_all(&data).unwrap();
            assert_feedback(&mut socket, [0, 0, 0]);

            // Abort only subtransaction 44; the next segment of 42 survives.
            let abort = if parallel {
                b"A\0\0\0\x2a\0\0\0\x2c\0\0\0\0\0\0\0\x50\xff\xff\xff\xff\xff\xff\xff\xfe".as_slice()
            } else {
                b"A\0\0\0\x2a\0\0\0\x2c".as_slice()
            };
            let mut data = wal(abort);
            data.extend(keepalive(0x200, true));
            socket.write_all(&data).unwrap();
            // Abort metadata also carries no implicit durability acknowledgment.
            assert_feedback(&mut socket, [0, 0, 0]);

            let mut data = wal(b"S\0\0\0\x2a\0");
            data.extend(wal(b"I\0\0\0\x2a\0\0\0\x07N\0\x01t\0\0\0\x03new"));
            data.extend(wal(b"E"));
            data.extend(wal(b"c\0\0\0\x2a\0\0\0\0\0\0\0\0\x80\0\0\0\0\0\0\0\x90\xff\xff\xff\xff\xff\xff\xff\xff"));
            data.extend(keepalive(0x200, true));
            socket.write_all(&data).unwrap();
            // Receiving/decoding a commit still does not claim durability.
            assert_feedback(&mut socket, [0, 0, 0]);
            assert_feedback(&mut socket, [0x90, 0x90, 0x90]);
            finish_peer(&mut socket);
        });
        let runtime = runtime(workers);
        let cx = runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let driver_wake = cancel_waker_tokens(&cx);
            let config = config().streaming(true).parallel_streaming(parallel);
            let mut decoder = config.pgoutput_decoder();
            assert_eq!(decoder.is_parallel_streaming(), parallel);
            let connection = ok(PgReplicationConnection::connect(&cx, &url).await);
            let mut stream = ok(connection.start(&cx, config).await);
            let expected = [
                Some(PgOutputEvent::StreamStart {
                    xid: 42,
                    first_segment: true,
                }),
                Some(PgOutputEvent::Message {
                    stream_xid: Some(42),
                    xid: Some(44),
                    message: PgOutputMessage::Insert {
                        relation_id: 7,
                        new_tuple: vec![PgTupleValue::Text(b"old")],
                    },
                }),
                Some(PgOutputEvent::StreamStop { xid: 42 }),
                None,
                Some(if parallel {
                    PgOutputEvent::StreamAbortParallel {
                        xid: 42,
                        subxid: 44,
                        abort_lsn: PgLsn::new(0x50),
                        abort_time_micros: -2,
                    }
                } else {
                    PgOutputEvent::StreamAbort {
                        xid: 42,
                        subxid: 44,
                    }
                }),
                None,
                Some(PgOutputEvent::StreamStart {
                    xid: 42,
                    first_segment: false,
                }),
                Some(PgOutputEvent::Message {
                    stream_xid: Some(42),
                    xid: Some(42),
                    message: PgOutputMessage::Insert {
                        relation_id: 7,
                        new_tuple: vec![PgTupleValue::Text(b"new")],
                    },
                }),
                Some(PgOutputEvent::StreamStop { xid: 42 }),
                Some(PgOutputEvent::StreamCommit {
                    xid: 42,
                    commit_lsn: PgLsn::new(0x80),
                    end_lsn: PgLsn::new(0x90),
                    commit_time_micros: -1,
                }),
                None,
            ];
            for expected in expected {
                let event = ok(stream.next(&cx).await).unwrap();
                assert_eq!(event.pgoutput_with(&mut decoder).unwrap(), expected);
                assert_eq!(stream.feedback(), PgReplicationFeedback::default());
            }
            assert_eq!(decoder.active_stream_xid(), None);
            let committed = PgLsn::new(0x90);
            ok(stream
                .send_feedback(
                    &cx,
                    PgReplicationFeedback::new(committed, committed, committed).unwrap(),
                )
                .await);
            ok(stream.finish(&cx).await);
            assert_eq!(cancel_waker_tokens(&cx), driver_wake);
            cx
        });
        assert!(cx.inner.read().cancel_waker_registrations.is_empty());
        drop(cx);
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn native_two_phase_replication_delivers_rollback_without_acknowledging_prepare() {
    let (listener, url) = listener();
    let peer = std::thread::spawn(move || {
        let mut socket = accept(&listener);
        startup(&mut socket);
        authenticate(&mut socket);
        assert_eq!(receive(&mut socket), (b'Q',
            b"START_REPLICATION SLOT \"slot_1\" LOGICAL 0/10 (proto_version '3', publication_names '\"pub\"', two_phase 'on')\0".to_vec()));
        socket.write_all(&frame(b'W', &[0, 0, 0])).unwrap();
        let mut body = 0x30u64.to_be_bytes().to_vec();
        body.extend_from_slice(&0x38u64.to_be_bytes());
        body.extend_from_slice(&7i64.to_be_bytes());
        body.extend_from_slice(b"\0\0\0\x2dorders-19\0");
        let mut seq = wal(&[b"b".as_slice(), &body].concat());
        seq.extend(wal(b"I\0\0\0\x09N\0\x01t\0\0\0\x05order"));
        seq.extend(wal(&[b"P\0".as_slice(), &body].concat()));
        seq.extend(keepalive(0x60, true));
        socket.write_all(&seq).unwrap();
        assert_feedback(&mut socket, [0, 0, 0]);

        let mut rollback = b"r\0".to_vec();
        rollback.extend_from_slice(&0x38u64.to_be_bytes());
        rollback.extend_from_slice(&0x58u64.to_be_bytes());
        rollback.extend_from_slice(&7i64.to_be_bytes());
        rollback.extend_from_slice(&8i64.to_be_bytes());
        rollback.extend_from_slice(b"\0\0\0\x2dorders-19\0");
        socket.write_all(&wal(&rollback)).unwrap();
        finish_peer(&mut socket);
    });
    let runtime = runtime(1);
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let config = config().two_phase(true);
        let mut decoder = config.pgoutput_decoder();
        let connection = ok(PgReplicationConnection::connect(&cx, &url).await);
        let mut stream = ok(connection.start(&cx, config).await);
        let prepare = super::super::pgoutput::PgPrepare {
            prepare_lsn: PgLsn::new(0x30),
            end_lsn: PgLsn::new(0x38),
            prepare_time_micros: 7,
            xid: 45,
            gid: "orders-19",
        };
        for expected in [
            Some(PgOutputEvent::BeginPrepare(prepare)),
            Some(PgOutputEvent::Message {
                stream_xid: None,
                xid: None,
                message: PgOutputMessage::Insert {
                    relation_id: 9,
                    new_tuple: vec![PgTupleValue::Text(b"order")],
                },
            }),
            Some(PgOutputEvent::Prepare(prepare)),
            None,
            Some(PgOutputEvent::RollbackPrepared {
                prepare_end_lsn: PgLsn::new(0x38),
                rollback_end_lsn: PgLsn::new(0x58),
                prepare_time_micros: 7,
                rollback_time_micros: 8,
                xid: 45,
                gid: "orders-19",
            }),
        ] {
            let event = ok(stream.next(&cx).await).unwrap();
            assert_eq!(event.pgoutput_with(&mut decoder).unwrap(), expected);
            assert_eq!(stream.feedback(), PgReplicationFeedback::default());
        }
        ok(stream.finish(&cx).await);
    });
    peer.join().unwrap();
    assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
}

#[test]
fn native_partial_wal_wait_can_be_dropped_to_send_feedback_then_resumed() {
    for workers in [1, 2] {
        let (listener, url) = listener();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            start(&mut socket);
            let data = wal(&begin());
            socket.write_all(&data[..7]).unwrap();
            assert_feedback(&mut socket, [0, 0, 0]);
            socket.write_all(&data[7..]).unwrap();
            finish_peer(&mut socket);
        });
        let runtime = runtime(workers);
        let cx = runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let driver_wake = cancel_waker_tokens(&cx);
            assert_eq!(
                driver_wake.len(),
                1,
                "the drive registers only its caller wake"
            );
            let connection = ok(PgReplicationConnection::connect(&cx, &url).await);
            let mut stream = ok(connection.start(&cx, config()).await);
            let progress = Arc::new(AtomicUsize::new(0));
            stream.connection.inner.backend_frame.pending_progress = Some(progress.clone());
            {
                let mut waiting = Box::pin(stream.next(&cx));
                poll_fn(|task| {
                    assert!(waiting.as_mut().poll(task).is_pending());
                    if progress.load(Ordering::Acquire) == 7 {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
            assert_eq!(cancel_waker_tokens(&cx), driver_wake);
            ok(stream
                .send_feedback(&cx, PgReplicationFeedback::default())
                .await);
            let event = ok(stream.next(&cx).await).unwrap();
            assert!(matches!(
                event.pgoutput().unwrap(),
                Some(PgOutputMessage::Begin { xid: 42, .. })
            ));
            ok(stream.finish(&cx).await);
            assert_eq!(cancel_waker_tokens(&cx), driver_wake);
            cx
        });
        assert!(cx.inner.read().cancel_waker_registrations.is_empty());
        drop(cx);
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn native_parked_replication_retains_original_owner_cancellation_and_delivers_cancel_request() {
    for (workers, streaming, parallel) in [
        (1, false, false),
        (2, false, false),
        (1, true, false),
        (2, true, false),
        (1, true, true),
        (2, true, true),
    ] {
        let (listener, url) = listener();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            if streaming {
                if parallel {
                    start_parallel_streaming(&mut socket);
                } else {
                    start_streaming(&mut socket);
                }
                socket.write_all(&wal(b"S\0\0\0\x2a\x01")).unwrap();
            } else {
                start(&mut socket);
            }
            let mut cancel = accept(&listener);
            let mut bytes = [0; 16];
            cancel.read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes[0..4], &16i32.to_be_bytes());
            assert_eq!(&bytes[4..8], &80_877_102i32.to_be_bytes());
            assert_eq!(&bytes[8..12], &1234i32.to_be_bytes());
            assert_eq!(&bytes[12..16], &5678i32.to_be_bytes());
            closed(&mut socket);
        });
        let runtime = runtime(workers);
        let owner = runtime.request_cx_with_budget(Budget::INFINITE);
        let (parked_tx, parked_rx) = mpsc::channel();
        let reason = CancelReason::user("replication consumer stopped");
        let controller = {
            let owner = owner.clone();
            let reason = reason.clone();
            std::thread::spawn(move || {
                parked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                owner.cancel_with_reason(reason);
            })
        };
        let poller = runtime.block_on(async {
            let poller = Cx::current().unwrap();
            let driver_wake = cancel_waker_tokens(&poller);
            assert_eq!(
                driver_wake.len(),
                1,
                "the drive registers only its caller wake"
            );
            let connection = ok(PgReplicationConnection::connect(&owner, &url).await);
            let config = config().streaming(streaming).parallel_streaming(parallel);
            let mut decoder = config.pgoutput_decoder();
            assert_eq!(decoder.is_parallel_streaming(), parallel);
            let mut stream = ok(connection.start(&owner, config).await);
            if streaming {
                let event = ok(stream.next(&poller).await).unwrap();
                assert_eq!(
                    event.pgoutput_with(&mut decoder).unwrap(),
                    Some(PgOutputEvent::StreamStart {
                        xid: 42,
                        first_segment: true
                    })
                );
            }
            let mut witnessed = false;
            let outcome = {
                let mut waiting = Box::pin(stream.next(&poller));
                poll_fn(|task| {
                    let result = waiting.as_mut().poll(task);
                    if result.is_pending() && !witnessed {
                        witnessed = true;
                        parked_tx.send(()).unwrap();
                    }
                    result
                })
                .await
            };
            assert!(witnessed);
            match outcome {
                Outcome::Cancelled(actual) => assert_eq!(actual, reason),
                other => panic!("original owner cancellation was lost: {other:?}"),
            }
            assert!(poller.checkpoint().is_ok());
            assert_eq!(decoder.active_stream_xid(), streaming.then_some(42));
            assert_eq!(stream.feedback(), PgReplicationFeedback::default());
            assert!(matches!(
                stream.next(&poller).await,
                Outcome::Err(PgError::Protocol(_))
            ));
            drop(stream);
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
            assert_eq!(cancel_waker_tokens(&poller), driver_wake);
            poller
        });
        assert!(poller.inner.read().cancel_waker_registrations.is_empty());
        drop(poller);
        controller.join().unwrap();
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn native_replication_connect_retains_original_poller_cancellation_during_parked_startup() {
    for workers in [1, 2] {
        let (listener, url) = listener();
        let authenticated = Arc::new(AtomicBool::new(false));
        let peer = {
            let authenticated = authenticated.clone();
            std::thread::spawn(move || {
                let mut socket = accept(&listener);
                startup(&mut socket);
                authenticated.store(true, Ordering::Release);
                socket.write_all(&frame(b'R', &0i32.to_be_bytes())).unwrap();
                // No BackendKeyData or ReadyForQuery: completion must come
                // from cancellation of the original polling context.
                let mut tag = [0];
                match socket.read(&mut tag) {
                    Ok(0) => {}
                    Ok(1) if tag[0] == b'X' => {
                        // The existing connection destructor may send its
                        // best-effort Terminate before closing startup.
                        let mut length = [0; 4];
                        socket.read_exact(&mut length).unwrap();
                        assert_eq!(length, 4i32.to_be_bytes());
                        closed(&mut socket);
                    }
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                    other => panic!("cancelled startup left unexpected wire state: {other:?}"),
                }
            })
        };
        let runtime = runtime(workers);
        let owner = runtime.request_cx_with_budget(Budget::INFINITE);
        let initial_poller = runtime.request_cx_with_budget(Budget::INFINITE);
        let reason = CancelReason::user("connect polling task stopped");
        let (parked_tx, parked_rx) = mpsc::channel();
        let controller = {
            let initial_poller = initial_poller.clone();
            let reason = reason.clone();
            std::thread::spawn(move || {
                parked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                initial_poller.cancel_with_reason(reason);
            })
        };
        runtime.block_on(async {
            let mut future = Box::pin(PgReplicationConnection::connect(&owner, &url));
            let mut witnessed = false;
            let result = poll_fn(|task| {
                let _ambient = Cx::set_current(Some(initial_poller.clone()));
                let result = future.as_mut().poll(task);
                if result.is_pending() && authenticated.load(Ordering::Acquire) && !witnessed {
                    witnessed = true;
                    parked_tx.send(()).unwrap();
                }
                result
            })
            .await;
            assert!(witnessed);
            assert!(matches!(result, Outcome::Cancelled(actual) if actual == reason));
            drop(future);
            assert!(owner.checkpoint().is_ok());
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
            assert!(
                initial_poller
                    .inner
                    .read()
                    .cancel_waker_registrations
                    .is_empty()
            );
        });
        controller.join().unwrap();
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn native_replication_bounds_protocol_errors_and_unconsumed_drop_close_the_socket() {
    for workers in [1, 2] {
        for case in 0..4 {
            let (listener, url) = listener();
            let peer = std::thread::spawn(move || {
                let mut socket = accept(&listener);
                start(&mut socket);
                match case {
                    0 => socket.write_all(&[b'd', 0, 0, 4, 4]).unwrap(),
                    1 => socket.write_all(&frame(b'd', b"kbad")).unwrap(),
                    2 => socket
                        .write_all(&frame(
                            b'E',
                            b"SERROR\0C55000\0Mreplication slot unavailable\0\0",
                        ))
                        .unwrap(),
                    _ => {}
                }
                closed(&mut socket);
            });
            let runtime = runtime(workers);
            let cx = runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let driver_wake = cancel_waker_tokens(&cx);
                assert_eq!(driver_wake.len(), 1, "the drive registers only its caller wake");
                let connection = ok(PgReplicationConnection::connect(&cx, &url).await);
                let mut stream = ok(connection.start(&cx, config().with_max_message_bytes(128).unwrap()).await);
                if case < 3 {
                    let outcome = stream.next(&cx).await;
                    if case == 2 {
                        assert!(matches!(outcome, Outcome::Err(PgError::Server { code, .. }) if code == "55000"));
                    } else {
                        assert!(matches!(outcome, Outcome::Err(PgError::Protocol(_))));
                    }
                    if case == 0 {
                        assert!(stream.connection.inner.backend_frame.body.is_empty(), "oversized frame is rejected before payload allocation");
                    }
                }
                drop(stream);
                assert_eq!(cancel_waker_tokens(&cx), driver_wake);
                cx
            });
            assert!(cx.inner.read().cancel_waker_registrations.is_empty());
            drop(cx);
            peer.join().unwrap();
            assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
        }
    }
}

#[test]
fn control_observes_a_different_poller_after_the_same_future_has_parked() {
    let owner = Cx::for_testing();
    let first = Cx::for_testing();
    let next = Cx::for_testing();
    let mut control = {
        let _ambient = Cx::set_current(Some(first.clone()));
        ReplicationControl::new(&owner)
    };
    let mut future = Box::pin(control.drive(&owner, std::future::pending::<Result<(), PgError>>()));
    let mut task = Context::from_waker(Waker::noop());
    {
        let _ambient = Cx::set_current(Some(first.clone()));
        assert!(future.as_mut().poll(&mut task).is_pending());
    }
    let reason = CancelReason::user("new polling task cancelled");
    next.cancel_with_reason(reason.clone());
    {
        let _ambient = Cx::set_current(Some(next.clone()));
        assert!(
            matches!(future.as_mut().poll(&mut task), Poll::Ready(Err(PgError::Cancelled(actual))) if actual == reason)
        );
    }
    drop(future);
    for cx in [owner, first, next] {
        assert!(cx.inner.read().cancel_waker_registrations.is_empty());
    }
}

#[test]
fn control_translates_poller_deadlines_to_the_original_clock() {
    let owner_clock = Arc::new(crate::time::VirtualClock::starting_at(Time::from_nanos(
        1_000,
    )));
    let owner = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(88, 0),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(TimerDriverHandle::with_virtual_clock(owner_clock.clone())),
        None,
    );
    let poller_clock = Arc::new(crate::time::VirtualClock::starting_at(Time::from_nanos(10)));
    let poller = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(89, 0),
        Budget::INFINITE.with_deadline(Time::from_nanos(17)),
        None,
        None,
        None,
        Some(TimerDriverHandle::with_virtual_clock(poller_clock)),
        None,
    );
    let mut control = {
        let _ambient = Cx::set_current(Some(owner.clone()));
        ReplicationControl::new(&owner)
    };
    let mut future = Box::pin(control.drive(&owner, std::future::pending::<Result<(), PgError>>()));
    let _ambient = Cx::set_current(Some(poller.clone()));
    let mut task = Context::from_waker(Waker::noop());
    assert!(future.as_mut().poll(&mut task).is_pending());
    owner_clock.advance(7);
    assert!(matches!(
        future.as_mut().poll(&mut task),
        Poll::Ready(Err(PgError::Cancelled(_)))
    ));
    drop(future);
    assert_eq!(control.deadline, Some(Time::from_nanos(1_007)));
    assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    assert!(poller.inner.read().cancel_waker_registrations.is_empty());
}

// Scripted TCP peers below exercise the public setup -> snapshot -> stream
// path. These are wire/lifecycle regressions, not live-server MVCC proof.
fn expect_slot_query(socket: &mut TcpStream, command: &str) {
    let (tag, data) = receive(socket);
    assert_eq!(tag, b'Q', "replication control uses simple Query framing");
    let mut expected = command.as_bytes().to_vec();
    expected.push(0);
    assert_eq!(data, expected);
}

fn slot_command_complete(command: &str, state: u8) -> Vec<u8> {
    let mut tag = command.as_bytes().to_vec();
    tag.push(0);
    let mut bytes = frame(b'C', &tag);
    bytes.extend(frame(b'Z', &[state]));
    bytes
}

fn slot_result(
    columns: &[(&str, i32)],
    values: &[Option<&str>],
    command: &str,
    state: u8,
) -> Vec<u8> {
    assert_eq!(columns.len(), values.len());
    let mut description = i16::try_from(columns.len()).unwrap().to_be_bytes().to_vec();
    for (name, oid) in columns {
        description.extend_from_slice(name.as_bytes());
        description.push(0);
        description.extend_from_slice(&0i32.to_be_bytes());
        description.extend_from_slice(&0i16.to_be_bytes());
        description.extend_from_slice(&oid.to_be_bytes());
        description.extend_from_slice(&(-1i16).to_be_bytes());
        description.extend_from_slice(&(-1i32).to_be_bytes());
        description.extend_from_slice(&0i16.to_be_bytes());
    }
    let mut row = i16::try_from(values.len()).unwrap().to_be_bytes().to_vec();
    for value in values {
        if let Some(value) = value {
            row.extend_from_slice(&i32::try_from(value.len()).unwrap().to_be_bytes());
            row.extend_from_slice(value.as_bytes());
        } else {
            row.extend_from_slice(&(-1i32).to_be_bytes());
        }
    }
    let mut bytes = frame(b'T', &description);
    bytes.extend(frame(b'D', &row));
    bytes.extend(slot_command_complete(command, state));
    bytes
}

fn created_slot_response(snapshot: Option<&str>) -> Vec<u8> {
    slot_result(
        &[("slot_name", 25), ("consistent_point", 25), ("snapshot_name", 25), ("output_plugin", 25)],
        &[Some("slot_1"), Some("0/42"), snapshot, Some("pgoutput")],
        "CREATE_REPLICATION_SLOT",
        b'I',
    )
}

fn snapshot_transaction_peer(listener: &TcpListener) -> TcpStream {
    let mut socket = accept(listener);
    let mut length = [0; 4];
    socket.read_exact(&mut length).unwrap();
    let len = i32::from_be_bytes(length);
    assert!((8..4096).contains(&len));
    let mut bytes = length.to_vec();
    bytes.resize(len as usize, 0);
    socket.read_exact(&mut bytes[4..]).unwrap();
    let startup = parse_startup_message(&bytes).unwrap();
    assert!(!startup.parameters.contains_key("replication"));
    assert_eq!(startup.parameters.get("database").map(String::as_str), Some("application"));
    authenticate(&mut socket);
    expect_slot_query(&mut socket, "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
    socket.write_all(&slot_command_complete("BEGIN", b'T')).unwrap();
    expect_slot_query(&mut socket, "SHOW transaction_isolation");
    socket.write_all(&slot_result(
        &[("transaction_isolation", 25)], &[Some("repeatable read")], "SHOW", b'T',
    )).unwrap();
    socket
}

#[test]
fn native_replication_bootstraps_snapshot_then_streams_from_its_consistent_point() {
    use super::super::IsolationLevel;
    for workers in [1, 2] {
        let (listener, url) = listener();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            startup(&mut socket);
            authenticate(&mut socket);
            expect_slot_query(&mut socket, "IDENTIFY_SYSTEM");
            socket.write_all(&slot_result(
                &[("systemid", 25), ("timeline", 20), ("xlogpos", 25), ("dbname", 25)],
                &[Some("7341279311200193942"), Some("3"), Some("0/80"), Some("application")],
                "IDENTIFY_SYSTEM", b'I',
            )).unwrap();
            expect_slot_query(&mut socket, "CREATE_REPLICATION_SLOT \"slot_1\" LOGICAL pgoutput EXPORT_SNAPSHOT");
            socket.write_all(&created_slot_response(Some("00000003-0000001B-1"))).unwrap();
            let mut copy = snapshot_transaction_peer(&listener);
            expect_slot_query(&mut copy, "SET TRANSACTION SNAPSHOT '00000003-0000001B-1'");
            copy.write_all(&slot_command_complete("SET", b'T')).unwrap();
            expect_slot_query(&mut copy, "SELECT id FROM initial_copy");
            copy.write_all(&slot_result(&[("id", 23)], &[Some("7")], "SELECT 1", b'T')).unwrap();
            expect_slot_query(&mut copy, "COMMIT");
            copy.write_all(&slot_command_complete("COMMIT", b'I')).unwrap();
            expect_slot_query(&mut socket, "START_REPLICATION SLOT \"slot_1\" LOGICAL 0/42 (proto_version '1', publication_names '\"pub\"')");
            let mut bytes = frame(b'W', &[0, 0, 0]);
            bytes.extend(wal(&begin()));
            bytes.extend(keepalive(0x200, true));
            socket.write_all(&bytes).unwrap();
            // Neither slot setup, snapshot import, nor decoding acknowledges WAL.
            assert_feedback(&mut socket, [0, 0, 0]);
            finish_peer(&mut socket);
        });
        let runtime = runtime(workers);
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let wakes = cancel_waker_tokens(&cx);
            let mut connection = ok(PgReplicationConnection::connect(&cx, &url).await);
            let identity = ok(connection.identify_system(&cx).await);
            assert_eq!(identity.system_id, 7_341_279_311_200_193_942);
            assert_eq!(identity.timeline, 3);
            assert_eq!(identity.database.as_deref(), Some("application"));
            let slot = ok(connection.create_slot(&cx, PgReplicationSlotOptions::new("slot_1").unwrap()).await);
            assert_eq!(slot.snapshot_name(), Some("00000003-0000001B-1"));
            assert_eq!(slot.consistent_point(), PgLsn::new(0x42));
            assert!(!slot.is_temporary());
            let config = slot.replication_config(["pub"]).unwrap();
            let mut copy = ok(PgConnection::connect(&cx, &url).await);
            let mut transaction = match copy.begin_with_isolation(&cx, IsolationLevel::RepeatableRead, true).await {
                Outcome::Ok(transaction) => transaction,
                _ => panic!("snapshot transaction failed to begin"),
            };
            ok(slot.import_snapshot(&cx, &mut transaction).await);
            drop(slot);
            // An imported snapshot belongs to its transaction after the
            // replication-side borrow has been released.
            let rows = ok(transaction.query_unchecked(&cx, "SELECT id FROM initial_copy").await);
            assert_eq!(rows[0].get_i32("id").unwrap(), 7);
            ok(transaction.commit(&cx).await);
            let mut stream = ok(connection.start(&cx, config).await);
            assert!(matches!(ok(stream.next(&cx).await).unwrap().pgoutput().unwrap(), Some(PgOutputMessage::Begin { xid: 42, .. })));
            assert!(matches!(ok(stream.next(&cx).await), Some(PgReplicationEvent::PrimaryKeepAlive { reply_requested: true, .. })));
            assert_eq!(stream.feedback(), PgReplicationFeedback::default());
            ok(stream.finish(&cx).await);
            assert_eq!(cancel_waker_tokens(&cx), wakes);
        });
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn native_replication_slot_flags_and_explicit_drop_preserve_control_reuse() {
    for workers in [1, 2] {
        let (listener, url) = listener();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            startup(&mut socket);
            authenticate(&mut socket);
            expect_slot_query(&mut socket, "CREATE_REPLICATION_SLOT \"slot_1\" TEMPORARY LOGICAL pgoutput (TWO_PHASE true, SNAPSHOT 'nothing')");
            socket.write_all(&created_slot_response(None)).unwrap();
            expect_slot_query(&mut socket, "DROP_REPLICATION_SLOT \"slot_1\" WAIT");
            socket.write_all(&slot_command_complete("DROP_REPLICATION_SLOT", b'I')).unwrap();
            expect_slot_query(&mut socket, "IDENTIFY_SYSTEM");
            socket.write_all(&slot_result(
                &[("systemid", 25), ("timeline", 23), ("xlogpos", 25), ("dbname", 25)],
                &[Some("1"), Some("1"), Some("0/80"), Some("application")],
                "IDENTIFY_SYSTEM", b'I',
            )).unwrap();
            closed(&mut socket);
        });
        let runtime = runtime(workers);
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let mut connection = ok(PgReplicationConnection::connect(&cx, &url).await);
            let options = PgReplicationSlotOptions::new("slot_1").unwrap()
                .temporary(true).two_phase(true).export_snapshot(false);
            let slot = ok(connection.create_slot(&cx, options).await);
            assert!(slot.is_temporary());
            assert!(slot.snapshot_name().is_none());
            assert!(slot.replication_config(["pub"]).unwrap().start_command().unwrap().contains("proto_version '3'"));
            drop(slot);
            assert!(matches!(connection.drop_slot(&cx, "invalid;slot", true).await, Outcome::Err(PgError::Protocol(_))));
            ok(connection.drop_slot(&cx, "slot_1", true).await);
            assert_eq!(ok(connection.identify_system(&cx).await).timeline, 1);
        });
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn native_replication_control_rejects_oversized_error_and_ambiguous_drop_without_replay() {
    for workers in [1, 2] {
        for case in 0..3 {
            let (listener, url) = listener();
            let requested = Arc::new(AtomicBool::new(false));
            let peer = {
                let requested = Arc::clone(&requested);
                std::thread::spawn(move || {
                    let mut socket = accept(&listener);
                    startup(&mut socket);
                    authenticate(&mut socket);
                    expect_slot_query(&mut socket, "CREATE_REPLICATION_SLOT \"slot_1\" LOGICAL pgoutput EXPORT_SNAPSHOT");
                    match case {
                        0 => {
                            let mut header = vec![b'T'];
                            header.extend_from_slice(&(16_385i32 + 4).to_be_bytes());
                            socket.write_all(&header).unwrap();
                        }
                        1 => socket.write_all(&frame(b'E', b"SERROR\0C42710\0Mslot already exists\0\0")).unwrap(),
                        _ => socket.write_all(&[b'T', 0, 0]).unwrap(),
                    }
                    requested.store(true, Ordering::Release);
                    closed(&mut socket);
                })
            };
            let runtime = runtime(workers);
            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let wakes = cancel_waker_tokens(&cx);
                let mut connection = ok(PgReplicationConnection::connect(&cx, &url).await);
                let options = PgReplicationSlotOptions::new("slot_1").unwrap();
                if case == 2 {
                    let mut future = Box::pin(connection.create_slot(&cx, options));
                    poll_fn(|task| {
                        assert!(future.as_mut().poll(task).is_pending());
                        if requested.load(Ordering::Acquire) {
                            Poll::Ready(())
                        } else {
                            task.waker().wake_by_ref();
                            Poll::Pending
                        }
                    }).await;
                    drop(future);
                } else {
                    let outcome = connection.create_slot(&cx, options).await;
                    if case == 1 {
                        assert!(matches!(outcome, Outcome::Err(PgError::Server { code, .. }) if code == "42710"));
                    } else {
                        assert!(matches!(outcome, Outcome::Err(PgError::Protocol(_))));
                    }
                }
                let raw = connection.connection.as_ref().unwrap();
                assert!(raw.inner.closed);
                if case == 0 {
                    assert!(raw.inner.backend_frame.body.is_empty(), "oversized body was allocated");
                }
                assert!(matches!(connection.identify_system(&cx).await, Outcome::Err(PgError::ConnectionClosed)));
                assert_eq!(cancel_waker_tokens(&cx), wakes);
            });
            peer.join().unwrap();
            assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
        }
    }
}

#[test]
fn native_slot_creation_retains_owner_cancellation_and_delivers_wire_cancel() {
    for workers in [1, 2] {
        let (listener, url) = listener();
        let requested = Arc::new(AtomicBool::new(false));
        let peer = {
            let requested = Arc::clone(&requested);
            std::thread::spawn(move || {
                let mut socket = accept(&listener);
                startup(&mut socket);
                authenticate(&mut socket);
                expect_slot_query(&mut socket,
                    "CREATE_REPLICATION_SLOT \"slot_1\" LOGICAL pgoutput EXPORT_SNAPSHOT");
                requested.store(true, Ordering::Release);
                let mut cancel = accept(&listener);
                let mut bytes = [0; 16];
                cancel.read_exact(&mut bytes).unwrap();
                assert_eq!(&bytes[0..4], &16i32.to_be_bytes());
                assert_eq!(&bytes[4..8], &80_877_102i32.to_be_bytes());
                assert_eq!(&bytes[8..12], &1234i32.to_be_bytes());
                assert_eq!(&bytes[12..16], &5678i32.to_be_bytes());
                closed(&mut socket);
            })
        };
        let runtime = runtime(workers);
        let owner = runtime.request_cx_with_budget(Budget::INFINITE);
        let (parked_tx, parked_rx) = mpsc::channel();
        let reason = CancelReason::user("initial replica copy abandoned");
        let controller = {
            let owner = owner.clone();
            let reason = reason.clone();
            std::thread::spawn(move || {
                parked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                owner.cancel_with_reason(reason);
            })
        };
        runtime.block_on(async {
            let poller = Cx::current().unwrap();
            let wakes = cancel_waker_tokens(&poller);
            let mut connection = ok(PgReplicationConnection::connect(&owner, &url).await);
            let mut witnessed = false;
            // The outcome borrows the connection, so it ends with this block.
            {
                let mut future = Box::pin(connection.create_slot(
                    &poller, PgReplicationSlotOptions::new("slot_1").unwrap()));
                let outcome = poll_fn(|task| {
                    let result = future.as_mut().poll(task);
                    if result.is_pending() && !witnessed {
                        if requested.load(Ordering::Acquire) {
                            witnessed = true;
                            parked_tx.send(()).unwrap();
                        } else {
                            task.waker().wake_by_ref();
                        }
                    }
                    result
                }).await;
                assert!(witnessed);
                match outcome {
                    Outcome::Cancelled(actual) => assert_eq!(actual, reason),
                    other => panic!("owner cancellation was lost: {other:?}"),
                }
            }
            assert!(poller.checkpoint().is_ok());
            assert!(connection.connection.as_ref().unwrap().inner.closed);
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
            assert_eq!(cancel_waker_tokens(&poller), wakes);
        });
        controller.join().unwrap();
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn native_dropped_snapshot_import_closes_uncertain_transaction_and_keeps_slot_owner() {
    use super::super::IsolationLevel;
    for workers in [1, 2] {
        let (listener, url) = listener();
        let importing = Arc::new(AtomicBool::new(false));
        let peer = {
            let importing = Arc::clone(&importing);
            std::thread::spawn(move || {
                let mut socket = accept(&listener);
                startup(&mut socket);
                authenticate(&mut socket);
                expect_slot_query(&mut socket,
                    "CREATE_REPLICATION_SLOT \"slot_1\" LOGICAL pgoutput EXPORT_SNAPSHOT");
                socket.write_all(&created_slot_response(Some("00000003-0000001B-1"))).unwrap();
                let mut copy = snapshot_transaction_peer(&listener);
                expect_slot_query(&mut copy,
                    "SET TRANSACTION SNAPSHOT '00000003-0000001B-1'");
                copy.write_all(&[b'C', 0, 0]).unwrap();
                importing.store(true, Ordering::Release);
                closed(&mut copy);
                // An abandoned ordinary-connection import must not terminate
                // the dedicated slot owner or send DROP SLOT.
                expect_slot_query(&mut socket, "IDENTIFY_SYSTEM");
                socket.write_all(&slot_result(
                    &[("systemid", 25), ("timeline", 23), ("xlogpos", 25), ("dbname", 25)],
                    &[Some("1"), Some("1"), Some("0/80"), Some("application")],
                    "IDENTIFY_SYSTEM", b'I',
                )).unwrap();
                closed(&mut socket);
            })
        };
        let runtime = runtime(workers);
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let wakes = cancel_waker_tokens(&cx);
            let mut connection = ok(PgReplicationConnection::connect(&cx, &url).await);
            let slot = ok(connection.create_slot(&cx,
                PgReplicationSlotOptions::new("slot_1").unwrap()).await);
            let mut copy = ok(PgConnection::connect(&cx, &url).await);
            let mut transaction = match copy.begin_with_isolation(
                &cx, IsolationLevel::RepeatableRead, true).await
            {
                Outcome::Ok(transaction) => transaction,
                _ => panic!("snapshot transaction failed to begin"),
            };
            {
                let mut future = Box::pin(slot.import_snapshot(&cx, &mut transaction));
                poll_fn(|task| {
                    assert!(future.as_mut().poll(task).is_pending());
                    if importing.load(Ordering::Acquire) {
                        Poll::Ready(())
                    } else {
                        task.waker().wake_by_ref();
                        Poll::Pending
                    }
                }).await;
            }
            assert!(transaction.requires_rollback_before_commit());
            assert!(matches!(transaction.commit(&cx).await,
                Outcome::Err(PgError::Protocol(_))));
            assert!(copy.inner.closed);
            drop(slot);
            assert_eq!(ok(connection.identify_system(&cx).await).timeline, 1);
            assert_eq!(cancel_waker_tokens(&cx), wakes);
        });
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}
