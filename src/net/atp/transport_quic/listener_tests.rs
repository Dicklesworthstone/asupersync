//! The listener with real UDP on loopback. Every scenario on a runtime runs with one and with two
//! workers.

use super::*;
use crate::net::TcpListener;
use crate::net::atp::transport_common::admission::MAX_ARRIVALS_PER_SOURCE;
use crate::net::atp::transport_common::publication;
use crate::net::atp::transport_quic::native_link::{QuicClientTls, QuicLink, QuicServerTls};
use crate::net::atp::transport_quic::{ReceiveReport, SendReport, send_path};
use crate::net::atp::transport_tcp::{self, TransferConfig};
use crate::net::quic_native::handshake_driver::tests::{
    CA_CERT_PEM, LEAF_CERT_PEM, leaf_key, parse_one_cert,
};
use crate::net::quic_native::handshake_driver::{ATP_QUIC_ALPN, client_config, server_config};
use crate::runtime::RuntimeBuilder;
use crate::time::{TimeSource, TimerDriverHandle, VirtualClock, timeout};
use parking_lot::Mutex;
use rustls::pki_types::ServerName;
use std::io;
use std::net::{Ipv4Addr, UdpSocket};

const PATIENCE: Duration = Duration::from_secs(60);

fn on_loopback(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

/// For senders and receivers.
fn config() -> QuicConfig {
    let alpn = vec![ATP_QUIC_ALPN.to_vec()];
    let roots = vec![parse_one_cert(CA_CERT_PEM)];
    let chain = vec![parse_one_cert(LEAF_CERT_PEM)];
    let mut config = QuicConfig::default().use_transport_authenticated_symbols();
    config.client_tls = Some(QuicClientTls {
        server_name: ServerName::try_from("localhost").expect("server name"),
        config: client_config(roots, alpn.clone()).expect("client TLS"),
    });
    config.server_tls = Some(QuicServerTls {
        config: server_config(chain, leaf_key(), alpn).expect("server TLS"),
    });
    config
}

fn with_max_transfers(max: usize) -> QuicConfig {
    let mut config = config();
    config.max_active_connections = max;
    config
}

fn on_runtime<F, T>(scenario: F)
where
    F: Fn(Cx, PathBuf) -> T + Copy + Send + 'static,
    T: Future<Output = ()> + Send + 'static,
{
    for workers in [1, 2] {
        let files = tempfile::tempdir().expect("folder");
        let path = files.path().to_path_buf();
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .build()
            .expect("runtime");
        runtime.block_on(runtime.handle().spawn(async move {
            erase_send(scenario(Cx::current().expect("context"), path)).await;
        }));
        let ended = Instant::now();
        while !runtime.is_quiescent() {
            assert!(ended.elapsed() < PATIENCE, "a task is left over");
            runtime.block_on(yield_now());
        }
        assert!(runtime.shutdown_timeout(PATIENCE));
    }
}

/// A running [`listen`] and what it has reported.
struct Receiver {
    address: SocketAddr,
    inbox: PathBuf,
    events: mpsc::UnboundedReceiver<QuicListenEvent>,
    task: TaskHandle<Result<(), QuicTransportError>>,
}

impl Receiver {
    async fn start(cx: &Cx, files: &Path, config: QuicConfig, options: QuicListenOptions) -> Self {
        let bind = |cx: Cx, addr: SocketAddr| async move {
            native_link::bind_server_endpoint(&cx, addr).await
        };
        Self::start_with(cx, files, config, options, bind).await
    }

    async fn start_with<B, Fut>(
        cx: &Cx,
        files: &Path,
        config: QuicConfig,
        options: QuicListenOptions,
        bind: B,
    ) -> Self
    where
        B: Fn(Cx, SocketAddr) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<QuicUdpEndpoint, QuicTransportError>> + Send + 'static,
    {
        let inbox = files.join("inbox");
        std::fs::create_dir(&inbox).expect("inbox");
        let (report, events) = mpsc::unbounded_channel();
        let to = inbox.clone();
        let task = cx
            .spawn(move |cx| async move {
                let on_event = move |event| drop(report.send(event));
                let peer_id = "receiver".to_string();
                let addr = on_loopback(0);
                erase_send(listen_with(
                    &cx, addr, to, config, peer_id, options, on_event, bind,
                ))
                .await
            })
            .expect("listener task");
        let mut receiver = Self {
            address: on_loopback(0),
            inbox,
            events,
            task,
        };
        receiver.address = receiver.listening(cx).await;
        receiver
    }

    async fn event(&mut self, cx: &Cx) -> QuicListenEvent {
        let event = timeout(cx.now(), PATIENCE, self.events.recv(cx)).await;
        event.expect("an event in time").expect("the listener runs")
    }

    async fn listening(&mut self, cx: &Cx) -> SocketAddr {
        match self.event(cx).await {
            QuicListenEvent::Listening(address) => address,
            other => panic!("not listening: {other:?}"),
        }
    }

    async fn finished(&mut self, cx: &Cx) -> Result<ReceiveReport, QuicTransportError> {
        match self.event(cx).await {
            QuicListenEvent::Finished { result, .. } => {
                result.and_then(QuicReceiveOutcome::into_result)
            }
            other => panic!("no transfer has ended: {other:?}"),
        }
    }

    async fn refused(&mut self, cx: &Cx) -> TransferRefusal {
        match self.event(cx).await {
            QuicListenEvent::Refused {
                reason: QuicRefusal::Limit(reason),
                ..
            } => reason,
            other => panic!("nobody was refused: {other:?}"),
        }
    }

    fn holds(&self, source: &Path) {
        let name = source.file_name().expect("file name");
        let received = std::fs::read(self.inbox.join(name)).expect("received file");
        let sent = std::fs::read(source).expect("source file");
        assert!(received == sent, "{} differs", source.display());
    }

    /// Cancels the listener and returns what it still reports.
    async fn end(mut self, cx: &Cx) -> Vec<QuicListenEvent> {
        self.task.abort();
        let ended = timeout(cx.now(), PATIENCE, self.task.join(cx)).await;
        let ended = ended.expect("the listener ends in time");
        assert!(matches!(ended, Ok(Ok(()))), "{ended:?}");
        std::iter::from_fn(|| self.events.try_recv().ok()).collect()
    }
}

fn source(files: &Path, folder: &str, name: &str, bytes: usize) -> PathBuf {
    let folder = files.join(folder);
    std::fs::create_dir_all(&folder).expect("source folder");
    let path = folder.join(name);
    let seed = folder.as_os_str().len() + name.len() * 7;
    let content: Vec<u8> = (0..bytes)
        .map(|index| ((index + seed + index / 4096) % 251) as u8)
        .collect();
    std::fs::write(&path, content).expect("source file");
    path
}

type Sending = TaskHandle<Result<SendReport, QuicTransportError>>;

fn start_sending(cx: &Cx, to: SocketAddr, path: &Path) -> Sending {
    let path = path.to_path_buf();
    cx.spawn(
        move |cx| async move { erase_send(send_path(&cx, to, &path, config(), "sender")).await },
    )
    .expect("sender task")
}

async fn send_file(cx: &Cx, to: SocketAddr, path: &Path) -> Result<SendReport, QuicTransportError> {
    let sent = start_sending(cx, to, path).join(cx).await;
    sent.expect("the sender's task ends")
}

/// A client that finishes its handshake and then says nothing.
async fn silent_client(cx: &Cx, to: SocketAddr) -> QuicLink {
    let config = config();
    let tls = config.client_tls.as_ref().expect("client TLS");
    let link = erase_send(native_link::connect(cx, to, tls, &config)).await;
    link.expect("handshake")
}

/// The first packet of a client, with a readable header and an unreadable rest.
fn unreadable_initial(connection_id: u8) -> Vec<u8> {
    let mut packet = vec![0xc3, 0, 0, 0, 1, 8];
    packet.extend_from_slice(native_link::ATP_QUIC_INITIAL_DCID);
    packet.push(8);
    packet.extend_from_slice(&[connection_id; 8]);
    // No token, and a length that covers the rest of 1,200 bytes.
    packet.push(0);
    let rest = 1200 - packet.len() - 2;
    packet.extend_from_slice(&(0x4000 | rest as u16).to_be_bytes());
    packet.resize(1200, 0x5a);
    packet
}

#[test]
fn a_silent_client_holds_up_nobody() {
    on_runtime(|cx, files| async move {
        let options = QuicListenOptions::new().with_first_frame_timeout(PATIENCE);
        let mut receiver = Receiver::start(&cx, &files, config(), options).await;
        let silent = silent_client(&cx, receiver.address).await;

        let file = source(&files, "a", "beside", 5 * 1024 * 1024);
        let sent = send_file(&cx, receiver.address, &file).await;
        assert!(sent.expect("sent").receipt.committed);
        let received = receiver.finished(&cx).await.expect("received");
        assert_eq!(received.bytes_received, 5 * 1024 * 1024);
        receiver.holds(&file);

        // The silent one was there all the time.
        let rest = receiver.end(&cx).await;
        assert!(
            matches!(
                rest[..],
                [QuicListenEvent::Finished {
                    result: Err(QuicTransportError::Cancelled),
                    ..
                }]
            ),
            "{rest:?}"
        );
        drop(silent);
    });
}

#[test]
fn a_client_that_sends_nothing_loses_its_place() {
    on_runtime(|cx, files| async move {
        let options = QuicListenOptions::new().with_first_frame_timeout(Duration::from_millis(300));
        let config = with_max_transfers(1);
        let mut receiver = Receiver::start(&cx, &files, config, options).await;
        let silent = silent_client(&cx, receiver.address).await;
        let ended = receiver.finished(&cx).await;
        assert!(
            matches!(
                ended,
                Err(QuicTransportError::Timeout {
                    operation: "receive sender handshake",
                    ..
                })
            ),
            "{ended:?}"
        );

        let file = source(&files, "a", "next", 1000);
        send_file(&cx, receiver.address, &file).await.expect("sent");
        receiver.finished(&cx).await.expect("received");
        receiver.holds(&file);
        assert!(receiver.end(&cx).await.is_empty());
        drop(silent);
    });
}

#[test]
fn a_client_above_the_limit_is_told_that_the_receiver_is_busy() {
    on_runtime(|cx, files| async move {
        let options = QuicListenOptions::new().with_first_frame_timeout(PATIENCE);
        let one = with_max_transfers(1);
        let mut receiver = Receiver::start(&cx, &files, one, options.clone()).await;
        let silent = silent_client(&cx, receiver.address).await;
        let file = source(&files, "a", "file", 1000);
        let refused = send_file(&cx, receiver.address, &file).await;
        assert!(
            matches!(&refused, Err(QuicTransportError::HandshakeRejected(reason))
                if reason.contains("busy: too many transfers at a time")),
            "{refused:?}"
        );
        assert_eq!(receiver.refused(&cx).await, TransferRefusal::Busy);
        receiver.end(&cx).await;
        drop(silent);

        let files = files.join("second");
        std::fs::create_dir(&files).expect("folder");
        let options = options.with_transfer_limit(TransferLimit::new(64, 1));
        let mut receiver = Receiver::start(&cx, &files, config(), options).await;
        let silent = silent_client(&cx, receiver.address).await;
        let refused = send_file(&cx, receiver.address, &file).await;
        assert!(
            matches!(&refused, Err(QuicTransportError::HandshakeRejected(reason))
                if reason.contains("busy: too many transfers from this source at a time")),
            "{refused:?}"
        );
        assert_eq!(receiver.refused(&cx).await, TransferRefusal::SourceBusy);
        receiver.end(&cx).await;
        drop(silent);
    });
}

#[test]
fn a_closed_limit_ends_the_listener_after_its_last_transfer() {
    on_runtime(|cx, files| async move {
        let limit = TransferLimit::default();
        let options = QuicListenOptions::new().with_transfer_limit(limit.clone());
        let mut receiver = Receiver::start(&cx, &files, config(), options).await;
        // This one is at another listener.
        let elsewhere = limit.place(&cx, receiver.address).await.expect("a place");
        let running = source(&files, "a", "running", 512 * 1024);
        let (to, path) = (receiver.address, running.clone());
        let mut sending = cx
            .spawn(move |cx| async move {
                // About two seconds.
                let mut config = config();
                config.bwlimit_bps = Some(256 * 1024);
                erase_send(send_path(&cx, to, &path, config, "sender")).await
            })
            .expect("sender task");
        let started = Instant::now();
        while limit.running() < 2 {
            assert!(started.elapsed() < PATIENCE, "the transfer does not start");
            crate::time::sleep(cx.now(), Duration::from_millis(2)).await;
        }
        limit.close();

        let late = source(&files, "a", "late", 1000);
        let refused = send_file(&cx, receiver.address, &late).await;
        assert!(
            matches!(&refused, Err(QuicTransportError::HandshakeRejected(reason))
                if reason.contains("stopping: this receiver takes no more transfers")),
            "{refused:?}"
        );
        let sent = sending.join(&cx).await.expect("the sender's task ends");
        assert!(sent.expect("sent").receipt.committed);
        let (mut received, mut turned_away) = (0, 0);
        for _ in 0..2 {
            match receiver.event(&cx).await {
                QuicListenEvent::Finished { result: Ok(_), .. } => received += 1,
                QuicListenEvent::Refused {
                    reason: QuicRefusal::Limit(TransferRefusal::Stopping),
                    ..
                } => turned_away += 1,
                other => panic!("{other:?}"),
            }
        }
        assert_eq!((received, turned_away), (1, 1));
        receiver.holds(&running);
        assert!(!receiver.inbox.join("late").exists());

        assert!(!receiver.task.is_finished());
        drop(elsewhere);
        // Nobody cancels it.
        let ended = timeout(cx.now(), PATIENCE, receiver.task.join(&cx)).await;
        let ended = ended.expect("the listener ends in time");
        assert!(matches!(ended, Ok(Ok(()))), "{ended:?}");
    });
}

#[test]
fn transfers_in_a_row_are_not_refused_with_one_place() {
    on_runtime(|cx, files| async move {
        let one = with_max_transfers(1);
        let mut receiver = Receiver::start(&cx, &files, one, QuicListenOptions::new()).await;
        for number in 0..50 {
            let file = source(&files, "a", &format!("file-{number}"), 3000);
            // The next sender starts as soon as this one has its receipt.
            send_file(&cx, receiver.address, &file).await.expect("sent");
        }
        for _ in 0..50 {
            receiver.finished(&cx).await.expect("received");
        }
        assert!(receiver.end(&cx).await.is_empty());
    });
}

#[test]
fn eight_clients_at_a_time_each_get_their_file_through() {
    on_runtime(|cx, files| async move {
        let eight = with_max_transfers(8);
        let mut receiver = Receiver::start(&cx, &files, eight, QuicListenOptions::new()).await;
        let sources: Vec<_> = (0..8)
            .map(|number| source(&files, "a", &format!("file-{number}"), 1024 * 1024))
            .collect();
        let sending: Vec<_> = sources
            .iter()
            .map(|file| start_sending(&cx, receiver.address, file))
            .collect();
        for mut sender in sending {
            let sent = sender.join(&cx).await.expect("the sender's task ends");
            assert!(sent.expect("sent").receipt.committed);
        }
        for _ in &sources {
            receiver.finished(&cx).await.expect("received");
        }
        for file in &sources {
            receiver.holds(file);
        }
        assert!(receiver.end(&cx).await.is_empty());
    });
}

#[test]
fn two_clients_with_one_name_leave_one_whole_file() {
    on_runtime(|cx, files| async move {
        let mut receiver = Receiver::start(&cx, &files, config(), QuicListenOptions::new()).await;
        let sources = [
            source(&files, "one", "same", 700_000),
            source(&files, "another", "same", 1_000_000),
        ];
        let sending = sources
            .each_ref()
            .map(|file| start_sending(&cx, receiver.address, file));
        for mut sender in sending {
            let sent = sender.join(&cx).await.expect("the sender's task ends");
            assert!(sent.expect("sent").receipt.committed);
        }
        for _ in &sources {
            receiver.finished(&cx).await.expect("received");
        }
        let received = std::fs::read(receiver.inbox.join("same")).expect("received file");
        let sent = sources.map(|file| std::fs::read(file).expect("source file"));
        assert!(sent.contains(&received), "{} bytes", received.len());
        assert!(receiver.end(&cx).await.is_empty());
    });
}

/// The files of [`tree`]. The first one is too large to travel in a pack with others.
const TREE: [(&str, usize); 3] = [("large", 1_500_000), ("small", 1000), ("inner/small", 1000)];

/// A folder `name` with the files of [`TREE`], every byte of them `byte`.
fn tree(files: &Path, name: &str, byte: u8) -> PathBuf {
    let root = files.join(byte.to_string()).join(name);
    std::fs::create_dir_all(root.join("inner")).expect("source folder");
    for (file, bytes) in TREE {
        std::fs::write(root.join(file), vec![byte; bytes]).expect("source file");
    }
    root
}

/// Sends `path` over TCP into `inbox`, both ends in one task.
fn start_sending_over_tcp(cx: &Cx, path: &Path, inbox: &Path) -> TaskHandle<bool> {
    let (path, inbox) = (path.to_path_buf(), inbox.to_path_buf());
    cx.spawn(move |cx| async move {
        let listener = TcpListener::bind(on_loopback(0)).await.expect("listener");
        let to = listener.local_addr().expect("address");
        let config = TransferConfig::default;
        let receiving = transport_tcp::receive_once(&cx, &listener, &inbox, config(), "receiver");
        let sending = transport_tcp::send_path(&cx, to, &path, config(), "sender");
        let (received, sent) =
            futures_lite::future::zip(erase_send(receiving), erase_send(sending)).await;
        received.expect("received").committed && sent.expect("sent").receipt.committed
    })
    .expect("TCP transfer")
}

#[test]
fn two_trees_with_one_name_do_not_mix() {
    on_runtime(|cx, files| async move {
        let mut receiver = Receiver::start(&cx, &files, config(), QuicListenOptions::new()).await;
        for name in ["quic-and-quic", "quic-and-tcp"] {
            let trees = [tree(&files, name, 1), tree(&files, name, 2)];
            // Both transfers wait for this turn with all their files, so they publish at once if
            // they do not take turns.
            let turn = publication::begin(&cx, &receiver.inbox, name).await;
            let turn = turn.expect("turn");
            let mut over_quic = vec![start_sending(&cx, receiver.address, &trees[0])];
            let mut over_tcp = Vec::new();
            if name == "quic-and-quic" {
                over_quic.push(start_sending(&cx, receiver.address, &trees[1]));
            } else {
                over_tcp.push(start_sending_over_tcp(&cx, &trees[1], &receiver.inbox));
            }
            let started = Instant::now();
            while publication::turns_wanted(&receiver.inbox, name) < 3 {
                assert!(started.elapsed() < PATIENCE, "{name}: nobody waits");
                crate::time::sleep(cx.now(), Duration::from_millis(2)).await;
            }
            let published = receiver.inbox.join(name);
            assert!(!published.exists(), "{name}");
            drop(turn);

            for mut sender in over_quic {
                let sent = sender.join(&cx).await.expect("the sender's task ends");
                assert!(sent.expect("sent").receipt.committed);
                receiver.finished(&cx).await.expect("received");
            }
            for mut transfer in over_tcp {
                assert!(transfer.join(&cx).await.expect("the transfer's task ends"));
            }
            let sources = TREE.map(|(file, bytes)| {
                let content = std::fs::read(published.join(file)).expect("received file");
                assert_eq!(content.len(), bytes, "{name}: {file}");
                assert!(
                    content.iter().all(|byte| *byte == content[0]),
                    "{name}: {file} is mixed"
                );
                content[0]
            });
            assert!(
                sources == [1; 3] || sources == [2; 3],
                "{name}: the files come from the trees {sources:?}"
            );
        }
        assert!(receiver.end(&cx).await.is_empty());
    });
}

#[test]
fn a_cancelled_sender_takes_no_other_transfer_with_it() {
    on_runtime(|cx, files| async move {
        let limit = TransferLimit::new(3, 3);
        let options = QuicListenOptions::new().with_transfer_limit(limit.clone());
        let mut receiver = Receiver::start(&cx, &files, config(), options).await;
        let inbox = receiver.inbox.clone();
        let names = || {
            let entries = std::fs::read_dir(&inbox).expect("inbox");
            let mut names: Vec<_> = entries
                .map(|entry| entry.expect("entry").file_name())
                .collect();
            names.sort();
            names
        };

        // No transfer can end before its turn, so all three run when one is cancelled.
        let mut turns = Vec::new();
        for name in ["cancelled", "one", "two"] {
            turns.push(publication::begin(&cx, &inbox, name).await.expect("turn"));
        }
        let sources =
            ["cancelled", "one", "two"].map(|name| source(&files, "a", name, 1024 * 1024));
        let [mut cancelled, one, two] = sources
            .each_ref()
            .map(|file| start_sending(&cx, receiver.address, file));
        let started = Instant::now();
        while names().len() < 3 {
            assert!(
                started.elapsed() < PATIENCE,
                "staging folders: {:?}",
                names()
            );
            crate::time::sleep(cx.now(), Duration::from_millis(2)).await;
        }
        assert_eq!(limit.running(), 3);
        cancelled.abort();
        let ended = cancelled.join(&cx).await;
        assert!(!matches!(ended, Ok(Ok(_))), "{ended:?}");

        turns.truncate(1);
        for mut sender in [one, two] {
            let sent = sender.join(&cx).await.expect("the sender's task ends");
            assert!(sent.expect("sent").receipt.committed);
        }
        // The receiver may notice earlier or later that the third sender is gone.
        let (mut whole, mut failed) = (0, 0);
        while whole < 2 {
            match receiver.finished(&cx).await {
                Ok(_) => whole += 1,
                Err(_) => failed += 1,
            }
        }
        receiver.holds(&sources[1]);
        receiver.holds(&sources[2]);
        failed += receiver.end(&cx).await.len();
        assert_eq!(failed, 1);
        assert_eq!(limit.running(), 0);
        assert_eq!(names(), ["one", "two"]);
    });
}

#[test]
fn a_cancelled_listener_ends_its_clients_first() {
    on_runtime(|cx, files| async move {
        let options = QuicListenOptions::new().with_first_frame_timeout(PATIENCE);
        let receiver = Receiver::start(&cx, &files, config(), options).await;
        let mut clients = Vec::new();
        for _ in 0..3 {
            clients.push(silent_client(&cx, receiver.address).await);
        }
        let ended = receiver.end(&cx).await;
        assert_eq!(ended.len(), 3, "{ended:?}");
        for event in ended {
            assert!(
                matches!(
                    event,
                    QuicListenEvent::Finished {
                        result: Err(QuicTransportError::Cancelled),
                        ..
                    }
                ),
                "{event:?}"
            );
        }
        drop(clients);
    });
}

#[test]
fn unreadable_first_packets_only_delay_new_clients() {
    on_runtime(|cx, files| async move {
        let mut short = config();
        short.handshake_timeout = Duration::from_secs(2);
        let mut receiver = Receiver::start(&cx, &files, short, QuicListenOptions::new()).await;
        let sockets: Vec<_> = (0..MAX_ARRIVALS_PER_SOURCE as u8 + 4)
            .map(|number| {
                let socket = UdpSocket::bind(on_loopback(0)).expect("socket");
                let packet = unreadable_initial(number);
                socket.send_to(&packet, receiver.address).expect("sent");
                (socket, packet)
            })
            .collect();
        let file = source(&files, "a", "file", 1000);
        let mut sender = start_sending(&cx, receiver.address, &file);

        // The four above the limit got no task, so there is nothing to report about them.
        for _ in 0..MAX_ARRIVALS_PER_SOURCE {
            let ended = receiver.finished(&cx).await;
            assert!(
                matches!(
                    ended,
                    Err(QuicTransportError::Timeout {
                        operation: "quic server accept handshake",
                        ..
                    })
                ),
                "{ended:?}"
            );
        }
        let sent = sender.join(&cx).await.expect("the sender's task ends");
        assert!(sent.expect("sent").receipt.committed);
        receiver.finished(&cx).await.expect("received");
        receiver.holds(&file);

        // A late copy from a client that is gone starts nothing, nor does a stray data packet.
        let (socket, packet) = &sockets[0];
        for packet in [&packet[..], &[0x40; 100]] {
            socket.send_to(packet, receiver.address).expect("sent");
        }
        let second = source(&files, "b", "second", 1000);
        send_file(&cx, receiver.address, &second)
            .await
            .expect("sent");
        receiver.finished(&cx).await.expect("received");
        assert!(receiver.end(&cx).await.is_empty());
    });
}

/// What the first socket still reports instead of receiving.
type ReceiveErrors = Arc<Mutex<VecDeque<io::Error>>>;

#[test]
fn a_lost_socket_ends_its_transfers_and_comes_back_at_the_same_port() {
    on_runtime(|cx, files| async move {
        let first = Arc::new(Mutex::new(None::<ReceiveErrors>));
        let shown = Arc::clone(&first);
        let bind = move |cx: Cx, addr: SocketAddr| {
            let first = Arc::clone(&first);
            async move {
                let endpoint = native_link::bind_server_endpoint(&cx, addr).await?;
                first
                    .lock()
                    .get_or_insert_with(|| endpoint.injected_receive_errors());
                Ok(endpoint)
            }
        };
        let options = QuicListenOptions::new().with_first_frame_timeout(PATIENCE);
        let mut receiver = Receiver::start_with(&cx, &files, config(), options, bind).await;
        let silent = silent_client(&cx, receiver.address).await;

        // One failure less than it takes: a file still gets through afterwards.
        let errors = shown.lock().take().expect("the first socket");
        let planted = || io::Error::other("planted");
        let wake = UdpSocket::bind(on_loopback(0)).expect("socket");
        let limit = MAX_CONSECUTIVE_RECEIVE_FAILURES;
        errors.lock().extend((1..limit).map(|_| planted()));
        let file = source(&files, "a", "between", 1000);
        send_file(&cx, receiver.address, &file).await.expect("sent");
        receiver.finished(&cx).await.expect("received");

        errors.lock().extend((0..limit).map(|_| planted()));
        wake.send_to(b"wake", receiver.address).expect("sent");
        match receiver.event(&cx).await {
            QuicListenEvent::SocketLost(error) => assert!(error.contains("planted"), "{error}"),
            other => panic!("the socket is not lost: {other:?}"),
        }
        // Now somebody else has the port for a while.
        let held = Instant::now();
        let holder = loop {
            match UdpSocket::bind(receiver.address) {
                Ok(holder) => break Some(holder),
                // The transfer that is being ended still sends from it, or the listener has
                // already come back.
                Err(_) if held.elapsed() < Duration::from_millis(500) => yield_now().await,
                Err(_) => break None,
            }
        };
        let ended = receiver.finished(&cx).await.expect_err("the silent client");
        assert_eq!(
            ended.to_string(),
            "native QUIC error: udp endpoint: I/O error: planted"
        );
        crate::time::sleep(cx.now(), Duration::from_millis(400)).await;
        drop(holder);
        assert_eq!(receiver.listening(&cx).await, receiver.address);
        let file = source(&files, "a", "again", 1000);
        send_file(&cx, receiver.address, &file).await.expect("sent");
        receiver.finished(&cx).await.expect("received");
        receiver.holds(&file);
        assert!(receiver.end(&cx).await.is_empty());
        drop(silent);
    });
}

#[test]
fn a_socket_that_does_not_come_back_ends_the_listener_after_a_minute() {
    let clock = Arc::new(VirtualClock::new());
    let timers = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let runtime = RuntimeBuilder::caller_driven()
        .with_timer_driver(timers.clone())
        .build()
        .expect("runtime");
    let files = tempfile::tempdir().expect("inbox");
    let inbox = files.path().to_path_buf();
    let binds = Arc::new(AtomicUsize::new(0));
    let tries = Arc::clone(&binds);
    let first = Arc::new(Mutex::new(None::<ReceiveErrors>));
    let shown = Arc::clone(&first);
    let events = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&events);
    let listener = runtime.handle().spawn(async move {
        let bind = move |cx: Cx, addr: SocketAddr| {
            let first = Arc::clone(&first);
            let number = tries.fetch_add(1, Ordering::Relaxed);
            async move {
                if number > 0 {
                    return Err(io::Error::from(io::ErrorKind::AddrInUse).into());
                }
                let endpoint = native_link::bind_server_endpoint(&cx, addr).await?;
                *first.lock() = Some(endpoint.injected_receive_errors());
                Ok(endpoint)
            }
        };
        let cx = Cx::current().expect("context");
        let on_event = move |event| seen.lock().push(event);
        let (peer_id, options) = ("receiver".to_string(), QuicListenOptions::new());
        let addr = on_loopback(0);
        erase_send(listen_with(
            &cx,
            addr,
            inbox,
            config(),
            peer_id,
            options,
            on_event,
            bind,
        ))
        .await
    });
    let run = || {
        for _ in 0..20 {
            runtime.block_on(yield_now());
        }
    };
    while events.lock().is_empty() {
        run();
    }

    // Three idle minutes are no failure. Nothing even waits for the time to pass.
    run();
    assert_eq!(timers.next_deadline(), None);
    clock.advance(180 * 1_000_000_000);
    assert_eq!(timers.process_timers(), 0);
    run();
    assert!(!listener.is_finished());
    let address = match &events.lock()[..] {
        [QuicListenEvent::Listening(address)] => *address,
        other => panic!("{other:?}"),
    };

    let errors = shown.lock().take().expect("the first socket");
    let planted = (0..MAX_CONSECUTIVE_RECEIVE_FAILURES).map(|_| io::Error::other("planted"));
    errors.lock().extend(planted);
    let wake = UdpSocket::bind(on_loopback(0)).expect("socket");
    wake.send_to(b"wake", address).expect("sent");
    let started = Instant::now();
    let mut lost_at = None;
    while !listener.is_finished() {
        assert!(started.elapsed() < PATIENCE, "the listener does not end");
        run();
        if lost_at.is_none() && events.lock().len() > 1 {
            lost_at = Some(clock.now());
        }
        if let Some(next) = timers.next_deadline() {
            clock.advance_to(next);
            let _ = timers.process_timers();
        }
    }
    let gave_up_after = clock
        .now()
        .duration_since(lost_at.expect("the socket is lost"));
    let gave_up_after = Duration::from_nanos(gave_up_after);
    assert!(
        (REBIND_LIMIT..REBIND_LIMIT + Duration::from_secs(1)).contains(&gave_up_after),
        "{gave_up_after:?}"
    );
    let ended = runtime.block_on(listener);
    assert!(
        matches!(&ended, Err(QuicTransportError::Io(error))
            if error.kind() == io::ErrorKind::AddrInUse),
        "{ended:?}"
    );
    // The pauses are 0.1, 0.2, 0.4, 0.8, 1.6 and 3.2 seconds, then 5 seconds ten times, and what
    // is left of the minute.
    assert_eq!(binds.load(Ordering::Relaxed), 1 + 6 + 10 + 1);
    assert!(
        matches!(
            events.lock()[..],
            [
                QuicListenEvent::Listening(_),
                QuicListenEvent::SocketLost(_)
            ]
        ),
        "{:?}",
        events.lock()
    );
}

#[test]
fn a_refusal_reaches_the_sender_of_a_finished_handshake() {
    on_runtime(|cx, files| async move {
        let endpoint = native_link::bind_server_endpoint(&cx, on_loopback(0)).await;
        let endpoint = endpoint.expect("endpoint");
        let address = endpoint.local_addr();
        let inbox = files.clone();
        let mut receiver = cx
            .spawn(move |cx| async move {
                let terms = std::future::ready(ClientTerms {
                    refusal: Some(QuicRefusal::AddressInUse.message()),
                    ..ClientTerms::default()
                });
                let (config, options) = (config(), QuicReceiveOptions::new());
                erase_send(native_link::receive_client(
                    &cx, endpoint, &inbox, &config, "receiver", options, terms,
                ))
                .await
            })
            .expect("receiver task");
        let file = source(&files, "a", "file", 1000);
        let results = [
            send_file(&cx, address, &file).await.err(),
            receiver.join(&cx).await.expect("receiver ends").err(),
        ];
        for result in results {
            assert!(
                matches!(&result, Some(QuicTransportError::HandshakeRejected(reason))
                    if reason.contains("busy: another transfer uses the same address and port")),
                "{result:?}"
            );
        }
        assert!(!files.join("file").exists());
    });
}

#[test]
fn only_the_first_packet_of_an_atp_client_is_one() {
    let id = ConnectionId::new(&[7; 8]).expect("connection ID");
    assert_eq!(first_packet_of(&unreadable_initial(7)), Some(id));
    let changed = |at: usize, byte: u8| {
        let mut packet = unreadable_initial(7);
        packet[at] = byte;
        first_packet_of(&packet)
    };
    assert_eq!(changed(0, 0xe3), None, "a handshake packet");
    assert_eq!(changed(0, 0x43), None, "a data packet");
    assert_eq!(changed(4, 2), None, "another version");
    assert_eq!(changed(6, 0), None, "the connection ID of another protocol");
    assert_eq!(first_packet_of(&unreadable_initial(7)[..20]), None);
    assert_eq!(first_packet_of(&[]), None);
}
