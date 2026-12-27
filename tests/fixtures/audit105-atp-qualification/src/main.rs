#![recursion_limit = "256"]

//! A tool for finding bottlenecks in the ATP transports (issue #105).
//!
//! It runs ATP over TCP with TLS 1.3, over QUIC, and with authenticated symbols
//! from one and from three donors in one process, over the loopback device or
//! through a proxy that adds a rate, a queue, a delay and losses. It compares
//! the SHA-256 of every received file with the source, and it checks that three
//! donors survive the loss of one and that an altered copy is refused.
//!
//! What it does not say:
//!
//! - It is no comparison with rsync. The rsync rows are local copies: they cross
//!   no network and encrypt nothing. A claim against rsync needs
//!   `scripts/atp_bench/matrix_bench.sh` (see "Benchmarking ATP" in AGENTS.md).
//! - The delay of the TCP rows is added behind a proxy that ends the connection,
//!   so the congestion control of the sender never sees it. The symbol rows are
//!   measured on the open loopback device only.
//! - A sender and a receiver that differ in version are not measured here.
//!
//! Run it with `cargo run --release -- [ROUNDS]`. The exit code is 0 only when
//! every round of every row and both donor checks have succeeded.
//! `--plant failing-round` and `--plant late-cut` plant a fault each, and then
//! the run has to fail. `cargo test` runs the checks of the tool itself.

use std::collections::BTreeMap;
use std::io::{BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use asupersync::atp::object::{ContentId, MetadataPolicy, ObjectId};
use asupersync::bytes::BytesMut;
use asupersync::codec::Decoder;
use asupersync::cx::Cx;
use asupersync::net;
use asupersync::net::atp::bonding::{BondTransferDescriptor, derive_bonded_descriptor};
use asupersync::net::atp::protocol::{AtpFrameCodec, FrameType};
use asupersync::net::atp::transport_common::FilterSet;
use asupersync::net::atp::transport_common::codec::CompressionMode;
use asupersync::net::atp::transport_common::streaming::EntryDigest;
use asupersync::net::atp::transport_quic::native_link::{
    QuicClientTls, QuicServerTls, receive_on_endpoint_with_options,
};
use asupersync::net::atp::transport_quic::{
    QuicConfig, QuicReceiveOptions, QuicSendLimiterReport, QuicSendOptions,
    send_path_with_options_and_limiter_report,
};
use asupersync::net::atp::transport_rq::{
    BondedDonateReport, BondedReceiveReport, RqConfig, RqReceiveOptions, donate_bonded,
    donate_bonded_over_control, receive_bonded_with_options, receive_once,
    send_path as rq_send_path,
};
use asupersync::net::atp::transport_tcp::{
    SendOptions as TcpSendOptions, TransferConfig, receive_stream_with_outcome,
    send_path_with_connector,
};
use asupersync::net::quic_native::handshake_driver::{
    ATP_QUIC_ALPN, client_config as quic_client_tls_cfg, server_config as quic_server_tls_cfg,
};
use asupersync::net::quic_native::{QuicUdpEndpoint, QuicUdpEndpointConfig};
use asupersync::runtime::RuntimeBuilder;
use asupersync::security::SecurityContext;
use asupersync::tls::{TlsAcceptor, TlsConnector};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sha2::{Digest, Sha256};

const LEAF_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBwTCCAWigAwIBAgIUTQyiZ96ufyKHVqRYRZBXpRQABGMwCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMYXRwcS10ZXN0LWNhMCAXDTI2MDYxNjA1MTYyM1oYDzIxMjYw\n\
NTIzMDUxNjIzWjAUMRIwEAYDVQQDDAlhdHBxLXRlc3QwWTATBgcqhkjOPQIBBggq\n\
hkjOPQMBBwNCAASqge/wCghqQ7mK2i0YFNQQqYuxtyBbxlDvlrJDWhuXLXcrwcK4\n\
eQkpN3QBVt6JLUpAuYpUrQYUSL28G0cYl4hdo4GSMIGPMBoGA1UdEQQTMBGCCWxv\n\
Y2FsaG9zdIcEfwAAATATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAA\n\
MA4GA1UdDwEB/wQEAwIHgDAdBgNVHQ4EFgQUTWWIxYJyvXlJNVcDd8An36rhuMQw\n\
HwYDVR0jBBgwFoAUG872eUJJNl9C6SZHmR9sCRNzvtYwCgYIKoZIzj0EAwIDRwAw\n\
RAIgOkNWPyvljX7zxCWN9sJ/rpX7XV5ubXvNrPdV70sF8oECIGtMuJr6XEmcump1\n\
YuX2YYZ2gAU6aNU/up/PediXcN5u\n\
-----END CERTIFICATE-----\n";

const LEAF_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpE59cRbMDhBIZaha\n\
UPAvB8O86PWbkhxy/8cx/FrSa1ShRANCAASqge/wCghqQ7mK2i0YFNQQqYuxtyBb\n\
xlDvlrJDWhuXLXcrwcK4eQkpN3QBVt6JLUpAuYpUrQYUSL28G0cYl4hd\n\
-----END PRIVATE KEY-----\n";

const CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBlDCCATugAwIBAgIUYOTxo/FMMZjqCnJT+IDmJ2BNux0wCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMYXRwcS10ZXN0LWNhMCAXDTI2MDYxNjA1MTYyM1oYDzIxMjYw\n\
NTIzMDUxNjIzWjAXMRUwEwYDVQQDDAxhdHBxLXRlc3QtY2EwWTATBgcqhkjOPQIB\n\
BggqhkjOPQMBBwNCAASAsNg5paEJFgZwYGu7aCzsZYPyDyjzzcT7fi3O5JHGW0xA\n\
pTqjgqykWTDkyfwdITXWXIfrx2D2+QwoGXOV4OFSo2MwYTAdBgNVHQ4EFgQUG872\n\
eUJJNl9C6SZHmR9sCRNzvtYwHwYDVR0jBBgwFoAUG872eUJJNl9C6SZHmR9sCRNz\n\
vtYwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwID\n\
RwAwRAIgFLcs0Qdsy190QfKzpvLj28srfpw6wZ2PURF20N+twm8CIFZMWnG65VsE\n\
WkX8ykcdUfalGtZ1XFOTo+aaWs+3gyI1\n\
-----END CERTIFICATE-----\n";

fn parse_cert(pem: &str) -> CertificateDer<'static> {
    CertificateDer::pem_reader_iter(&mut BufReader::new(pem.as_bytes()))
        .next()
        .expect("cert")
        .expect("valid cert")
}

fn parse_key(pem: &str) -> PrivateKeyDer<'static> {
    PrivateKeyDer::pem_reader_iter(&mut BufReader::new(pem.as_bytes()))
        .next()
        .transpose()
        .expect("read key")
        .expect("valid key")
}

#[allow(deprecated)]
fn make_tcp_tls_connector() -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(parse_cert(CA_CERT_PEM)).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    TlsConnector::new(cfg)
}

#[allow(deprecated)]
fn make_tcp_tls_acceptor() -> TlsAcceptor {
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![parse_cert(LEAF_CERT_PEM)], parse_key(LEAF_KEY_PEM))
    .unwrap();
    TlsAcceptor::new(cfg)
}

fn make_quic_client_tls() -> QuicClientTls {
    QuicClientTls {
        server_name: ServerName::try_from("localhost").unwrap(),
        config: quic_client_tls_cfg(vec![parse_cert(CA_CERT_PEM)], vec![ATP_QUIC_ALPN.to_vec()])
            .unwrap(),
    }
}

fn make_quic_server_tls() -> QuicServerTls {
    QuicServerTls {
        config: quic_server_tls_cfg(
            vec![parse_cert(LEAF_CERT_PEM)],
            parse_key(LEAF_KEY_PEM),
            vec![ATP_QUIC_ALPN.to_vec()],
        )
        .unwrap(),
    }
}

fn run_mt<F, Fut, T>(workers: usize, f: F) -> T
where
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let rt = RuntimeBuilder::multi_thread()
        .worker_threads(workers)
        .enable_platform_reactor(true)
        .build()
        .expect("runtime");
    let handle = rt.handle();
    rt.block_on(handle.spawn(async move {
        let cx = Cx::current().expect("cx");
        f(cx).await
    }))
}

/// Starts a receiver and returns when it listens.
fn start_receiver<F, Fut, T>(f: F) -> Result<(JoinHandle<Result<T, String>>, SocketAddr), String>
where
    F: FnOnce(Cx, Sender<SocketAddr>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<T, String>> + Send + 'static,
    T: Send + 'static,
{
    let (listening, address) = mpsc::channel();
    let receiver = thread::spawn(move || run_mt(2, move |cx| f(cx, listening)));
    match address.recv() {
        Ok(address) => Ok((receiver, address)),
        Err(_) => Err(match receiver.join() {
            Ok(Err(error)) => error,
            _ => "the receiver ended before it listened".to_string(),
        }),
    }
}

fn joined<T>(what: &str, thread: JoinHandle<Result<T, String>>) -> Result<T, String> {
    thread
        .join()
        .map_err(|_| format!("{what} panicked"))?
        .map_err(|error| format!("{what}: {error}"))
}

fn pseudo_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let bytes = x.to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

type Digests = BTreeMap<PathBuf, [u8; 32]>;

/// Relative path and SHA-256 of every file below `root`.
fn digests(root: &Path) -> std::io::Result<Digests> {
    let mut found = Digests::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            if path.is_dir() {
                directories.push(path);
            } else {
                let name = path.strip_prefix(root).expect("below the root");
                let digest = Sha256::digest(std::fs::read(&path)?).into();
                found.insert(name.to_path_buf(), digest);
            }
        }
    }
    Ok(found)
}

// ---------------------------------------------------------------------------
// The simulated path
// ---------------------------------------------------------------------------

/// What each direction of a path does to the bytes.
#[derive(Clone, Copy)]
struct Shape {
    one_way_delay: Duration,
    /// `None` passes everything on at once and has no queue.
    bytes_per_second: Option<u64>,
    /// The most that may wait for the link. More stops a TCP sender. A UDP
    /// packet that finds no room is dropped, as a router does it.
    queue_bytes: u64,
    /// Drops UDP packets on the way to the receiver.
    lose_one_in: Option<u64>,
}

impl Shape {
    const OPEN: Self = Self {
        one_way_delay: Duration::ZERO,
        bytes_per_second: None,
        queue_bytes: 0,
        lose_one_in: None,
    };

    fn is_open(&self) -> bool {
        self.one_way_delay.is_zero() && self.bytes_per_second.is_none()
    }

    /// The first packets pass, so that a handshake is not what is measured.
    fn loses(&self, packet: u64) -> bool {
        self.lose_one_in
            .is_some_and(|every| packet > 12 && packet.is_multiple_of(every))
    }
}

/// One direction of a path: a link with a rate, a queue before it and a delay
/// behind it.
struct Link {
    shape: Shape,
    /// When everything that has entered so far has left the queue.
    idle_at: Instant,
}

impl Link {
    fn new(shape: Shape, now: Instant) -> Self {
        Self {
            shape,
            idle_at: now,
        }
    }

    fn time_for(&self, bytes: u64) -> Duration {
        self.shape.bytes_per_second.map_or(Duration::ZERO, |rate| {
            Duration::from_secs_f64(bytes as f64 / rate as f64)
        })
    }

    /// How long it takes until the queue has room for `bytes` more.
    fn until_room(&self, now: Instant, bytes: u64) -> Duration {
        let room = self
            .time_for(self.shape.queue_bytes)
            .saturating_sub(self.time_for(bytes));
        self.idle_at
            .saturating_duration_since(now)
            .saturating_sub(room)
    }

    /// Takes `bytes` that enter now and returns when they arrive.
    fn pass(&mut self, now: Instant, bytes: u64) -> Instant {
        self.idle_at = self.idle_at.max(now) + self.time_for(bytes);
        self.idle_at + self.shape.one_way_delay
    }
}

type Arrival = (Instant, Vec<u8>);

/// Hands over each arrival when it is due, in a thread of its own.
fn deliver_when_due(
    mut hand_over: impl FnMut(&[u8]) -> bool + Send + 'static,
) -> (Sender<Arrival>, JoinHandle<()>) {
    let (queue, arrivals) = mpsc::channel::<Arrival>();
    let delivery = thread::spawn(move || {
        for (due, bytes) in arrivals {
            thread::sleep(due.saturating_duration_since(Instant::now()));
            if !hand_over(&bytes) {
                return;
            }
        }
    });
    (queue, delivery)
}

/// Carries one TCP connection over a path and counts its bytes. The proxy ends
/// the connection of the sender, so the sender's congestion control never sees
/// the delay. It feels the rate, because a full queue stops the reading.
struct TcpProxy {
    address: SocketAddr,
    wire: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    streams: Arc<Mutex<Vec<TcpStream>>>,
}

impl TcpProxy {
    fn spawn(target: SocketAddr, shape: Shape) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = Self {
            address: listener.local_addr().unwrap(),
            wire: Arc::default(),
            stop: Arc::default(),
            streams: Arc::default(),
        };
        let wire = Arc::clone(&proxy.wire);
        let stop = Arc::clone(&proxy.stop);
        let streams = Arc::clone(&proxy.streams);
        thread::spawn(move || {
            let Ok((client, _)) = listener.accept() else {
                return;
            };
            if stop.load(Ordering::Acquire) {
                return;
            }
            let Ok(server) = TcpStream::connect(target) else {
                return;
            };
            for stream in [&client, &server] {
                stream.set_nodelay(true).unwrap();
                streams.lock().unwrap().push(stream.try_clone().unwrap());
            }
            let back = (server.try_clone().unwrap(), client.try_clone().unwrap());
            let back_wire = Arc::clone(&wire);
            thread::spawn(move || tcp_direction(back.0, back.1, shape, &back_wire));
            tcp_direction(client, server, shape, &wire);
        });
        proxy
    }

    fn wire_bytes(&self) -> u64 {
        self.wire.load(Ordering::Acquire)
    }
}

impl Drop for TcpProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for stream in self.streams.lock().unwrap().iter() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        // Ends an accept that is still waiting.
        let _ = TcpStream::connect(self.address);
    }
}

fn tcp_direction(mut from: TcpStream, mut to: TcpStream, shape: Shape, wire: &AtomicU64) {
    let mut buffer = vec![0u8; 16 * 1024];
    if shape.is_open() {
        while let Ok(length @ 1..) = from.read(&mut buffer) {
            wire.fetch_add(length as u64, Ordering::AcqRel);
            if to.write_all(&buffer[..length]).is_err() {
                return;
            }
        }
        let _ = to.shutdown(Shutdown::Write);
        return;
    }
    let mut writer = to.try_clone().unwrap();
    let (queue, delivery) = deliver_when_due(move |bytes| writer.write_all(bytes).is_ok());
    let mut link = Link::new(shape, Instant::now());
    while let Ok(length @ 1..) = from.read(&mut buffer) {
        wire.fetch_add(length as u64, Ordering::AcqRel);
        thread::sleep(link.until_room(Instant::now(), length as u64));
        let due = link.pass(Instant::now(), length as u64);
        if queue.send((due, buffer[..length].to_vec())).is_err() {
            return;
        }
    }
    drop(queue);
    let _ = delivery.join();
    let _ = to.shutdown(Shutdown::Write);
}

/// Carries the packets between one sender and `target` over a path. Each
/// direction reads and delivers in threads of its own, so an acknowledgement
/// never waits for a packet of the other direction.
struct UdpProxy {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    seen: Arc<Packets>,
}

#[derive(Default)]
struct Packets {
    wire: AtomicU64,
    lost: AtomicU64,
    overflowed: AtomicU64,
}

impl UdpProxy {
    fn spawn(target: SocketAddr, shape: Shape) -> Self {
        let sockets = [(), ()].map(|()| {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            // As large as those of the endpoints, so that the proxy itself
            // loses nothing. The system may grant less.
            let options = socket2::SockRef::from(&socket);
            let _ = options.set_recv_buffer_size(16 * 1024 * 1024);
            let _ = options.set_send_buffer_size(16 * 1024 * 1024);
            // Only bounds how late a thread sees that the proxy has ended.
            socket
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            Arc::new(socket)
        });
        let [front, back] = sockets;
        let proxy = Self {
            address: front.local_addr().unwrap(),
            stop: Arc::default(),
            seen: Arc::default(),
        };
        let sender = Arc::new(OnceLock::new());

        let (from, to) = (Arc::clone(&front), Arc::clone(&back));
        let known = Arc::clone(&sender);
        proxy.direction(
            from,
            shape,
            move |peer| {
                known.get_or_init(|| peer);
            },
            move |packet| {
                let _ = to.send_to(packet, target);
            },
        );
        proxy.direction(
            back,
            Shape {
                lose_one_in: None,
                ..shape
            },
            |_| {},
            move |packet| {
                if let Some(sender) = sender.get() {
                    let _ = front.send_to(packet, *sender);
                }
            },
        );
        proxy
    }

    fn direction(
        &self,
        from: Arc<UdpSocket>,
        shape: Shape,
        note_peer: impl Fn(SocketAddr) + Send + 'static,
        hand_over: impl Fn(&[u8]) + Send + Sync + 'static,
    ) {
        let stop = Arc::clone(&self.stop);
        let seen = Arc::clone(&self.seen);
        thread::spawn(move || {
            let hand_over = Arc::new(hand_over);
            let later = Arc::clone(&hand_over);
            let (queue, _delivery) = deliver_when_due(move |packet| {
                later(packet);
                true
            });
            let mut link = Link::new(shape, Instant::now());
            let mut buffer = vec![0u8; 65_536];
            let mut packets = 0u64;
            while !stop.load(Ordering::Acquire) {
                let Ok((length, peer)) = from.recv_from(&mut buffer) else {
                    continue;
                };
                note_peer(peer);
                packets += 1;
                seen.wire.fetch_add(length as u64, Ordering::AcqRel);
                let packet = &buffer[..length];
                let now = Instant::now();
                if shape.loses(packets) {
                    seen.lost.fetch_add(1, Ordering::AcqRel);
                } else if shape.is_open() {
                    hand_over(packet);
                } else if link.until_room(now, length as u64).is_zero() {
                    let _ = queue.send((link.pass(now, length as u64), packet.to_vec()));
                } else {
                    seen.overflowed.fetch_add(1, Ordering::AcqRel);
                }
            }
        });
    }
}

impl Drop for UdpProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

// ---------------------------------------------------------------------------
// The transports
//
// Every clock starts when the receiver listens and the path is up, right before
// the first sender starts, and stops when each sender has the receiver's proof.
// ---------------------------------------------------------------------------

struct Workload {
    name: &'static str,
    /// The file or directory to send, alone in its parent.
    source: PathBuf,
    bytes: u64,
    /// What the receiver has already under the same name.
    known: Option<Vec<u8>>,
    digests: Digests,
}

impl Workload {
    fn new(name: &'static str, source: PathBuf, known: Option<Vec<u8>>) -> std::io::Result<Self> {
        let parent = source.parent().expect("a source has a parent");
        let digests = digests(parent)?;
        let mut bytes = 0;
        for file in digests.keys() {
            bytes += std::fs::metadata(parent.join(file))?.len();
        }
        Ok(Self {
            name,
            source,
            bytes,
            known,
            digests,
        })
    }

    fn is_delta(&self) -> bool {
        self.known.is_some()
    }
}

struct Regime {
    name: &'static str,
    shape: Shape,
}

struct Sample {
    wall: Duration,
    /// Bytes on the wire and where the number comes from.
    wire: Option<(u64, &'static str)>,
    notes: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Tcp,
    Quic,
    Symbols { donors: u32 },
    LocalCopy,
}

impl Transport {
    const ALL: [Self; 5] = [
        Self::Tcp,
        Self::Quic,
        Self::Symbols { donors: 1 },
        Self::Symbols { donors: 3 },
        Self::LocalCopy,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "atp-tcp-tls13",
            Self::Quic => "atp-quic-tls13",
            Self::Symbols { donors: 1 } => "atp-rq-auth",
            Self::Symbols { .. } => "atp-rq-auth-bonded-3",
            Self::LocalCopy => "rsync (local copy, no network)",
        }
    }

    /// Why this transport has no row for this combination.
    fn not_measured(self, workload: &Workload, regime: &Regime) -> Option<&'static str> {
        match self {
            Self::Tcp if regime.shape.lose_one_in.is_some() => {
                Some("a proxy in user space cannot lose a TCP segment")
            }
            Self::Symbols { .. } if !regime.shape.is_open() => {
                Some("its symbols do not pass through a proxy")
            }
            Self::Symbols { donors: 2.. } if workload.is_delta() || workload.digests.len() > 1 => {
                Some("several donors are measured with one whole file")
            }
            Self::LocalCopy if !regime.shape.is_open() => Some("a local copy uses no path"),
            _ => None,
        }
    }

    fn run(self, workload: &Workload, shape: Shape, destination: &Path) -> Result<Sample, String> {
        match self {
            Self::Tcp => over_tcp(workload, shape, destination),
            Self::Quic => over_quic(workload, shape, destination),
            Self::Symbols { donors: 1 } => as_symbols(workload, destination),
            Self::Symbols { donors } => from_donors(workload, destination, donors),
            Self::LocalCopy => local_copy(workload, destination),
        }
    }
}

fn over_tcp(workload: &Workload, shape: Shape, destination: &Path) -> Result<Sample, String> {
    let config = TransferConfig {
        metadata_policy: MetadataPolicy::portable(),
        enable_delta: workload.is_delta(),
        ..TransferConfig::default()
    };
    let destination = destination.to_path_buf();
    let receive_config = config.clone();
    let (receiver, address) = start_receiver(move |cx, listening| async move {
        let listener = net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind: {e}"))?;
        let _ = listening.send(listener.local_addr().unwrap());
        let (stream, peer) = listener
            .accept()
            .await
            .map_err(|e| format!("accept: {e}"))?;
        let stream = make_tcp_tls_acceptor()
            .accept(stream)
            .await
            .map_err(|e| format!("tls accept: {e}"))?;
        let outcome =
            receive_stream_with_outcome(&cx, stream, peer, &destination, receive_config, "recv")
                .await
                .map_err(|e| format!("{e:?}"))?;
        committed(outcome.report.committed)
    })?;
    let proxy = TcpProxy::spawn(address, shape);
    let address = proxy.address;
    let source = workload.source.clone();

    let started = Instant::now();
    run_mt(2, move |cx| async move {
        send_path_with_connector(
            &cx,
            async move {
                let raw = net::TcpStream::connect(address).await?;
                let stream = make_tcp_tls_connector()
                    .connect("localhost", raw)
                    .await
                    .map_err(|e| std::io::Error::other(format!("tls connect: {e}")))?;
                Ok((stream, address))
            },
            &source,
            config,
            "send",
            &FilterSet::default(),
            TcpSendOptions::new().with_compression(CompressionMode::Off),
            |_, _| {},
        )
        .await
        .map_err(|e| format!("sender: {e:?}"))
    })?;
    let wall = started.elapsed();
    joined("receiver", receiver)?;
    Ok(Sample {
        wall,
        wire: Some((proxy.wire_bytes(), "counted")),
        notes: String::new(),
    })
}

fn committed(committed: bool) -> Result<(), String> {
    committed
        .then_some(())
        .ok_or_else(|| "the receiver did not commit".to_string())
}

fn format_limiter(lim: &QuicSendLimiterReport) -> String {
    format!(
        "pacing_ms={:.1} cwnd_ms={:.1} credit_ms={:.1} unacked_ms={:.1} queue_ms={:.1} rwin_ms={:.1} peak_unacked={}B retx_B={} retx_batches={} lost_pkts={} pto={} rtprop_us={:?} bw_MBs={:.1} cap={}B peak_win={:?}",
        lim.pacing.micros as f64 / 1000.0,
        lim.cwnd.micros as f64 / 1000.0,
        lim.stream_credit.micros as f64 / 1000.0,
        lim.unacked_guard.micros as f64 / 1000.0,
        lim.send_queue.micros as f64 / 1000.0,
        lim.receiver_window.micros as f64 / 1000.0,
        lim.peak_stream_unacked_bytes,
        lim.retransmitted_stream_bytes,
        lim.retransmit_batches,
        lim.lost_packets,
        lim.pto_count,
        lim.path_rtprop_micros,
        lim.path_bottleneck_bytes_per_s as f64 / (1024.0 * 1024.0),
        lim.unacked_admission_cap_bytes,
        lim.peak_stream_send_window_bytes,
    )
}

fn over_quic(workload: &Workload, shape: Shape, destination: &Path) -> Result<Sample, String> {
    let delta = workload.is_delta();
    let mut config = QuicConfig::default().use_transport_authenticated_symbols();
    if delta {
        config = config.with_delta_control_auth(SecurityContext::for_testing(0xA105_D317));
    }
    config.metadata_policy = MetadataPolicy::portable();
    config.enable_delta = delta;
    config.idle_timeout = Duration::from_secs(30);
    config.accept_timeout = Duration::from_secs(30);
    config.handshake_timeout = Duration::from_secs(30);
    let destination = destination.to_path_buf();
    let mut receive_config = config.clone();
    receive_config.server_tls = Some(make_quic_server_tls());
    config.client_tls = Some(make_quic_client_tls());
    let (receiver, address) = start_receiver(move |cx, listening| async move {
        let endpoint = QuicUdpEndpointConfig {
            max_packet_size: 65_535,
            socket_recv_buffer_size: Some(16 * 1024 * 1024),
            socket_send_buffer_size: Some(16 * 1024 * 1024),
            max_batch_size: 512,
            ..QuicUdpEndpointConfig::default()
        };
        let endpoint = QuicUdpEndpoint::bind(&cx, "127.0.0.1:0".parse().unwrap(), endpoint)
            .await
            .map_err(|e| format!("bind: {e:?}"))?;
        let _ = listening.send(endpoint.local_addr());
        let options = QuicReceiveOptions::new().with_delta_chunks(delta);
        let report = receive_on_endpoint_with_options(
            &cx,
            endpoint,
            &destination,
            &receive_config,
            "recv",
            options,
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
        committed(report.committed)
    })?;
    let proxy = UdpProxy::spawn(address, shape);
    let address = proxy.address;
    let source = workload.source.clone();

    let started = Instant::now();
    let sent = run_mt(2, move |cx| async move {
        let options = QuicSendOptions::new()
            .with_compression(CompressionMode::Off)
            .with_delta_chunks(delta);
        send_path_with_options_and_limiter_report(&cx, address, &source, config, "send", options)
            .await
            .map_err(|e| format!("sender: {e:?}"))
    })?;
    let wall = started.elapsed();
    joined("receiver", receiver)?;
    let count = |counter: &AtomicU64| counter.load(Ordering::Acquire);
    Ok(Sample {
        wall,
        wire: Some((count(&proxy.seen.wire), "counted")),
        notes: format!(
            "lost={} queue_overflows={} {}",
            count(&proxy.seen.lost),
            count(&proxy.seen.overflowed),
            format_limiter(&sent.limiter)
        ),
    })
}

fn symbol_config(delta: bool) -> RqConfig {
    RqConfig {
        max_block_size: 512 * 1024, // The largest that the shipped program chooses by itself.
        metadata_policy: MetadataPolicy::portable(),
        preserve_hardlinks: true,
        enable_delta: delta,
        accept_timeout: Duration::from_secs(20),
        round_tail_drain: Duration::from_millis(5),
        ..RqConfig::default()
    }
    .with_symbol_auth(SecurityContext::for_testing(0xA105_0001))
}

/// The symbols go from socket to socket and are counted by the sender.
fn symbol_bytes(symbols: u64, config: &RqConfig) -> u64 {
    symbols.saturating_mul(u64::from(config.symbol_size) + 48)
}

fn as_symbols(workload: &Workload, destination: &Path) -> Result<Sample, String> {
    let config = symbol_config(workload.is_delta());
    let destination = destination.to_path_buf();
    let receive_config = config.clone();
    let (receiver, address) = start_receiver(move |cx, listening| async move {
        let listener = net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind: {e}"))?;
        let _ = listening.send(listener.local_addr().unwrap());
        let report = receive_once(
            &cx,
            &listener,
            "127.0.0.1",
            &destination,
            receive_config,
            "recv",
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
        committed(report.committed)?;
        Ok(report.symbols_accepted)
    })?;
    let proxy = TcpProxy::spawn(address, Shape::OPEN);
    let address = proxy.address;
    let source = workload.source.clone();
    let send_config = config.clone();

    let started = Instant::now();
    let sent = run_mt(2, move |cx| async move {
        rq_send_path(&cx, address, &source, send_config, "send")
            .await
            .map_err(|e| format!("sender: {e:?}"))
    })?;
    let wall = started.elapsed();
    let accepted = joined("receiver", receiver)?;
    let control = proxy.wire_bytes();
    Ok(Sample {
        wall,
        wire: Some((
            control + symbol_bytes(sent.symbols_sent, &config),
            "estimated",
        )),
        notes: format!(
            "control_B={control} symbols_sent={} symbols_accepted={accepted} rounds={}",
            sent.symbols_sent, sent.feedback_rounds
        ),
    })
}

fn describe(source: &Path, config: &RqConfig) -> Result<BondTransferDescriptor, String> {
    let source = source.to_path_buf();
    let config = config.clone();
    run_mt(2, move |cx| async move {
        derive_bonded_descriptor(
            &cx,
            &source,
            config.symbol_size,
            config.max_block_size as u64,
            config.max_transfer_bytes,
            None,
        )
        .await
        .map_err(|e| format!("descriptor: {e:?}"))
    })
}

fn receive_from_donors(
    descriptor: &BondTransferDescriptor,
    destination: &Path,
    donors: u32,
    config: &RqConfig,
) -> Result<(JoinHandle<Result<BondedReceiveReport, String>>, SocketAddr), String> {
    let descriptor = descriptor.clone();
    let destination = destination.to_path_buf();
    let config = config.clone();
    start_receiver(move |cx, listening| async move {
        let listener = net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind: {e}"))?;
        let _ = listening.send(listener.local_addr().unwrap());
        let report = receive_bonded_with_options(
            &cx,
            &descriptor,
            &destination,
            &listener,
            "127.0.0.1",
            donors,
            config,
            "recv",
            None,
            RqReceiveOptions::new(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
        committed(report.committed)?;
        Ok(report)
    })
}

fn start_donor(
    descriptor: &BondTransferDescriptor,
    address: SocketAddr,
    root: &Path,
    config: &RqConfig,
) -> JoinHandle<Result<BondedDonateReport, String>> {
    let descriptor = descriptor.clone();
    let root = root.to_path_buf();
    let config = config.clone();
    thread::spawn(move || {
        run_mt(2, move |cx| async move {
            donate_bonded(&cx, &descriptor, address, &root, config)
                .await
                .map_err(|e| format!("{e:?}"))
        })
    })
}

fn from_donors(workload: &Workload, destination: &Path, donors: u32) -> Result<Sample, String> {
    let config = symbol_config(workload.is_delta());
    let root = workload.source.parent().expect("a source has a parent");
    let describing = Instant::now();
    let descriptor = describe(&workload.source, &config)?;
    let described = describing.elapsed();
    let (receiver, address) = receive_from_donors(&descriptor, destination, donors, &config)?;

    let started = Instant::now();
    let running: Vec<_> = (0..donors)
        .map(|_| start_donor(&descriptor, address, root, &config))
        .collect();
    let mut symbols = 0;
    for donor in running {
        symbols += joined("donor", donor)?.symbols_sent;
    }
    let wall = started.elapsed();
    let report = joined("receiver", receiver)?;
    Ok(Sample {
        wall,
        wire: Some((symbol_bytes(symbols, &config), "estimated")),
        // The other senders read and hash the file while their clock runs.
        notes: format!(
            "descriptor_ms={:.1} (before the clock) symbols_sent={symbols} symbols_accepted={} rounds={} reallocated={}",
            described.as_secs_f64() * 1000.0,
            report.symbols_accepted,
            report.feedback_rounds,
            report.reallocated_repair_windows
        ),
    })
}

fn local_copy(workload: &Workload, destination: &Path) -> Result<Sample, String> {
    let mut rsync = Command::new("rsync");
    if workload.is_delta() {
        rsync.args(["-a", "--no-compress", "--no-whole-file"]);
    } else {
        rsync.args(["-aW", "--inplace", "--no-compress"]);
    }
    rsync.arg(&workload.source).arg(destination);
    let started = Instant::now();
    let status = rsync.status().map_err(|e| format!("rsync: {e}"))?;
    let wall = started.elapsed();
    if !status.success() {
        return Err(format!("rsync: {status}"));
    }
    Ok(Sample {
        wall,
        wire: None,
        notes: String::new(),
    })
}

/// What the program says about itself.
fn rsync_version() -> String {
    let output = match Command::new("rsync").arg("--version").output() {
        Ok(output) => output,
        Err(error) => return format!("not available ({error})"),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let first = text.lines().next().unwrap_or("no output");
    first.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---------------------------------------------------------------------------
// The matrix
// ---------------------------------------------------------------------------

/// The sample with the median time, and how far the times scatter in percent.
fn summary(samples: &[Sample]) -> (&Sample, f64) {
    let mut ordered: Vec<&Sample> = samples.iter().collect();
    ordered.sort_by_key(|sample| sample.wall);
    let times: Vec<f64> = samples
        .iter()
        .map(|sample| sample.wall.as_secs_f64())
        .collect();
    let count = times.len() as f64;
    let mean = times.iter().sum::<f64>() / count;
    let squares: f64 = times.iter().map(|time| (time - mean).powi(2)).sum();
    let deviation = (squares / (count - 1.0).max(1.0)).sqrt();
    (ordered[ordered.len() / 2], 100.0 * deviation / mean)
}

/// Runs one transfer into a new directory and compares every file.
fn transfer(
    workload: &Workload,
    destination: &Path,
    run: impl FnOnce(&Path) -> Result<Sample, String>,
) -> Result<Sample, String> {
    let fail = |error: std::io::Error| format!("{}: {error}", destination.display());
    std::fs::create_dir_all(destination).map_err(fail)?;
    if let Some(known) = &workload.known {
        let name = workload.source.file_name().expect("a source has a name");
        std::fs::write(destination.join(name), known).map_err(fail)?;
    }
    let sample = run(destination)?;
    if digests(destination).map_err(fail)? != workload.digests {
        return Err(format!(
            "the received files differ from the source, see {}",
            destination.display()
        ));
    }
    // Its own directory, and nothing in it is needed any more.
    std::fs::remove_dir_all(destination).map_err(fail)?;
    Ok(sample)
}

/// Prints a row for every combination and returns what went wrong. `run`
/// carries out one transfer.
fn measure(
    root: &Path,
    workloads: &[Workload],
    regimes: &[Regime],
    rounds: usize,
    run: &dyn Fn(Transport, &Workload, &Regime, &Path) -> Result<Sample, String>,
) -> Vec<String> {
    let mut failures = Vec::new();
    for workload in workloads {
        println!("\n[{} bytes={}]", workload.name, workload.bytes);
        for regime in regimes {
            let mut rows = Vec::new();
            for transport in Transport::ALL {
                match transport.not_measured(workload, regime) {
                    Some(reason) => println!(
                        "  NOT MEASURED {} | {}: {reason}",
                        regime.name,
                        transport.name()
                    ),
                    None => rows.push((transport, Vec::new())),
                }
            }
            for round in 0..rounds {
                // One transfer of each transport after the other, each round
                // from another start: what disturbs the machine for a while
                // disturbs all of them.
                let count = rows.len();
                for at in 0..count {
                    let (transport, samples) = &mut rows[(at + round) % count];
                    let place = format!("{}/{}/{}", workload.name, regime.name, transport.name());
                    let destination = root
                        .join("received")
                        .join(place.replace([' ', '(', ')', ','], "_"))
                        .join(round.to_string());
                    match transfer(workload, &destination, |destination| {
                        run(*transport, workload, regime, destination)
                    }) {
                        Ok(sample) => samples.push(sample),
                        Err(error) => {
                            let failure = format!("{place} round {round}: {error}");
                            println!("  ERR  {failure}");
                            failures.push(failure);
                        }
                    }
                }
            }
            for (transport, samples) in &rows {
                if samples.is_empty() {
                    continue;
                }
                let (middle, scatter) = summary(samples);
                let seconds = middle.wall.as_secs_f64();
                let wire = middle.wire.map_or("none".to_string(), |(bytes, origin)| {
                    let ratio = bytes as f64 / workload.bytes as f64;
                    format!("{bytes}B ({ratio:.2}x, {origin})")
                });
                println!(
                    "  DATA {} | {} | wall_p50={:.1}ms cv={scatter:.1}% | useful={:.2} MiB/s | wire={wire} | n={} | {}",
                    regime.name,
                    transport.name(),
                    seconds * 1000.0,
                    workload.bytes as f64 / (1024.0 * 1024.0) / seconds,
                    samples.len(),
                    middle.notes
                );
            }
        }
    }
    failures
}

fn workloads(root: &Path) -> std::io::Result<Vec<Workload>> {
    let write = |directory: &str, file: &str, bytes: &[u8]| {
        let path = root.join("sources").join(directory).join(file);
        std::fs::create_dir_all(path.parent().expect("a directory"))?;
        std::fs::write(&path, bytes).map(|()| path)
    };
    for file in 0..64u64 {
        let bytes = pseudo_bytes(0x1000 + file, (4096 + (file % 4) * 4096) as usize);
        write("small/tree", &format!("file_{file:02}.bin"), &bytes)?;
    }
    let large = pseudo_bytes(0x8888_0105, 8 * 1024 * 1024);
    let steady = pseudo_bytes(0x3232_0105, 32 * 1024 * 1024);
    // The receiver has everything except the last twentieth.
    let mut known = large.clone();
    let changed = known.len() * 95 / 100;
    for byte in &mut known[changed..] {
        *byte ^= 0xA5;
    }
    let large = write("large", "large_8m.bin", &large)?;
    let steady = write("steady", "steady_32m.bin", &steady)?;
    Ok(vec![
        Workload::new("small_64_files", root.join("sources/small/tree"), None)?,
        Workload::new("large_cold_8MiB", large.clone(), None)?,
        Workload::new("large_warm_delta_8MiB", large, Some(known))?,
        Workload::new("large_steady_32MiB", steady, None)?,
    ])
}

fn regimes() -> Vec<Regime> {
    // 200 Mbit/s, 40 ms there and back, and a queue for that time.
    let far = Shape {
        one_way_delay: Duration::from_millis(20),
        bytes_per_second: Some(25_000_000),
        queue_bytes: 1_000_000,
        lose_one_in: None,
    };
    let lossy = Shape {
        lose_one_in: Some(100),
        ..far
    };
    [
        ("loopback_unlimited", Shape::OPEN),
        ("rtt40ms_25MBps_queue1MB", far),
        ("rtt40ms_25MBps_queue1MB_loss1pct", lossy),
    ]
    .map(|(name, shape)| Regime { name, shape })
    .into()
}

// ---------------------------------------------------------------------------
// Donors that fail
// ---------------------------------------------------------------------------

/// What the control connection of a donor carried until it ended.
#[derive(Clone, Copy, Debug)]
struct Seen {
    symbols: u64,
    /// The donor had announced the end of its first symbols.
    finished: bool,
}

/// Carries the control connection of one donor to `target` and cuts it right
/// after `limit` symbols. The donor has to send its symbols over it.
fn cut_after(target: SocketAddr, limit: u64) -> (SocketAddr, JoinHandle<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let carrier = thread::spawn(move || {
        let (mut donor, _) = listener.accept().unwrap();
        let mut receiver = TcpStream::connect(target).unwrap();
        let (mut replies, mut back) = (receiver.try_clone().unwrap(), donor.try_clone().unwrap());
        let replies = thread::spawn(move || {
            let _ = std::io::copy(&mut replies, &mut back);
        });
        let mut seen = Seen {
            symbols: 0,
            finished: false,
        };
        let mut codec = AtpFrameCodec::new();
        let mut undecoded = BytesMut::new();
        let mut waiting = Vec::new();
        let mut buffer = vec![0u8; 16 * 1024];
        'connection: while let Ok(length @ 1..) = donor.read(&mut buffer) {
            waiting.extend_from_slice(&buffer[..length]);
            undecoded.extend_from_slice(&buffer[..length]);
            // Whole frames only, so the cut lies between two symbols.
            while let Some(frame) = codec.decode(&mut undecoded).expect("ATP frames") {
                let frame_end = waiting.len() - undecoded.len();
                if receiver.write_all(&waiting[..frame_end]).is_err() {
                    break 'connection;
                }
                waiting.drain(..frame_end);
                match frame.frame_type() {
                    FrameType::ObjectData => seen.symbols += 1,
                    FrameType::ObjectComplete => seen.finished = true,
                    _ => {}
                }
                if seen.symbols == limit {
                    break 'connection;
                }
            }
        }
        for stream in [&donor, &receiver] {
            let _ = stream.shutdown(Shutdown::Both);
        }
        let _ = replies.join();
        seen
    });
    (address, carrier)
}

const BONDED_FILE: &str = "object.bin";

fn bonded_source(root: &Path) -> Result<(Vec<u8>, RqConfig, BondTransferDescriptor), String> {
    let config = RqConfig {
        max_block_size: 64 * 1024,
        max_transfer_bytes: 16 * 1024 * 1024,
        metadata_policy: MetadataPolicy::portable(),
        preserve_hardlinks: true,
        accept_timeout: Duration::from_secs(15),
        round_tail_drain: Duration::from_millis(10),
        ..RqConfig::default()
    }
    .with_symbol_auth(SecurityContext::for_testing(0xA105_B04D));
    let payload = pseudo_bytes(0xBEEF_0105, 1_500_000);
    std::fs::create_dir_all(root).map_err(|e| e.to_string())?;
    std::fs::write(root.join(BONDED_FILE), &payload).map_err(|e| e.to_string())?;
    let descriptor = describe(&root.join(BONDED_FILE), &config)?;
    Ok((payload, config, descriptor))
}

/// Three donors send one file. The connection of the first one is cut after
/// `cut` of its symbols; the other two have to send what it left out.
fn a_donor_drops_out(root: &Path, cut: u64) -> Result<String, String> {
    let source = root.join("drop-source");
    let destination = root.join("drop-received");
    std::fs::create_dir_all(&destination).map_err(|e| e.to_string())?;
    let (_, config, descriptor) = bonded_source(&source)?;
    let (receiver, address) = receive_from_donors(&descriptor, &destination, 3, &config)?;

    let (first_address, carrier) = cut_after(address, cut);
    let first = {
        let (descriptor, source, config) = (descriptor.clone(), source.clone(), config.clone());
        thread::spawn(move || {
            run_mt(2, move |cx| async move {
                donate_bonded_over_control(&cx, &descriptor, first_address, &source, config)
                    .await
                    .map_err(|e| format!("{e:?}"))
            })
        })
    };
    let others = [(), ()].map(|()| start_donor(&descriptor, address, &source, &config));

    let mut source_symbols = 0;
    let mut initial = 0;
    let mut later = 0;
    for donor in others {
        let report = joined("a donor that stayed", donor)?;
        source_symbols += report.spray.source_symbols_sent;
        initial += report.spray.symbols_sent;
        later += report.symbols_sent - report.spray.symbols_sent;
    }
    let report = joined("receiver", receiver)?;
    let seen = carrier
        .join()
        .map_err(|_| "the carrier panicked".to_string())?;
    let first = joined("the donor that was cut", first);

    if report.enrolled_donors != 3 {
        return Err(format!("{} of 3 donors enrolled", report.enrolled_donors));
    }
    let all: u64 = (0..=u8::MAX)
        .map_while(|block| descriptor.entry_block_geometry(0, block))
        .map(|block| u64::from(block.source_symbols))
        .sum();
    let share = all - source_symbols;
    if seen.finished || seen.symbols >= share || first.is_ok() {
        return Err(format!(
            "the donor had finished before the cut: {seen:?} of {share} symbols"
        ));
    }
    // No block can be decoded from fewer symbols than it has source symbols.
    let missing = all.saturating_sub(seen.symbols + initial);
    if missing == 0 || later < missing {
        return Err(format!(
            "{missing} symbols were missing and the others sent {later} later"
        ));
    }
    let expected = digests(&source).map_err(|e| e.to_string())?;
    // The whole directory is compared, so staging that is left behind fails too.
    if digests(&destination).map_err(|e| e.to_string())? != expected {
        return Err("the received file differs from the source".to_string());
    }
    Ok(format!(
        "enrolled=3 first_donor_symbols={} of {share} missing={missing} sent_later_by_the_others={later} rounds={} reallocated={}",
        seen.symbols, report.feedback_rounds, report.reallocated_repair_windows
    ))
}

/// A donor whose copy differs in one bit is refused before it sends anything.
fn an_altered_copy_is_refused(root: &Path) -> Result<String, String> {
    let altered = root.join("altered-source");
    let destination = root.join("altered-received");
    for directory in [&altered, &destination] {
        std::fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    }
    let (mut payload, config, descriptor) = bonded_source(&root.join("unaltered-source"))?;
    payload[777_777] ^= 0x01;
    std::fs::write(altered.join(BONDED_FILE), &payload).map_err(|e| e.to_string())?;
    let config = RqConfig {
        accept_timeout: Duration::from_secs(3),
        ..config
    };
    let (receiver, address) = receive_from_donors(&descriptor, &destination, 1, &config)?;

    let digest = EntryDigest {
        rel_path: BONDED_FILE.to_string(),
        size: payload.len() as u64,
        content_id: ObjectId::content(ContentId::from_bytes(&payload)),
        content_sha256: Sha256::digest(&payload).into(),
    };
    let accepted_digest = descriptor.verify_local_digests(&[digest]).is_ok();
    let accepted_copy = {
        let (descriptor, altered) = (descriptor.clone(), altered.clone());
        run_mt(2, move |_cx| async move {
            descriptor.prove_local_holding(&altered).await.is_ok()
        })
    };
    let donated = joined(
        "donor",
        start_donor(&descriptor, address, &altered, &config),
    )
    .is_ok();
    let received = joined("receiver", receiver).is_ok();
    if accepted_digest || accepted_copy || donated || received {
        return Err(format!(
            "accepted: digest={accepted_digest} copy={accepted_copy} donation={donated} transfer={received}"
        ));
    }
    let left = digests(&destination).map_err(|e| e.to_string())?;
    if !left.is_empty() {
        return Err(format!("files were left behind: {:?}", left.keys()));
    }
    Ok("refused by digest, by copy and by the donor itself; nothing was written".to_string())
}

// ---------------------------------------------------------------------------
// The program
// ---------------------------------------------------------------------------

/// The donor's share of the file is about 360 symbols.
const CUT_AFTER_SYMBOLS: u64 = 100;

/// A fault that a run has to report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plant {
    /// One received file gets a wrong byte.
    FailingRound,
    /// The donor that should drop out finishes first.
    LateCut,
}

fn arguments(arguments: impl Iterator<Item = String>) -> Result<(usize, Option<Plant>), String> {
    let mut rounds = 3;
    let mut plant = None;
    let mut arguments = arguments;
    while let Some(argument) = arguments.next() {
        if argument == "--plant" {
            plant = Some(match arguments.next().as_deref() {
                Some("failing-round") => Plant::FailingRound,
                Some("late-cut") => Plant::LateCut,
                other => return Err(format!("unknown fault: {other:?}")),
            });
        } else {
            rounds = argument
                .parse()
                .map_err(|_| format!("not a number of rounds: {argument}"))?;
        }
    }
    if rounds < 3 {
        return Err("a median needs at least 3 rounds".to_string());
    }
    Ok((rounds, plant))
}

fn run(root: &Path, rounds: usize, plant: Option<Plant>) -> std::io::Result<Vec<String>> {
    let mut failures = Vec::new();
    let mut check = |name: &str, result: Result<String, String>| match result {
        Ok(detail) => println!("PASS {name}: {detail}"),
        Err(error) => {
            println!("ERR  {name}: {error}");
            failures.push(format!("{name}: {error}"));
        }
    };
    if plant != Some(Plant::FailingRound) {
        let cut = if plant == Some(Plant::LateCut) {
            u64::MAX
        } else {
            CUT_AFTER_SYMBOLS
        };
        check("a donor drops out", a_donor_drops_out(root, cut));
    }
    if plant.is_none() {
        check(
            "an altered copy is refused",
            an_altered_copy_is_refused(root),
        );
    }
    if plant == Some(Plant::LateCut) {
        return Ok(failures);
    }

    let mut workloads = workloads(root)?;
    let mut regimes = regimes();
    if plant.is_some() {
        workloads.retain(|workload| workload.name == "large_cold_8MiB");
        regimes.truncate(1);
    }
    let planted = AtomicBool::new(plant.is_none());
    failures.extend(measure(
        root,
        &workloads,
        &regimes,
        rounds,
        &|transport, workload, regime, destination| {
            let sample = transport.run(workload, regime.shape, destination)?;
            if !planted.swap(true, Ordering::AcqRel) {
                let received = destination.join("large_8m.bin");
                let mut bytes = std::fs::read(&received).map_err(|e| e.to_string())?;
                bytes[12_345] ^= 1;
                std::fs::write(&received, bytes).map_err(|e| e.to_string())?;
            }
            Ok(sample)
        },
    ));
    Ok(failures)
}

fn main() -> ExitCode {
    if cfg!(debug_assertions) {
        eprintln!("refused: a debug build measures nothing useful, use --release");
        return ExitCode::from(2);
    }
    let (rounds, plant) = match arguments(std::env::args().skip(1)) {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("refused: {error}");
            return ExitCode::from(2);
        }
    };
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("audit105_atp_{}_{since_epoch}", std::process::id()));
    println!(
        "audit105 rounds={rounds} arch={} compression=none planted={plant:?} files={}",
        std::env::consts::ARCH,
        root.display()
    );
    println!("rsync: {}", rsync_version());
    let failures = run(&root, rounds, plant)
        .unwrap_or_else(|error| vec![format!("the files could not be prepared: {error}")]);
    if failures.is_empty() {
        // Its own directory. A failed run keeps it, to be looked at.
        let _ = std::fs::remove_dir_all(&root);
        println!("\nAUDIT105_QUALIFICATION_COMPLETE");
        return ExitCode::SUCCESS;
    }
    for failure in &failures {
        println!("FAIL {failure}");
    }
    println!(
        "\nAUDIT105_QUALIFICATION_FAILED failures={}",
        failures.len()
    );
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_root(name: &str) -> PathBuf {
        let since_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "audit105_test_{name}_{}_{since_epoch}",
            std::process::id()
        ))
    }

    /// Runs the matrix with one small file and copies it instead of sending
    /// it, except where `fault` does something else.
    fn failures(
        name: &str,
        fault: impl Fn(Transport, usize, &Path) -> Option<Result<(), String>>,
    ) -> Vec<String> {
        let root = new_root(name);
        let source = root.join("sources/file.bin");
        std::fs::create_dir_all(source.parent().unwrap()).unwrap();
        std::fs::write(&source, b"content").unwrap();
        let workloads = [Workload::new("one_file", source, None).unwrap()];
        let regimes = [Regime {
            name: "open",
            shape: Shape::OPEN,
        }];
        let calls = Mutex::new(BTreeMap::new());
        measure(
            &root,
            &workloads,
            &regimes,
            3,
            &|transport, workload, _, destination| {
                let round = {
                    let mut calls = calls.lock().unwrap();
                    let calls = calls.entry(transport.name()).or_insert(0);
                    *calls += 1;
                    *calls - 1
                };
                let received = destination.join("file.bin");
                match fault(transport, round, &received) {
                    Some(result) => result?,
                    None => {
                        std::fs::copy(&workload.source, received).unwrap();
                    }
                }
                Ok(Sample {
                    wall: Duration::from_millis(5),
                    wire: None,
                    notes: String::new(),
                })
            },
        )
    }

    #[test]
    fn a_failed_round_is_a_failure_of_the_run() {
        assert_eq!(failures("green", |_, _, _| None), Vec::<String>::new());

        let failed = failures("one-round", |transport, round, _| {
            (transport == Transport::Quic && round == 1).then(|| Err("no answer".to_string()))
        });
        assert_eq!(failed, ["one_file/open/atp-quic-tls13 round 1: no answer"]);

        let failed = failures("every-round", |transport, _, _| {
            (transport == Transport::LocalCopy).then(|| Err("not installed".to_string()))
        });
        assert_eq!(failed.len(), 3, "a row that is missing: {failed:?}");
    }

    #[test]
    fn a_transfer_with_other_bytes_or_other_files_is_a_failure() {
        let failed = failures("wrong-byte", |transport, round, received| {
            (transport == Transport::Tcp && round == 0).then(|| {
                std::fs::write(received, b"c0ntent").unwrap();
                Ok(())
            })
        });
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert!(failed[0].contains("atp-tcp-tls13 round 0: the received files differ"));

        let failed = failures("left-behind", |transport, round, received| {
            (transport == Transport::Tcp && round == 0).then(|| {
                std::fs::write(received, b"content").unwrap();
                std::fs::write(received.with_file_name("staging"), b"").unwrap();
                Ok(())
            })
        });
        assert_eq!(failed.len(), 1, "{failed:?}");
    }

    #[test]
    fn a_donor_that_finished_before_the_cut_fails_the_test() {
        let kept = a_donor_drops_out(&new_root("cut"), CUT_AFTER_SYMBOLS).unwrap();
        assert!(kept.contains("first_donor_symbols=100 of "), "{kept}");

        let error = a_donor_drops_out(&new_root("no-cut"), u64::MAX).unwrap_err();
        assert!(error.contains("finished before the cut"), "{error}");
    }

    #[test]
    fn a_link_keeps_to_its_rate_queue_and_delay() {
        let start = Instant::now();
        let mut link = Link::new(
            Shape {
                one_way_delay: Duration::from_millis(20),
                bytes_per_second: Some(1_000_000),
                queue_bytes: 100_000,
                lose_one_in: None,
            },
            start,
        );
        let after = |millis| start + Duration::from_millis(millis);
        assert_eq!(link.until_room(start, 60_000), Duration::ZERO);
        assert_eq!(link.pass(start, 60_000), after(80));
        assert_eq!(
            link.until_room(start, 60_000),
            Duration::from_millis(20),
            "the first 60,000 bytes are still waiting"
        );
        assert_eq!(link.until_room(after(20), 60_000), Duration::ZERO);
        assert_eq!(link.pass(after(20), 60_000), after(140));
        assert_eq!(link.pass(after(500), 1_000), after(521), "an idle link");
    }

    #[test]
    fn the_middle_sample_and_the_scatter_come_from_the_times() {
        let samples = [30, 10, 20].map(|millis| Sample {
            wall: Duration::from_millis(millis),
            wire: None,
            notes: millis.to_string(),
        });
        let (middle, scatter) = summary(&samples);
        assert_eq!(middle.notes, "20");
        assert!((scatter - 50.0).abs() < 1e-6, "{scatter}");
    }

    #[test]
    fn arguments_are_rounds_and_a_planted_fault() {
        let parse = |text: &str| arguments(text.split_whitespace().map(str::to_owned));
        assert_eq!(parse(""), Ok((3, None)));
        assert_eq!(parse("5"), Ok((5, None)));
        assert_eq!(parse("--plant late-cut"), Ok((3, Some(Plant::LateCut))));
        for refused in ["2", "many", "--plant", "--plant nothing"] {
            assert!(parse(refused).is_err(), "{refused}");
        }
    }
}
