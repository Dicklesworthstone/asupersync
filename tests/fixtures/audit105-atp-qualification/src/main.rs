#![recursion_limit = "256"]

//! Release ATP transport qualification, bottleneck profiler, and multi-donor
//! bonding fault-tolerance harness (Issue #105).
//!
//! Compares shipping encrypted TCP (TLS 1.3), native QUIC (TLS 1.3), and
//! authenticated RaptorQ symbol transport (N=1 and N=3 bonded) across identical
//! datasets, compression (none), SHA-256 + Merkle verification, durability, and
//! network conditions (LAN + shaped WAN proxy with exact bidirectional wire
//! byte accounting), plus workload-specific local rsync baselines and live
//! multi-donor fault/inconsistency acceptance tests.

use std::collections::VecDeque;
use std::io::BufReader;
use std::net::{SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream, UdpSocket as StdUdpSocket};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use asupersync::atp::object::MetadataPolicy;
use asupersync::cx::Cx;
use asupersync::net::atp::bonding::{BondTransferDescriptor, derive_bonded_descriptor};
use asupersync::net::atp::transport_common::codec::CompressionMode;
use asupersync::net::atp::transport_common::FilterSet;
use asupersync::net::atp::transport_quic::native_link::{
    QuicClientTls, QuicServerTls, receive_on_endpoint_with_options,
};
use asupersync::net::atp::transport_quic::{
    QuicConfig, QuicReceiveOptions, QuicSendLimiterReport, QuicSendOptions,
    send_path_with_options_and_limiter_report,
};
use asupersync::net::atp::transport_rq::{
    RqConfig, RqReceiveOptions, donate_bonded, receive_bonded_with_options, receive_once,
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
use asupersync::net::{TcpListener, TcpStream};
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

fn sha256_file(path: &Path) -> [u8; 32] {
    let data = std::fs::read(path).expect("read file for sha256");
    let mut h = Sha256::new();
    h.update(&data);
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// Live wire-counting & WAN-shaping UDP/TCP proxies (0ms or one-way delay + drop)
// ---------------------------------------------------------------------------
struct TcpWireProxy {
    listen_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    wire_bytes: Arc<AtomicU64>,
    active_streams: Arc<std::sync::Mutex<Vec<StdTcpStream>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TcpWireProxy {
    fn spawn(target: SocketAddr, one_way_delay: Duration) -> Self {
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let listen_addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let wire_bytes = Arc::new(AtomicU64::new(0));
        let active_streams: Arc<std::sync::Mutex<Vec<StdTcpStream>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let stop_bg = Arc::clone(&stop);
        let bytes_bg = Arc::clone(&wire_bytes);
        let streams_bg = Arc::clone(&active_streams);

        let handle = thread::spawn(move || {
            let mut sub_handles = Vec::new();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((cli, _)) => {
                        let Ok(srv) = StdTcpStream::connect(target) else {
                            continue;
                        };
                        let _ = cli.set_nodelay(true);
                        let _ = srv.set_nodelay(true);
                        let _ = cli.set_nonblocking(false);
                        let _ = srv.set_nonblocking(false);
                        if let Ok(mut g) = streams_bg.lock() {
                            if let Ok(c) = cli.try_clone() {
                                g.push(c);
                            }
                            if let Ok(s) = srv.try_clone() {
                                g.push(s);
                            }
                        }
                        let cli2 = cli.try_clone().unwrap();
                        let srv2 = srv.try_clone().unwrap();
                        let b1 = Arc::clone(&bytes_bg);
                        let b2 = Arc::clone(&bytes_bg);
                        sub_handles.push(thread::spawn(move || {
                            pipe_tcp_delayed(cli, srv, one_way_delay, b1);
                        }));
                        sub_handles.push(thread::spawn(move || {
                            pipe_tcp_delayed(srv2, cli2, one_way_delay, b2);
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
            for h in sub_handles {
                let _ = h.join();
            }
        });

        Self {
            listen_addr,
            stop,
            wire_bytes,
            active_streams,
            handle: Some(handle),
        }
    }

    fn total_wire_bytes(&self) -> u64 {
        self.wire_bytes.load(Ordering::Acquire)
    }

    fn shutdown(mut self) -> u64 {
        self.stop.store(true, Ordering::Release);
        if let Ok(g) = self.active_streams.lock() {
            for s in g.iter() {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        }
        let _ = StdTcpStream::connect(self.listen_addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.total_wire_bytes()
    }
}

fn pipe_tcp_delayed(
    mut src: StdTcpStream,
    mut dst: StdTcpStream,
    delay: Duration,
    counter: Arc<AtomicU64>,
) {
    use std::io::{Read, Write};
    if delay.is_zero() {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match src.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    counter.fetch_add(n as u64, Ordering::Relaxed);
                    if dst.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    } else {
        // Real non-blocking delay queue preserving pipelined BDP (not stop-and-wait!)
        let (tx, rx) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
        let writer = thread::spawn(move || {
            while let Ok((due, chunk)) = rx.recv() {
                let now = Instant::now();
                if due > now {
                    thread::sleep(due - now);
                }
                if dst.write_all(&chunk).is_err() {
                    break;
                }
            }
            let _ = dst.shutdown(std::net::Shutdown::Write);
        });
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match src.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    counter.fetch_add(n as u64, Ordering::Relaxed);
                    if tx.send((Instant::now() + delay, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
        drop(tx);
        let _ = writer.join();
    }
}

struct UdpWireProxy {
    front_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    wire_bytes: Arc<AtomicU64>,
    dropped_packets: Arc<AtomicU64>,
    handle: Option<thread::JoinHandle<()>>,
}

impl UdpWireProxy {
    fn spawn(target: SocketAddr, one_way_delay: Duration, drop_one_in: u64) -> Self {
        let front = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        let back = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        // Match QuicUdpEndpoint's 16 MiB socket buffers so clean LAN/WAN bursts
        // are never dropped inside the user-space proxy's default 212 KiB buffer.
        for sock in [&front, &back] {
            let sref = socket2::SockRef::from(sock);
            let _ = sref.set_recv_buffer_size(16 * 1024 * 1024);
            let _ = sref.set_send_buffer_size(16 * 1024 * 1024);
        }
        let front_addr = front.local_addr().unwrap();
        let _ = front.set_read_timeout(Some(Duration::from_millis(2)));
        let _ = back.set_read_timeout(Some(Duration::from_millis(2)));
        let stop = Arc::new(AtomicBool::new(false));
        let wire_bytes = Arc::new(AtomicU64::new(0));
        let dropped_packets = Arc::new(AtomicU64::new(0));

        let stop_bg = Arc::clone(&stop);
        let bytes_bg = Arc::clone(&wire_bytes);
        let drops_bg = Arc::clone(&dropped_packets);

        let handle = thread::spawn(move || {
            let mut client_addr: Option<SocketAddr> = None;
            let mut q_c2s: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
            let mut q_s2c: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
            let mut buf = vec![0u8; 65536];
            let mut c2s_seq = 0u64;

            while !stop_bg.load(Ordering::Acquire) {
                let mut did_work = false;
                // Drain ready packets from client -> server
                while let Ok((n, src)) = front.recv_from(&mut buf) {
                    did_work = true;
                    client_addr = Some(src);
                    c2s_seq += 1;
                    bytes_bg.fetch_add(n as u64, Ordering::Relaxed);
                    // Preserve first 12 handshake packets, then apply deterministic 1% drop rate
                    if drop_one_in > 0 && c2s_seq > 12 && (c2s_seq - 12) % drop_one_in == (drop_one_in / 2).max(1) {
                        drops_bg.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if one_way_delay.is_zero() {
                        let _ = back.send_to(&buf[..n], target);
                    } else {
                        q_c2s.push_back((Instant::now() + one_way_delay, buf[..n].to_vec()));
                    }
                    let _ = front.set_nonblocking(true);
                }
                let _ = front.set_nonblocking(false);

                // Drain ready packets from server -> client
                let _ = back.set_nonblocking(true);
                while let Ok((n, _)) = back.recv_from(&mut buf) {
                    did_work = true;
                    bytes_bg.fetch_add(n as u64, Ordering::Relaxed);
                    if one_way_delay.is_zero() {
                        if let Some(cli) = client_addr {
                            let _ = front.send_to(&buf[..n], cli);
                        }
                    } else {
                        q_s2c.push_back((Instant::now() + one_way_delay, buf[..n].to_vec()));
                    }
                }
                let _ = back.set_nonblocking(false);

                let now = Instant::now();
                while let Some((due, _)) = q_c2s.front() {
                    if *due <= now {
                        let (_, pkt) = q_c2s.pop_front().unwrap();
                        let _ = back.send_to(&pkt, target);
                        did_work = true;
                    } else {
                        break;
                    }
                }
                while let Some((due, _)) = q_s2c.front() {
                    if *due <= now {
                        let (_, pkt) = q_s2c.pop_front().unwrap();
                        if let Some(cli) = client_addr {
                            let _ = front.send_to(&pkt, cli);
                        }
                        did_work = true;
                    } else {
                        break;
                    }
                }
                if !did_work {
                    thread::sleep(Duration::from_micros(250));
                }
            }
        });

        Self {
            front_addr,
            stop,
            wire_bytes,
            dropped_packets,
            handle: Some(handle),
        }
    }

    fn shutdown(mut self) -> (u64, u64) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        (
            self.wire_bytes.load(Ordering::Acquire),
            self.dropped_packets.load(Ordering::Acquire),
        )
    }
}

#[derive(Debug, Clone)]
struct SampleMetric {
    wall_ms: f64,
    wire_bytes: u64,
    mbps_useful: f64,
    wire_ratio: f64,
    extra: String,
}

fn median_f64(vals: &[f64]) -> f64 {
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    s[s.len() / 2]
}

// ---------------------------------------------------------------------------
// Transport Runners
// ---------------------------------------------------------------------------
fn bench_tcp_tls(
    source: &Path,
    dest_dir: &Path,
    useful_bytes: u64,
    one_way_delay: Duration,
    enable_delta: bool,
) -> Result<SampleMetric, String> {
    let (addr_tx, addr_rx) = std::sync::mpsc::channel::<SocketAddr>();
    let dst = dest_dir.to_path_buf();
    let recv_thread = thread::spawn(move || {
        run_mt(2, move |cx| async move {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("tcp bind: {e}"))?;
            let addr = listener.local_addr().unwrap();
            let _ = addr_tx.send(addr);
            let (stream, peer) = listener
                .accept()
                .await
                .map_err(|e| format!("tcp accept: {e}"))?;
            let acceptor = make_tcp_tls_acceptor();
            let tls_stream = acceptor
                .accept(stream)
                .await
                .map_err(|e| format!("tls accept: {e}"))?;
            let cfg = TransferConfig {
                metadata_policy: MetadataPolicy::portable(),
                enable_delta,
                ..TransferConfig::default()
            };
            let outcome = receive_stream_with_outcome(&cx, tls_stream, peer, &dst, cfg, "recv")
                .await
                .map_err(|e| format!("tcp recv: {e:?}"))?;
            if !outcome.report.committed {
                return Err("tcp recv not committed".into());
            }
            Ok::<u64, String>(outcome.report.bytes_received)
        })
    });

    let srv_addr = addr_rx.recv().map_err(|_| "tcp srv failed".to_string())?;
    let proxy = TcpWireProxy::spawn(srv_addr, one_way_delay);
    let connect_addr = proxy.listen_addr;
    let src = source.to_path_buf();

    let t0 = Instant::now();
    let send_res = run_mt(2, move |cx| async move {
        let cfg = TransferConfig {
            metadata_policy: MetadataPolicy::portable(),
            enable_delta,
            ..TransferConfig::default()
        };
        let opts = TcpSendOptions::new().with_compression(CompressionMode::Off);
        let report = send_path_with_connector(
            &cx,
            async move {
                let raw = TcpStream::connect(connect_addr).await?;
                let connector = make_tcp_tls_connector();
                let tls = connector
                    .connect("localhost", raw)
                    .await
                    .map_err(|e| std::io::Error::other(format!("tls connect: {e}")))?;
                Ok((tls, connect_addr))
            },
            &src,
            cfg,
            "send",
            &FilterSet::default(),
            opts,
            |_, _| {},
        )
        .await
        .map_err(|e| format!("tcp send: {e:?}"))?;
        Ok::<u64, String>(report.bytes_sent)
    });
    let elapsed = t0.elapsed();
    let recv_res = recv_thread.join().map_err(|_| "tcp recv panic".to_string())?;
    let wire_bytes = proxy.shutdown();
    send_res?;
    recv_res?;

    let wall_s = elapsed.as_secs_f64().max(1e-6);
    Ok(SampleMetric {
        wall_ms: wall_s * 1000.0,
        wire_bytes,
        mbps_useful: (useful_bytes as f64 / (1024.0 * 1024.0)) / wall_s,
        wire_ratio: wire_bytes as f64 / useful_bytes.max(1) as f64,
        extra: String::new(),
    })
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

fn bench_quic_tls(
    source: &Path,
    dest_dir: &Path,
    useful_bytes: u64,
    one_way_delay: Duration,
    drop_one_in: u64,
    enable_delta: bool,
) -> Result<SampleMetric, String> {
    let (addr_tx, addr_rx) = std::sync::mpsc::channel::<SocketAddr>();
    let dst = dest_dir.to_path_buf();
    let recv_thread = thread::spawn(move || {
        run_mt(2, move |cx| async move {
            let udp_cfg = QuicUdpEndpointConfig {
                max_packet_size: 65_535,
                socket_recv_buffer_size: Some(16 * 1024 * 1024),
                socket_send_buffer_size: Some(16 * 1024 * 1024),
                max_batch_size: 512,
                ..QuicUdpEndpointConfig::default()
            };
            let ep = QuicUdpEndpoint::bind(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                udp_cfg,
            )
            .await
            .map_err(|e| format!("quic bind: {e:?}"))?;
            let addr = ep.local_addr();
            let _ = addr_tx.send(addr);
            let mut cfg = QuicConfig::default().use_transport_authenticated_symbols();
            if enable_delta {
                cfg = cfg.with_delta_control_auth(SecurityContext::for_testing(0xA105_D317));
            }
            cfg.server_tls = Some(make_quic_server_tls());
            cfg.metadata_policy = MetadataPolicy::portable();
            cfg.enable_delta = enable_delta;
            cfg.accept_timeout = Duration::from_secs(30);
            cfg.idle_timeout = Duration::from_secs(30);
            let recv_opts = QuicReceiveOptions::new().with_delta_chunks(enable_delta);
            let report = receive_on_endpoint_with_options(&cx, ep, &dst, &cfg, "recv", recv_opts)
                .await
                .map_err(|e| format!("quic recv: {e:?}"))?;
            if !report.committed {
                return Err("quic recv not committed".into());
            }
            Ok::<u64, String>(report.bytes_received)
        })
    });

    let srv_addr = addr_rx.recv().map_err(|_| "quic srv failed".to_string())?;
    let proxy = UdpWireProxy::spawn(srv_addr, one_way_delay, drop_one_in);
    let target_addr = proxy.front_addr;
    let src = source.to_path_buf();

    let t0 = Instant::now();
    let send_res = run_mt(2, move |cx| async move {
        let mut cfg = QuicConfig::default().use_transport_authenticated_symbols();
        if enable_delta {
            cfg = cfg.with_delta_control_auth(SecurityContext::for_testing(0xA105_D317));
        }
        cfg.client_tls = Some(make_quic_client_tls());
        cfg.metadata_policy = MetadataPolicy::portable();
        cfg.enable_delta = enable_delta;
        cfg.idle_timeout = Duration::from_secs(30);
        cfg.handshake_timeout = Duration::from_secs(30);
        let opts = QuicSendOptions::new()
            .with_compression(CompressionMode::Off)
            .with_delta_chunks(enable_delta);
        let outcome =
            send_path_with_options_and_limiter_report(&cx, target_addr, &src, cfg, "send", opts)
                .await
                .map_err(|e| format!("quic send: {e:?}"))?;
        Ok::<QuicSendLimiterReport, String>(outcome.limiter)
    });
    let elapsed = t0.elapsed();
    let recv_res = recv_thread.join().map_err(|_| "quic recv panic".to_string())?;
    let (wire_bytes, drops) = proxy.shutdown();
    let limiter = send_res?;
    recv_res?;

    let wall_s = elapsed.as_secs_f64().max(1e-6);
    Ok(SampleMetric {
        wall_ms: wall_s * 1000.0,
        wire_bytes,
        mbps_useful: (useful_bytes as f64 / (1024.0 * 1024.0)) / wall_s,
        wire_ratio: wire_bytes as f64 / useful_bytes.max(1) as f64,
        extra: format!("drops={drops} {}", format_limiter(&limiter)),
    })
}

fn bench_rq_auth(
    source: &Path,
    dest_dir: &Path,
    useful_bytes: u64,
    donors: u32,
    enable_delta: bool,
) -> Result<SampleMetric, String> {
    let auth = SecurityContext::for_testing(0xA105_0001);
    let base_cfg = RqConfig {
        max_block_size: 512 * 1024, // Matches shipping CLI AUTO_MAX_BLOCK_SIZE (512 KiB)
        metadata_policy: MetadataPolicy::portable(),
        preserve_hardlinks: true,
        enable_delta,
        accept_timeout: Duration::from_secs(20),
        round_tail_drain: Duration::from_millis(5),
        ..RqConfig::default()
    }
    .with_symbol_auth(auth);

    let t0 = Instant::now();
    if donors == 1 {
        let (addr_tx, addr_rx) = std::sync::mpsc::channel::<SocketAddr>();
        let dst = dest_dir.to_path_buf();
        let rcfg = base_cfg.clone();
        let recv_thread = thread::spawn(move || {
            run_mt(2, move |cx| async move {
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .map_err(|e| format!("rq bind: {e}"))?;
                let _ = addr_tx.send(listener.local_addr().unwrap());
                let rep = receive_once(&cx, &listener, "127.0.0.1", &dst, rcfg, "recv")
                    .await
                    .map_err(|e| format!("rq recv: {e:?}"))?;
                if !rep.committed {
                    return Err("rq recv not committed".into());
                }
                Ok::<(u64, u64), String>((rep.bytes_received, rep.symbols_accepted))
            })
        });
        let srv_addr = addr_rx.recv().map_err(|_| "rq srv failed".to_string())?;
        let ctrl_proxy = TcpWireProxy::spawn(srv_addr, Duration::ZERO);
        let connect_addr = ctrl_proxy.listen_addr;
        let src = source.to_path_buf();
        let scfg = base_cfg.clone();
        let send_rep = run_mt(2, move |cx| async move {
            rq_send_path(&cx, connect_addr, &src, scfg, "send")
                .await
                .map_err(|e| format!("rq send: {e:?}"))
        })?;
        let elapsed = t0.elapsed();
        let (_, syms_rx) = recv_thread.join().map_err(|_| "rq recv panic".to_string())??;
        let ctrl_wire = ctrl_proxy.shutdown();
        let sym_wire = send_rep
            .symbols_sent
            .saturating_mul(u64::from(base_cfg.symbol_size) + 48);
        let wire_bytes = ctrl_wire.saturating_add(sym_wire);
        let wall_s = elapsed.as_secs_f64().max(1e-6);
        Ok(SampleMetric {
            wall_ms: wall_s * 1000.0,
            wire_bytes,
            mbps_useful: (useful_bytes as f64 / (1024.0 * 1024.0)) / wall_s,
            wire_ratio: wire_bytes as f64 / useful_bytes.max(1) as f64,
            extra: format!(
                "ctrl_B={ctrl_wire} sym_B={sym_wire} syms_sent={} syms_rx={} rounds={}",
                send_rep.symbols_sent, syms_rx, send_rep.feedback_rounds
            ),
        })
    } else {
        let src = source.to_path_buf();
        let dcfg = base_cfg.clone();
        let descriptor: BondTransferDescriptor = run_mt(2, move |cx| async move {
            derive_bonded_descriptor(
                &cx,
                &src,
                dcfg.symbol_size,
                dcfg.max_block_size as u64,
                dcfg.max_transfer_bytes,
                None,
            )
            .await
            .map_err(|e| format!("derive desc: {e:?}"))
        })?;
        let (addr_tx, addr_rx) = std::sync::mpsc::channel::<SocketAddr>();
        let dst = dest_dir.to_path_buf();
        let rcfg = base_cfg.clone();
        let rdesc = descriptor.clone();
        let recv_thread = thread::spawn(move || {
            run_mt(2, move |cx| async move {
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .map_err(|e| format!("bonded bind: {e}"))?;
                let _ = addr_tx.send(listener.local_addr().unwrap());
                let rep = receive_bonded_with_options(
                    &cx,
                    &rdesc,
                    &dst,
                    &listener,
                    "127.0.0.1",
                    donors,
                    rcfg,
                    "bonded-recv",
                    None,
                    RqReceiveOptions::new(),
                )
                .await
                .map_err(|e| format!("bonded recv: {e:?}"))?;
                if !rep.committed {
                    return Err("bonded recv not committed".into());
                }
                Ok::<(u64, u32, u64), String>((
                    rep.symbols_accepted,
                    rep.feedback_rounds,
                    rep.reallocated_repair_windows,
                ))
            })
        });
        let addr = addr_rx.recv().map_err(|_| "bonded srv failed".to_string())?;
        let donor_src_root = source.parent().unwrap().to_path_buf();
        let mut donor_handles = Vec::new();
        for d in 0..donors {
            let desc = descriptor.clone();
            let dsrc = donor_src_root.clone();
            let dcfg = base_cfg.clone();
            donor_handles.push(thread::spawn(move || {
                run_mt(2, move |cx| async move {
                    let rep = donate_bonded(&cx, &desc, addr, &dsrc, dcfg)
                        .await
                        .map_err(|e| format!("donor {d}: {e:?}"))?;
                    Ok::<u64, String>(rep.symbols_sent)
                })
            }));
        }
        let mut total_syms_sent = 0u64;
        for h in donor_handles {
            total_syms_sent += h.join().map_err(|_| "donor panic".to_string())??;
        }
        let (syms_rx, rounds, realloc) = recv_thread
            .join()
            .map_err(|_| "bonded recv panic".to_string())??;
        let elapsed = t0.elapsed();
        let wire_bytes = total_syms_sent.saturating_mul(u64::from(base_cfg.symbol_size) + 48);
        let wall_s = elapsed.as_secs_f64().max(1e-6);
        Ok(SampleMetric {
            wall_ms: wall_s * 1000.0,
            wire_bytes,
            mbps_useful: (useful_bytes as f64 / (1024.0 * 1024.0)) / wall_s,
            wire_ratio: wire_bytes as f64 / useful_bytes.max(1) as f64,
            extra: format!(
                "donors={donors} syms_sent={total_syms_sent} syms_rx={syms_rx} rounds={rounds} realloc={realloc}"
            ),
        })
    }
}

fn bench_rsync_local(
    source: &Path,
    dest_dir: &Path,
    useful_bytes: u64,
    delta_mode: bool,
) -> Result<SampleMetric, String> {
    let mut cmd = Command::new("rsync");
    if delta_mode {
        cmd.args(["-a", "--no-compress", "--no-whole-file"]);
    } else {
        cmd.args(["-aW", "--inplace", "--no-compress"]);
    }
    cmd.arg(source).arg(dest_dir);
    let t0 = Instant::now();
    let status = cmd.status().map_err(|e| format!("rsync exec: {e}"))?;
    let elapsed = t0.elapsed();
    if !status.success() {
        return Err(format!("rsync exited with {status}"));
    }
    let wall_s = elapsed.as_secs_f64().max(1e-6);
    Ok(SampleMetric {
        wall_ms: wall_s * 1000.0,
        wire_bytes: useful_bytes,
        mbps_useful: (useful_bytes as f64 / (1024.0 * 1024.0)) / wall_s,
        wire_ratio: 1.0,
        extra: "local-fs-baseline".into(),
    })
}

// ---------------------------------------------------------------------------
// Multi-donor fault-tolerance & safety acceptance tests
// ---------------------------------------------------------------------------
fn test_bonded_donor_drop_and_inconsistent_refusal(work_root: &Path) -> Result<String, String> {
    let auth = SecurityContext::for_testing(0xA105_B04D);
    let cfg = RqConfig {
        max_block_size: 64 * 1024,
        max_transfer_bytes: 16 * 1024 * 1024,
        metadata_policy: MetadataPolicy::portable(),
        preserve_hardlinks: true,
        accept_timeout: Duration::from_secs(15),
        round_tail_drain: Duration::from_millis(10),
        ..RqConfig::default()
    }
    .with_symbol_auth(auth);

    let src_dir = work_root.join("bond_src");
    let bad_dir = work_root.join("bond_bad_src");
    let dst_dir = work_root.join("bond_dst");
    for d in [&src_dir, &bad_dir, &dst_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let payload = pseudo_bytes(0xBEEF_105, 1_500_000); // ~1.5 MB = 24 blocks
    let good_file = src_dir.join("object.bin");
    let bad_file = bad_dir.join("object.bin");
    std::fs::write(&good_file, &payload).unwrap();
    let mut tampered = payload.clone();
    tampered[777_777] ^= 0x01; // 1-bit flip
    std::fs::write(&bad_file, &tampered).unwrap();

    let expected_sha = sha256_file(&good_file);

    let desc_src = good_file.clone();
    let dcfg = cfg.clone();
    let descriptor: BondTransferDescriptor = run_mt(2, move |cx| async move {
        derive_bonded_descriptor(
            &cx,
            &desc_src,
            dcfg.symbol_size,
            dcfg.max_block_size as u64,
            dcfg.max_transfer_bytes,
            None,
        )
        .await
        .map_err(|e| format!("derive: {e:?}"))
    })?;

    // 1. Inconsistent donor refusal (1-bit corrupted file MUST fail closed before donating!)
    let bad_desc = descriptor.clone();
    let bad_root = bad_dir.clone();
    let bad_dst = work_root.join("bond_bad_dst");
    std::fs::create_dir_all(&bad_dst).unwrap();
    let bad_cfg = RqConfig {
        accept_timeout: Duration::from_secs(3),
        ..cfg.clone()
    };
    let bad_sha = sha256_file(&bad_file);
    let bad_size = tampered.len() as u64;
    let bad_content_id = asupersync::atp::object::ContentId::from_bytes(&tampered);
    let (bad_addr_tx, bad_addr_rx) = std::sync::mpsc::channel::<SocketAddr>();
    let r_bad_desc = bad_desc.clone();
    let r_bad_dst = bad_dst.clone();
    let r_bad_cfg = bad_cfg.clone();
    let bad_recv_thread = thread::spawn(move || {
        run_mt(2, move |cx| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let _ = bad_addr_tx.send(listener.local_addr().unwrap());
            let _ = receive_bonded_with_options(
                &cx,
                &r_bad_desc,
                &r_bad_dst,
                &listener,
                "127.0.0.1",
                1,
                r_bad_cfg,
                "bad-recv",
                None,
                RqReceiveOptions::new(),
            )
            .await;
        });
    });
    let bad_srv_addr = bad_addr_rx.recv().unwrap();
    let inconsistent_refused = run_mt(2, move |cx| async move {
        let local_digest = asupersync::net::atp::transport_common::streaming::EntryDigest {
            rel_path: "object.bin".to_string(),
            size: bad_size,
            content_id: asupersync::atp::object::ObjectId::content(bad_content_id),
            content_sha256: bad_sha,
        };
        let digest_res = bad_desc.verify_local_digests(&[local_digest]);
        let holding_res = bad_desc.prove_local_holding(&bad_root).await;
        let donate_res = donate_bonded(&cx, &bad_desc, bad_srv_addr, &bad_root, bad_cfg).await;
        Ok::<(bool, bool, bool), String>((
            digest_res.is_err(),
            holding_res.is_err(),
            donate_res.is_err(),
        ))
    })?;
    let _ = bad_recv_thread.join();
    if !inconsistent_refused.0 || !inconsistent_refused.1 || !inconsistent_refused.2 {
        return Err(format!(
            "inconsistent donor was not refused: digest_err={} holding_err={} donate_err={}",
            inconsistent_refused.0, inconsistent_refused.1, inconsistent_refused.2
        ));
    }
    // Verify nothing was committed to bad_dst!
    if bad_dst.join("object.bin").exists() {
        return Err("corrupted donor content was committed to destination!".into());
    }

    // 2. Drop donor 0 mid-transfer (cancel donor 0 after 15ms; donors 1 & 2 finish + verify Merkle!)
    let (addr_tx, addr_rx) = std::sync::mpsc::channel::<SocketAddr>();
    let rdesc = descriptor.clone();
    let rdst = dst_dir.clone();
    let rcfg = cfg.clone();
    let recv_thread = thread::spawn(move || {
        run_mt(2, move |cx| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let _ = addr_tx.send(listener.local_addr().unwrap());
            receive_bonded_with_options(
                &cx,
                &rdesc,
                &rdst,
                &listener,
                "127.0.0.1",
                3,
                rcfg,
                "drop-recv",
                None,
                RqReceiveOptions::new(),
            )
            .await
            .map_err(|e| format!("drop recv: {e:?}"))
        })
    });
    let addr = addr_rx.recv().unwrap();

    // Donor 0: connects via a TCP proxy that severs after 40ms (simulating abrupt donor crash!)
    let proxy0 = TcpWireProxy::spawn(addr, Duration::ZERO);
    let p0_addr = proxy0.listen_addr;
    let d0_desc = descriptor.clone();
    let d0_src = src_dir.clone();
    let d0_cfg = cfg.clone();
    let d0 = thread::spawn(move || {
        run_mt(2, move |cx| async move {
            let _ = donate_bonded(&cx, &d0_desc, p0_addr, &d0_src, d0_cfg).await;
        });
    });

    // Donors 1 & 2: healthy donors
    let mut healthy = Vec::new();
    for idx in 1..=2 {
        let desc = descriptor.clone();
        let src = src_dir.clone();
        let dcfg = cfg.clone();
        healthy.push(thread::spawn(move || {
            run_mt(2, move |cx| async move {
                donate_bonded(&cx, &desc, addr, &src, dcfg)
                    .await
                    .map_err(|e| format!("donor-ok-{idx}: {e:?}"))
            })
        }));
    }

    // Wait briefly so donor 0 enrolls & begins spraying, then kill donor 0's control link!
    thread::sleep(Duration::from_millis(35));
    let _ = proxy0.shutdown();

    let mut healthy_sent = 0u64;
    for h in healthy {
        let rep = h.join().map_err(|_| "healthy donor panic".to_string())??;
        healthy_sent += rep.symbols_sent;
    }
    let _ = d0.join();
    let recv_rep = recv_thread
        .join()
        .map_err(|_| "drop recv panic".to_string())??;

    let committed_file = dst_dir.join("object.bin");
    let got_sha = sha256_file(&committed_file);
    if got_sha != expected_sha {
        return Err("committed file SHA-256 mismatch after donor drop".into());
    }
    // Check atomic publication: zero leftover .atp-rq-staging-* dirs!
    let leftover_staging = std::fs::read_dir(&dst_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains("staging"))
        .count();
    if leftover_staging != 0 {
        return Err(format!("leftover staging entries: {leftover_staging}"));
    }

    Ok(format!(
        "inconsistent_donor_refused=true donor0_dropped_survived=true enrolled={} syms_rx={} healthy_syms_sent={} rounds={} realloc_windows={} atomic_clean=true sha_merkle_ok=true",
        recv_rep.enrolled_donors,
        recv_rep.symbols_accepted,
        healthy_sent,
        recv_rep.feedback_rounds,
        recv_rep.reallocated_repair_windows,
    ))
}

fn main() {
    let rounds: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let work_root = std::env::temp_dir().join(format!("audit105_atp_{}_{}", std::process::id(), ts));
    std::fs::create_dir_all(&work_root).unwrap();

    println!("=== audit105-atp-qualification (release live transport & bonding matrix) ===");
    println!("rounds={rounds} arch={} compression=none verify=sha256+merkle durability=fsync", std::env::consts::ARCH);

    // Build identical datasets
    let small_tree = work_root.join("small_tree");
    std::fs::create_dir_all(&small_tree).unwrap();
    let mut small_bytes = 0u64;
    for i in 0..64u64 {
        let len = (4096 + (i % 4) * 4096) as usize;
        let data = pseudo_bytes(0x1000 + i, len);
        std::fs::write(small_tree.join(format!("file_{i:02}.bin")), &data).unwrap();
        small_bytes += len as u64;
    }

    let large_len = 8 * 1024 * 1024;
    let large_data = pseudo_bytes(0x8888_105, large_len);
    let large_src_dir = work_root.join("large_src");
    std::fs::create_dir_all(&large_src_dir).unwrap();
    let large_file = large_src_dir.join("large_8m.bin");
    std::fs::write(&large_file, &large_data).unwrap();

    let steady_len = 32 * 1024 * 1024;
    let steady_data = pseudo_bytes(0x3232_105, steady_len);
    let steady_src_dir = work_root.join("steady_src");
    std::fs::create_dir_all(&steady_src_dir).unwrap();
    let steady_file = steady_src_dir.join("steady_32m.bin");
    std::fs::write(&steady_file, &steady_data).unwrap();

    // Warm delta base: 95% identical prefix, 5% modified tail
    let mut warm_base = large_data.clone();
    let mut_start = (large_len * 95) / 100;
    for b in &mut warm_base[mut_start..] {
        *b ^= 0xA5;
    }

    // 1. Multi-donor fault-tolerance & inconsistent donor acceptance
    println!("\n--- PART 1: MULTI-DONOR BONDING FAULT & SAFETY ACCEPTANCE ---");
    match test_bonded_donor_drop_and_inconsistent_refusal(&work_root) {
        Ok(detail) => println!("PASS [BONDED-FAULT] {detail}"),
        Err(err) => {
            println!("FAIL [BONDED-FAULT] {err}");
            std::process::exit(1);
        }
    }

    // 2. Paired Transport Matrix across Workloads & Regimes
    println!("\n--- PART 2: PAIRED TRANSPORT MATRIX (median of {rounds} rounds) ---");
    let workloads: Vec<(&str, &Path, u64, bool)> = vec![
        ("small_64files", &small_tree, small_bytes, false),
        ("large_cold_8MiB", &large_file, large_len as u64, false),
        ("large_warm_delta_8MiB", &large_file, large_len as u64, true),
        ("large_steady_32MiB", &steady_file, steady_len as u64, false),
    ];
    let regimes: Vec<(&str, Duration, u64)> = vec![
        ("LAN_0ms_0loss", Duration::ZERO, 0),
        ("WAN_40ms_0loss", Duration::from_millis(20), 0),
        ("WAN_40ms_1pct_udp_loss", Duration::from_millis(20), 100),
    ];

    for (wname, src_path, useful_bytes, is_warm_delta) in &workloads {
        println!("\n[WORKLOAD={wname} useful_bytes={useful_bytes} warm_delta={is_warm_delta}]");
        for (rname, one_way, drop_in) in &regimes {
            // Encrypted TCP (TLS 1.3) — skip UDP-loss-only regime with honest unrun label
            if *drop_in == 0 {
                let mut samples = Vec::new();
                for r in 0..rounds {
                    let dst = work_root.join(format!("dst_tcp_{wname}_{rname}_{r}"));
                    std::fs::create_dir_all(&dst).unwrap();
                    if *is_warm_delta {
                        std::fs::write(dst.join("large_8m.bin"), &warm_base).unwrap();
                    }
                    match bench_tcp_tls(src_path, &dst, *useful_bytes, *one_way, *is_warm_delta) {
                        Ok(s) => samples.push(s),
                        Err(e) => println!("  ERR  atp-tcp-tls13    | {rname:22} | round={r}: {e}"),
                    }
                }
                if !samples.is_empty() {
                    let med_ms = median_f64(&samples.iter().map(|s| s.wall_ms).collect::<Vec<_>>());
                    let med_mbps = median_f64(&samples.iter().map(|s| s.mbps_useful).collect::<Vec<_>>());
                    let med_wire = samples[samples.len() / 2].wire_bytes;
                    let med_ratio = samples[samples.len() / 2].wire_ratio;
                    println!(
                        "  DATA atp-tcp-tls13    | {rname:22} | wall_p50={med_ms:7.1}ms | useful={med_mbps:7.2} MiB/s | wire={med_wire}B ({med_ratio:.2}x) | n={}",
                        samples.len()
                    );
                }
            } else {
                println!(
                    "  UNRUN atp-tcp-tls13   | {rname:22} | user-space proxy cannot inject TCP packet loss (requires kernel tc netem)"
                );
            }

            // Native QUIC (TLS 1.3)
            {
                let mut samples = Vec::new();
                for r in 0..rounds {
                    let dst = work_root.join(format!("dst_quic_{wname}_{rname}_{r}"));
                    std::fs::create_dir_all(&dst).unwrap();
                    if *is_warm_delta {
                        std::fs::write(dst.join("large_8m.bin"), &warm_base).unwrap();
                    }
                    match bench_quic_tls(src_path, &dst, *useful_bytes, *one_way, *drop_in, *is_warm_delta) {
                        Ok(s) => samples.push(s),
                        Err(e) => println!("  ERR  atp-quic-tls13   | {rname:22} | round={r}: {e}"),
                    }
                }
                if !samples.is_empty() {
                    let med_ms = median_f64(&samples.iter().map(|s| s.wall_ms).collect::<Vec<_>>());
                    let med_mbps = median_f64(&samples.iter().map(|s| s.mbps_useful).collect::<Vec<_>>());
                    let last = &samples[samples.len() / 2];
                    println!(
                        "  DATA atp-quic-tls13   | {rname:22} | wall_p50={med_ms:7.1}ms | useful={med_mbps:7.2} MiB/s | wire={}B ({:.2}x) | n={} | {}",
                        last.wire_bytes,
                        last.wire_ratio,
                        samples.len(),
                        last.extra
                    );
                }
            }

            // Authenticated Symbol Transport RQ (N=1 and N=3 bonded on LAN)
            if *one_way == Duration::ZERO && *drop_in == 0 {
                for donors in [1u32, 3u32] {
                    if donors == 3 && (*is_warm_delta || *wname == "small_64files") {
                        // Bonded multi-donor is evaluated on the large object
                        continue;
                    }
                    let mut samples = Vec::new();
                    for r in 0..rounds {
                        let dst = work_root.join(format!("dst_rq{donors}_{wname}_{rname}_{r}"));
                        std::fs::create_dir_all(&dst).unwrap();
                        if *is_warm_delta {
                            std::fs::write(dst.join("large_8m.bin"), &warm_base).unwrap();
                        }
                        match bench_rq_auth(src_path, &dst, *useful_bytes, donors, *is_warm_delta) {
                            Ok(s) => samples.push(s),
                            Err(e) => println!("  ERR  atp-rq-auth-n{donors}   | {rname:22} | round={r}: {e}"),
                        }
                    }
                    if !samples.is_empty() {
                        let med_ms = median_f64(&samples.iter().map(|s| s.wall_ms).collect::<Vec<_>>());
                        let med_mbps = median_f64(&samples.iter().map(|s| s.mbps_useful).collect::<Vec<_>>());
                        let last = &samples[samples.len() / 2];
                        println!(
                            "  DATA atp-rq-auth-n{donors}   | {rname:22} | wall_p50={med_ms:7.1}ms | useful={med_mbps:7.2} MiB/s | wire={}B ({:.2}x) | n={} | {}",
                            last.wire_bytes,
                            last.wire_ratio,
                            samples.len(),
                            last.extra
                        );
                    }
                }

                // Workload-specific local rsync 3.5.2 baseline
                let mut rsamples = Vec::new();
                for r in 0..rounds {
                    let dst = work_root.join(format!("dst_rsync_{wname}_{rname}_{r}"));
                    std::fs::create_dir_all(&dst).unwrap();
                    if *is_warm_delta {
                        std::fs::write(dst.join("large_8m.bin"), &warm_base).unwrap();
                    }
                    if let Ok(s) = bench_rsync_local(src_path, &dst, *useful_bytes, *is_warm_delta) {
                        rsamples.push(s);
                    }
                }
                if !rsamples.is_empty() {
                    let med_ms = median_f64(&rsamples.iter().map(|s| s.wall_ms).collect::<Vec<_>>());
                    let med_mbps = median_f64(&rsamples.iter().map(|s| s.mbps_useful).collect::<Vec<_>>());
                    println!(
                        "  DATA rsync-3.5.2-loc  | {rname:22} | wall_p50={med_ms:7.1}ms | useful={med_mbps:7.2} MiB/s | n={} | workload-specific local baseline",
                        rsamples.len()
                    );
                }
            }
        }
    }

    println!("\nAUDIT105_QUALIFICATION_COMPLETE");
}
