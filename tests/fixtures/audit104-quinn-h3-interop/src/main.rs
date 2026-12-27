//! Standalone independent-peer QUIC & HTTP/3 interoperability suite (Issue #104).
//!
//! Exercises asupersync's public native QUIC (`ManagedQuicEndpoint`,
//! `NativeQuicUdpConnection`) and HTTP/3 (`NativeH3Client`, `NativeH3Router`)
//! over real loopback UDP against pinned independent standards-based peers
//! (`quinn 0.11.12` + `h3 0.0.9` / `h3-quinn 0.0.12`). Kept as a standalone
//! workspace fixture outside asupersync's own Cargo workspace so no external
//! QUIC/Tokio dependency ever enters asupersync's dependency graph.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufReader};
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use asupersync::atp::adapter::live::{
    LiveAdapterBudget, LiveMasqueConnectUdpClient, LiveMasqueConnectUdpConfig, LiveSessionSecurity,
    LiveWebTransportClient, LiveWebTransportConfig,
};
use asupersync::bytes::Bytes as AsupBytes;
use asupersync::cx::Cx;
use asupersync::http::h3::{NativeH3Client, NativeH3ClientConfig, NativeH3ClientError};
use asupersync::http::h3_native::{H3PseudoHeaders, H3RequestHead, H3Settings};
use asupersync::http::h3_quic::NativeH3Session;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::net::atp::crypto::TransportCipherSuite;
use asupersync::net::atp::transport_common::TransferLimit;
use asupersync::net::atp::transport_quic::QuicReceiveOutcome;
use asupersync::net::atp::transport_quic::listener::{QuicListenEvent, QuicListenOptions, listen};
use asupersync::net::quic_core::{
    ConnectionId, ProtectedHeaderPrefix, TransportParameters, encode_version_negotiation,
};
use asupersync::net::quic_native::handshake_driver::{
    QuicHandshakeDriver, client_config as asup_client_tls, server_config as asup_server_tls,
};
use asupersync::net::quic_native::managed_endpoint::RetryPolicy;
use asupersync::net::quic_native::{
    ManagedEndpointConfig, ManagedQuicEndpoint, NativeQuicConnectionConfig,
    NativeQuicUdpConnection, PathValidationStats, QuicConnectionState, QuicUdpEndpoint,
    QuicUdpEndpointConfig,
};
use asupersync::runtime::RuntimeBuilder;
use asupersync::types::CancelKind;
use asupersync::web::extract::RawBody;
use asupersync::web::{
    FnHandler, FnHandler1, NativeH3Router, NativeH3RouterIngress, Response, Router, StatusCode,
    get, post,
};
use bytes::Buf;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::UdpSocket as TokioUdpSocket;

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

const QUIC_ALPN: &[u8] = b"asup-interop";
const H3_ALPN: &[u8] = b"h3";

fn run_asup<F, Fut, T>(f: F) -> T
where
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let rt = RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync runtime");
    let handle = rt.handle();
    rt.block_on(handle.spawn(async move {
        let cx = Cx::current().expect("runtime task Cx");
        f(cx).await
    }))
}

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
fn quinn_server_config(alpn: &[u8], max_datagram: Option<usize>) -> quinn::ServerConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![parse_cert(LEAF_CERT_PEM)], parse_key(LEAF_KEY_PEM))
        .expect("server cert");
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic_tls = QuicServerConfig::try_from(tls).expect("quinn server tls");
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(32u32.into());
    transport.max_concurrent_uni_streams(16u32.into());
    transport.stream_receive_window(32_768u32.into());
    transport.datagram_receive_buffer_size(max_datagram);
    transport.max_idle_timeout(Some(Duration::from_secs(10).try_into().unwrap()));
    cfg.transport_config(Arc::new(transport));
    cfg
}

#[allow(deprecated)]
fn quinn_client_config(
    alpn: &[u8],
    max_datagram: Option<usize>,
    idle_timeout: Duration,
) -> quinn::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(parse_cert(CA_CERT_PEM)).expect("add ca");
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic_tls = QuicClientConfig::try_from(tls).expect("quinn client tls");
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(32u32.into());
    transport.max_concurrent_uni_streams(16u32.into());
    transport.datagram_receive_buffer_size(max_datagram);
    transport.max_idle_timeout(Some(idle_timeout.try_into().unwrap()));
    cfg.transport_config(Arc::new(transport));
    cfg
}

fn asup_conn_config(max_datagram: usize) -> NativeQuicConnectionConfig {
    NativeQuicConnectionConfig {
        max_local_bidi: 16,
        max_local_uni: 8,
        send_window: 1 << 16,
        recv_window: 1 << 16,
        connection_send_limit: 2 << 20,
        connection_recv_limit: 2 << 20,
        max_datagram_frame_size: max_datagram,
        ..NativeQuicConnectionConfig::default()
    }
}

fn build_asup_tp(
    config: NativeQuicConnectionConfig,
    idle_timeout_ms: Option<u64>,
    disable_active_migration: bool,
) -> TransportParameters {
    TransportParameters {
        max_udp_payload_size: Some(1_200),
        initial_max_data: Some(config.connection_recv_limit),
        initial_max_stream_data_bidi_local: Some(config.recv_window),
        initial_max_stream_data_bidi_remote: Some(config.recv_window),
        initial_max_stream_data_uni: Some(config.recv_window),
        initial_max_streams_bidi: Some(config.max_local_bidi),
        initial_max_streams_uni: Some(config.max_local_uni),
        max_idle_timeout: idle_timeout_ms,
        disable_active_migration,
        max_datagram_frame_size: if config.max_datagram_frame_size > 0 {
            Some(config.max_datagram_frame_size as u64)
        } else {
            None
        },
        ..TransportParameters::default()
    }
}

fn encode_asup_tp(
    config: NativeQuicConnectionConfig,
    idle_timeout_ms: Option<u64>,
    disable_active_migration: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    build_asup_tp(config, idle_timeout_ms, disable_active_migration)
        .encode(&mut out)
        .expect("encode tp");
    out
}

async fn asup_connect_to(
    cx: &Cx,
    server_addr: SocketAddr,
    alpn: &[u8],
    roots: Vec<CertificateDer<'static>>,
    server_name: &str,
    max_datagram: usize,
) -> Result<NativeQuicUdpConnection, String> {
    let ep = QuicUdpEndpoint::bind(
        cx,
        "127.0.0.1:0".parse().unwrap(),
        QuicUdpEndpointConfig {
            max_packet_size: 16_384,
            ..QuicUdpEndpointConfig::default()
        },
    )
    .await
    .map_err(|e| format!("bind client udp: {e:?}"))?;

    let tls = asup_client_tls(roots, vec![alpn.to_vec()]).map_err(|e| format!("tls cfg: {e:?}"))?;
    let initial_dcid = ConnectionId::new(b"a104init").unwrap();
    let client_cid = ConnectionId::new(b"a104cli1").unwrap();
    let cfg = asup_conn_config(max_datagram);
    let tp = build_asup_tp(cfg, Some(10_000), false);
    let driver = QuicHandshakeDriver::client_for_connection_id(
        tls,
        ServerName::try_from(server_name.to_string()).map_err(|e| format!("sni: {e}"))?,
        tp,
        client_cid,
    )
    .map_err(|e| format!("driver: {e:?}"))?;

    NativeQuicUdpConnection::connect(
        cx,
        ep,
        server_addr,
        driver,
        initial_dcid,
        client_cid,
        cfg,
        alpn,
    )
    .await
    .map_err(|e| format!("{e:?}"))
}

// Helper: spawn an asupersync ManagedQuicEndpoint echo server
fn spawn_asup_managed_echo_server(
    retry_policy: RetryPolicy,
    idle_timeout_ms: Option<u64>,
) -> (
    tokio::sync::oneshot::Receiver<SocketAddr>,
    Arc<AtomicBool>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<Result<(usize, usize, PathValidationStats), String>>,
) {
    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel::<SocketAddr>();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let served_total = Arc::new(AtomicUsize::new(0));
    let served_srv = Arc::clone(&served_total);

    let handle = tokio::task::spawn_blocking(move || {
        run_asup(move |cx| async move {
            let cfg = asup_conn_config(1200);
            let mut ep = ManagedQuicEndpoint::bind(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                ManagedEndpointConfig {
                    is_server: true,
                    packet_batch_size: 16,
                    connection_config: cfg,
                    ..ManagedEndpointConfig::default()
                },
            )
            .await
            .map_err(|e| format!("managed bind: {e:?}"))?;

            let tls = asup_server_tls(
                vec![parse_cert(LEAF_CERT_PEM)],
                parse_key(LEAF_KEY_PEM),
                vec![QUIC_ALPN.to_vec()],
            )
            .map_err(|e| format!("asup server tls: {e:?}"))?;
            let tp = encode_asup_tp(cfg, idle_timeout_ms, false);
            ep.configure_authenticated_server(&cx, tls, tp, QUIC_ALPN)
                .map_err(|e| format!("configure server: {e:?}"))?;
            ep.set_retry_policy(retry_policy);
            ep.set_authenticated_accept_limit(16)
                .map_err(|e| format!("accept limit: {e:?}"))?;

            let addr = ep.local_addr();
            let _ = addr_tx.send(addr);

            let mut accepted_cids: Vec<ConnectionId> = Vec::new();
            let mut echoed_streams: HashSet<(ConnectionId, u64)> = HashSet::new();
            let mut stream_bufs: HashMap<(ConnectionId, u64), Vec<u8>> = HashMap::new();
            let started = Instant::now();

            let _ = ep
                .run_event_loop_with_application(&cx, |cx, endpoint, _task_cx| {
                    while let Some((cid, res)) = endpoint.take_authenticated_accept_result_with_id()
                    {
                        if res.is_ok() {
                            accepted_cids.push(cid);
                        }
                    }
                    let mut live_cids = Vec::new();
                    for cid in accepted_cids.iter().copied() {
                        let ok = endpoint.with_connection_mut(cx, cid, |conn| {
                            while let Ok(Some(ready)) = conn.next_readable_stream(cx) {
                                let sid = ready.stream_id;
                                if echoed_streams.contains(&(cid, sid.0)) {
                                    continue;
                                }
                                loop {
                                    match conn.read_stream(cx, sid, 64 * 1024) {
                                        Ok(chunk) if !chunk.is_empty() => {
                                            stream_bufs
                                                .entry((cid, sid.0))
                                                .or_default()
                                                .extend_from_slice(&chunk);
                                        }
                                        _ => break,
                                    }
                                }
                                if conn.is_stream_eof(sid).unwrap_or(false) {
                                    let data =
                                        stream_bufs.remove(&(cid, sid.0)).unwrap_or_default();
                                    let _ = conn.write_stream(cx, sid, AsupBytes::from(data), true);
                                    echoed_streams.insert((cid, sid.0));
                                    served_srv.fetch_add(1, Ordering::AcqRel);
                                }
                            }
                        });
                        if ok.is_ok() {
                            live_cids.push(cid);
                        }
                    }
                    accepted_cids = live_cids;
                    if stop_srv.load(Ordering::Acquire) || started.elapsed() > Duration::from_secs(15)
                    {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    }
                })
                .await;

            let stats = ep.connection_stats();
            let mut still_established = 0usize;
            for cid in accepted_cids.iter().copied() {
                if ep
                    .with_connection_mut(&cx, cid, |conn| {
                        conn.state() == QuicConnectionState::Established
                    })
                    .unwrap_or(false)
                {
                    still_established += 1;
                }
            }
            let _ = ep.shutdown(&cx).await;
            Ok::<_, String>((
                stats.active_connections,
                still_established,
                ep.path_validation_stats(),
            ))
        })
    });

    (addr_rx, stop, served_total, handle)
}

// ---------------------------------------------------------------------------
// QUIC-1: asupersync client -> quinn server (flow-control chunking >64 KiB,
//         uni stream, RFC 9221 datagram, and non-advertised datagram refusal)
// ---------------------------------------------------------------------------
async fn case_quic_asup_client_to_quinn_server() -> Result<String, String> {
    let server_ep = quinn::Endpoint::server(
        quinn_server_config(QUIC_ALPN, Some(1200)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .map_err(|e| format!("quinn server bind: {e}"))?;
    let server_addr = server_ep.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let incoming = server_ep.accept().await.ok_or("no incoming")?;
        let conn = incoming.await.map_err(|e| format!("quinn accept: {e}"))?;
        let dg_task = {
            let conn = conn.clone();
            tokio::spawn(async move {
                if let Ok(dg) = conn.read_datagram().await {
                    let mut reply = b"dg-echo:".to_vec();
                    reply.extend_from_slice(&dg);
                    let _ = conn.send_datagram(bytes::Bytes::from(reply));
                }
            })
        };
        let uni_task = {
            let conn = conn.clone();
            tokio::spawn(async move {
                let mut rx = conn.accept_uni().await.map_err(|e| format!("accept_uni: {e}"))?;
                let data = rx
                    .read_to_end(16 * 1024)
                    .await
                    .map_err(|e| format!("read_uni: {e}"))?;
                Ok::<Vec<u8>, String>(data)
            })
        };
        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| format!("accept_bi: {e}"))?;
        let req = recv
            .read_to_end(256 * 1024)
            .await
            .map_err(|e| format!("read_bi: {e}"))?;
        send.write_all(&req)
            .await
            .map_err(|e| format!("write_bi: {e}"))?;
        send.finish().map_err(|e| format!("finish_bi: {e}"))?;
        let uni_data = uni_task.await.map_err(|e| format!("uni join: {e}"))??;
        let _ = tokio::time::timeout(Duration::from_secs(2), dg_task).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        Ok::<(usize, usize), String>((req.len(), uni_data.len()))
    });

    // Also verify datagram negotiation: connect to a quinn server with datagrams DISABLED
    let no_dg_ep = quinn::Endpoint::server(
        quinn_server_config(QUIC_ALPN, None),
        "127.0.0.1:0".parse().unwrap(),
    )
    .map_err(|e| format!("no_dg bind: {e}"))?;
    let no_dg_addr = no_dg_ep.local_addr().unwrap();
    let no_dg_task = tokio::spawn(async move {
        if let Some(inc) = no_dg_ep.accept().await {
            let _conn = inc.await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });

    let client_res = tokio::task::spawn_blocking(move || {
        run_asup(move |cx| async move {
            // Verify unnegotiated datagrams are refused rather than sent blindly
            let mut no_dg_conn = asup_connect_to(
                &cx,
                no_dg_addr,
                QUIC_ALPN,
                vec![parse_cert(CA_CERT_PEM)],
                "localhost",
                1200,
            )
            .await?;
            let dg_refused = no_dg_conn
                .connection_mut()
                .send_datagram(&cx, AsupBytes::from_static(b"must-fail"))
                .is_err();
            if !dg_refused {
                return Err("datagram send unexpectedly succeeded when peer did not negotiate datagrams".into());
            }

            let mut conn = asup_connect_to(
                &cx,
                server_addr,
                QUIC_ALPN,
                vec![parse_cert(CA_CERT_PEM)],
                "localhost",
                1200,
            )
            .await?;
            // 96 KiB > 64 KiB initial window -> exercises real MAX_STREAM_DATA replenishment!
            let payload: Vec<u8> = (0..98_304).map(|i| (i % 251) as u8).collect();
            let bidi = conn
                .connection_mut()
                .open_bidi_stream(&cx)
                .map_err(|e| format!("open_bidi: {e:?}"))?;
            conn.connection_mut()
                .configure_stream_receive_window(&cx, bidi, 65_536)
                .map_err(|e| format!("configure_recv_window: {e:?}"))?;

            let uni = conn
                .connection_mut()
                .open_uni_stream(&cx)
                .map_err(|e| format!("open_uni: {e:?}"))?;
            conn.connection_mut()
                .write_stream(&cx, uni, AsupBytes::from_static(b"asup-uni-hello"), true)
                .map_err(|e| format!("write_uni: {e:?}"))?;

            conn.connection_mut()
                .send_datagram(&cx, AsupBytes::from_static(b"asup-dg-ping"))
                .map_err(|e| format!("send_datagram: {e:?}"))?;

            let mut sent_offset = 0usize;
            let mut echoed = Vec::new();
            let mut dg_echo = Vec::new();
            let mut fin = false;
            let deadline = Instant::now() + Duration::from_secs(8);
            while (sent_offset < payload.len() || !fin || dg_echo.is_empty())
                && Instant::now() < deadline
            {
                if sent_offset < payload.len() {
                    let credit = conn
                        .connection()
                        .inner()
                        .stream_send_credit_remaining(bidi) as usize;
                    let chunk_len = credit.min(16 * 1024).min(payload.len() - sent_offset);
                    if chunk_len > 0 {
                        let next_end = sent_offset + chunk_len;
                        let is_last = next_end == payload.len();
                        conn.connection_mut()
                            .write_stream(
                                &cx,
                                bidi,
                                AsupBytes::copy_from_slice(&payload[sent_offset..next_end]),
                                is_last,
                            )
                            .map_err(|e| format!("write_bidi@{sent_offset}: {e:?}"))?;
                        sent_offset = next_end;
                    }
                }
                let _ = conn.flush(&cx).await;
                let _ = conn.drive_io_once(&cx, Duration::from_millis(100)).await;
                loop {
                    match conn.connection_mut().read_stream(&cx, bidi, 64 * 1024) {
                        Ok(chunk) if !chunk.is_empty() => echoed.extend_from_slice(&chunk),
                        Ok(_) => break,
                        Err(e) => return Err(format!("read_stream: {e:?}")),
                    }
                }
                if conn.connection().is_stream_eof(bidi).unwrap_or(false) {
                    fin = true;
                }
                while let Some(dg) = conn.connection_mut().recv_datagram() {
                    dg_echo = dg.to_vec();
                }
            }
            if echoed != payload {
                return Err(format!(
                    "bidi echo mismatch: sent={sent_offset} got={} fin={fin} expected={}",
                    echoed.len(),
                    payload.len()
                ));
            }
            if dg_echo != b"dg-echo:asup-dg-ping" {
                return Err(format!("datagram echo mismatch: got {dg_echo:?}"));
            }
            Ok::<(usize, Vec<u8>), String>((echoed.len(), dg_echo))
        })
    })
    .await
    .map_err(|e| format!("client join: {e}"))??;

    let _ = no_dg_task.await;
    let (srv_bi, srv_uni) = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .map_err(|_| "server timeout".to_string())?
        .map_err(|e| format!("server join: {e}"))??;

    Ok(format!(
        "bidi_echo={}B(>64KiB_flow_ctrl) uni={}B datagram={} unnegotiated_dg_refused=true (srv_rx={}B)",
        client_res.0,
        srv_uni,
        String::from_utf8_lossy(&client_res.1),
        srv_bi
    ))
}

/// What our sender got through to a quinn server.
#[derive(Debug, PartialEq, Eq)]
struct SentToQuinn {
    written: usize,
    /// How often nothing was queued any more and quinn's credit was used up.
    blocked: usize,
    /// No byte could be written for [`NO_PROGRESS_LIMIT`].
    timed_out: bool,
}

const NO_PROGRESS_LIMIT: Duration = Duration::from_secs(4);

/// The default of `quinn::TransportConfig::stream_receive_window`.
const QUINN_DEFAULT_STREAM_WINDOW: usize = 1_250_000;

/// E2E-QUIC-06: our client sends 5 MB to a quinn server with its default
/// window of 1.25 MB, twenty times our own `send_window`. quinn announces new
/// credit only after an eighth of its window has been read, so a sender that
/// takes its smaller `send_window` for the peer's limit waits for ever.
///
/// The server reads only once our side has used up the credit. With
/// `server_reads` false it never does; then the sender has to stop at exactly
/// quinn's window and to notice that nothing moves.
async fn case_quic_asup_client_fills_quinn_window(server_reads: bool) -> Result<String, String> {
    let mut server_config = quinn_server_config(QUIC_ALPN, None);
    server_config.transport_config(Arc::new(quinn::TransportConfig::default()));
    let server_ep = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
        .map_err(|e| format!("quinn server bind: {e}"))?;
    let server_addr = server_ep.local_addr().unwrap();
    let blocked = Arc::new(tokio::sync::Notify::new());
    let client_is_blocked = Arc::clone(&blocked);
    let server_done = Arc::new(AtomicBool::new(false));
    let server_has_all = Arc::clone(&server_done);

    let server_task = tokio::spawn(async move {
        let incoming = server_ep.accept().await.ok_or("no incoming")?;
        let conn = incoming.await.map_err(|e| format!("quinn accept: {e}"))?;
        let mut recv = conn
            .accept_uni()
            .await
            .map_err(|e| format!("accept_uni: {e}"))?;
        blocked.notified().await;
        let mut received = Vec::new();
        if server_reads {
            received = recv
                .read_to_end(8 << 20)
                .await
                .map_err(|e| format!("read_to_end: {e}"))?;
        }
        server_has_all.store(true, Ordering::Release);
        // The peer's close ends the connection.
        let _ = tokio::time::timeout(2 * NO_PROGRESS_LIMIT, conn.closed()).await;
        let frames = conn.stats().frame_rx;
        Ok::<_, String>((received, frames.stream_data_blocked))
    });

    let payload = upload_body(5_000_000);
    let expected = payload.clone();
    let sent = tokio::task::spawn_blocking(move || {
        run_asup(move |cx| async move {
            let roots = vec![parse_cert(CA_CERT_PEM)];
            let mut conn =
                asup_connect_to(&cx, server_addr, QUIC_ALPN, roots, "localhost", 0).await?;
            let stream = conn
                .connection_mut()
                .open_uni_stream(&cx)
                .map_err(|e| format!("open_uni: {e:?}"))?;
            let mut sent = SentToQuinn {
                written: 0,
                blocked: 0,
                timed_out: false,
            };
            let mut waits = false;
            let mut progress = Instant::now();
            // The last bytes leave after the last write, until quinn has them.
            while sent.written < payload.len() || !server_done.load(Ordering::Acquire) {
                let connection = conn.connection();
                let credit = connection
                    .inner()
                    .stream_send_credit_remaining(stream)
                    .min(connection.inner().streams().connection_send_remaining());
                let left = payload.len() - sent.written;
                if credit > 0 && left > 0 {
                    let len = left.min(16 << 10).min(credit as usize);
                    let end = sent.written + len;
                    let chunk = AsupBytes::copy_from_slice(&payload[sent.written..end]);
                    conn.connection_mut()
                        .write_stream(&cx, stream, chunk, end == payload.len())
                        .map_err(|e| format!("write@{}: {e:?}", sent.written))?;
                    sent.written = end;
                    waits = false;
                    progress = Instant::now();
                    continue;
                }
                if left > 0 && !waits && !connection.has_pending_stream_frames(stream) {
                    // Nothing waits here, so it is quinn's credit that is used
                    // up. A write says so, and tells quinn.
                    if conn
                        .connection_mut()
                        .write_stream(&cx, stream, AsupBytes::from_static(b"x"), false)
                        .is_ok()
                    {
                        return Err(format!("a write beyond the credit @{}", sent.written));
                    }
                    sent.blocked += 1;
                    waits = true;
                    client_is_blocked.notify_one();
                }
                if progress.elapsed() > NO_PROGRESS_LIMIT {
                    sent.timed_out = true;
                    break;
                }
                conn.flush(&cx).await.map_err(|e| format!("flush: {e:?}"))?;
                conn.drive_io_once(&cx, Duration::from_millis(20))
                    .await
                    .map_err(|e| format!("drive@{}: {e:?}", sent.written))?;
            }
            let _ = conn.close(&cx, 0).await;
            Ok::<_, String>(sent)
        })
    })
    .await
    .map_err(|e| format!("client join: {e}"))??;

    let (received, told) = tokio::time::timeout(3 * NO_PROGRESS_LIMIT, server_task)
        .await
        .map_err(|_| format!("the server does not end, {sent:?}"))?
        .map_err(|e| format!("server join: {e}"))??;
    let summary = format!(
        "written={} blocked={} stream_data_blocked_frames={told}",
        sent.written, sent.blocked
    );
    if sent.blocked == 0 || told == 0 {
        return Err(format!("the sender was never blocked: {summary}"));
    }
    if server_reads {
        if sent.timed_out || received != expected {
            return Err(format!("incomplete: {summary} received={}", received.len()));
        }
        return Ok(format!(
            "{summary} received={} identical=true",
            received.len()
        ));
    }
    if !sent.timed_out || sent.written != QUINN_DEFAULT_STREAM_WINDOW {
        return Err(format!("expected a stop at quinn's window: {sent:?}"));
    }
    Ok(format!("{summary} stopped_at_quinns_window=true"))
}

// ---------------------------------------------------------------------------
// QUIC-2 & QUIC-3: 3 concurrent quinn clients on 1 UDP port + Retry validation
// ---------------------------------------------------------------------------
async fn case_quic_quinn_clients_to_asup_managed(
    client_count: usize,
    retry_policy: RetryPolicy,
) -> Result<String, String> {
    let (addr_rx, stop, served_total, srv_handle) =
        spawn_asup_managed_echo_server(retry_policy, None);
    let server_addr = addr_rx
        .await
        .map_err(|_| "server failed before bind".to_string())?;

    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
        .map_err(|e| format!("quinn client bind: {e}"))?;
    client_ep.set_default_client_config(quinn_client_config(
        QUIC_ALPN,
        Some(1200),
        Duration::from_secs(10),
    ));

    let mut joins = Vec::new();
    for i in 0..client_count {
        let ep = client_ep.clone();
        joins.push(tokio::spawn(async move {
            let conn = tokio::time::timeout(
                Duration::from_secs(5),
                ep.connect(server_addr, "localhost")
                    .map_err(|e| format!("connect cfg {i}: {e}"))?,
            )
            .await
            .map_err(|_| format!("connect timeout {i}"))?
            .map_err(|e| format!("connect {i}: {e}"))?;

            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| format!("open_bi {i}: {e}"))?;
            let msg = format!("peer-{i}:{}", "x".repeat(4096 + i * 512));
            send.write_all(msg.as_bytes())
                .await
                .map_err(|e| format!("write {i}: {e}"))?;
            send.finish().map_err(|e| format!("finish {i}: {e}"))?;
            let echoed = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(64 * 1024))
                .await
                .map_err(|_| format!("read timeout {i}"))?
                .map_err(|e| format!("read {i}: {e}"))?;
            if echoed != msg.as_bytes() {
                return Err(format!("peer-{i} echo mismatch: len {}", echoed.len()));
            }
            conn.close(0u32.into(), b"done");
            Ok::<usize, String>(echoed.len())
        }));
    }

    let mut total_bytes = 0usize;
    for j in joins {
        total_bytes += j.await.map_err(|e| format!("join: {e}"))??;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    stop.store(true, Ordering::Release);
    if let Ok(poke) = StdUdpSocket::bind("127.0.0.1:0") {
        let _ = poke.send_to(b"poke", server_addr);
    }
    let (active, established, _) = srv_handle.await.map_err(|e| format!("srv join: {e}"))??;
    if established != 0 {
        return Err(format!("expected established_connections==0 after peer close, got {established}"));
    }
    Ok(format!(
        "clients={client_count} retry={retry_policy:?} served={} bytes={total_bytes} established_after_close={established} draining={active}",
        served_total.load(Ordering::Acquire)
    ))
}

// ---------------------------------------------------------------------------
// QUIC-4: Loss and reordering via live UDP fault-injecting proxy
// ---------------------------------------------------------------------------
async fn case_quic_loss_and_reordering_proxy() -> Result<String, String> {
    let (addr_rx, stop, _served, srv_handle) =
        spawn_asup_managed_echo_server(RetryPolicy::Never, None);
    let server_addr = addr_rx.await.map_err(|_| "srv bind failed".to_string())?;

    let proxy_c2s = Arc::new(
        TokioUdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("proxy c2s bind: {e}"))?,
    );
    let proxy_s2c = Arc::new(
        TokioUdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("proxy s2c bind: {e}"))?,
    );
    let proxy_addr = proxy_c2s.local_addr().unwrap();
    let client_addr_slot = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
    let dropped_count = Arc::new(AtomicUsize::new(0));
    let reordered_count = Arc::new(AtomicUsize::new(0));

    let p1 = Arc::clone(&proxy_c2s);
    let p2 = Arc::clone(&proxy_s2c);
    let slot1 = Arc::clone(&client_addr_slot);
    let drops = Arc::clone(&dropped_count);
    let reords = Arc::clone(&reordered_count);
    let c2s_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        let mut seq = 0usize;
        let mut held: Option<Vec<u8>> = None;
        loop {
            let Ok((n, src)) = p1.recv_from(&mut buf).await else {
                break;
            };
            *slot1.lock().await = Some(src);
            seq += 1;
            let pkt = buf[..n].to_vec();
            // After initial handshake (first 5 packets), drop every 8th and reorder pairs!
            if seq > 5 && seq % 8 == 0 {
                drops.fetch_add(1, Ordering::AcqRel);
                continue;
            }
            if seq > 6 && seq % 5 == 0 && held.is_none() {
                held = Some(pkt);
                continue;
            }
            let _ = p2.send_to(&pkt, server_addr).await;
            if let Some(delayed) = held.take() {
                reords.fetch_add(1, Ordering::AcqRel);
                let _ = p2.send_to(&delayed, server_addr).await;
            }
        }
    });

    let p1b = Arc::clone(&proxy_c2s);
    let p2b = Arc::clone(&proxy_s2c);
    let slot2 = Arc::clone(&client_addr_slot);
    let s2c_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, _src)) = p2b.recv_from(&mut buf).await else {
                break;
            };
            if let Some(cli) = *slot2.lock().await {
                let _ = p1b.send_to(&buf[..n], cli).await;
            }
        }
    });

    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
        .map_err(|e| format!("quinn bind: {e}"))?;
    client_ep.set_default_client_config(quinn_client_config(
        QUIC_ALPN,
        None,
        Duration::from_secs(10),
    ));
    let conn = tokio::time::timeout(
        Duration::from_secs(6),
        client_ep
            .connect(proxy_addr, "localhost")
            .map_err(|e| format!("connect: {e}"))?,
    )
    .await
    .map_err(|_| "lossy connect timeout".to_string())?
    .map_err(|e| format!("lossy connect: {e}"))?;

    let payload: Vec<u8> = (0..32_768).map(|i| ((i * 7 + 3) % 251) as u8).collect();
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| format!("open_bi: {e}"))?;
    send.write_all(&payload)
        .await
        .map_err(|e| format!("write: {e}"))?;
    send.finish().map_err(|e| format!("finish: {e}"))?;
    let echoed = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(64 * 1024))
        .await
        .map_err(|_| "lossy echo timeout".to_string())?
        .map_err(|e| format!("lossy read: {e}"))?;
    conn.close(0u32.into(), b"done");

    c2s_task.abort();
    s2c_task.abort();
    stop.store(true, Ordering::Release);
    if let Ok(poke) = StdUdpSocket::bind("127.0.0.1:0") {
        let _ = poke.send_to(b"poke", server_addr);
    }
    let _ = srv_handle.await;

    if echoed != payload {
        return Err(format!("lossy payload mismatch: got {}B", echoed.len()));
    }
    let d = dropped_count.load(Ordering::Acquire);
    let r = reordered_count.load(Ordering::Acquire);
    if d == 0 || r == 0 {
        return Err(format!("fault proxy did not inject both loss ({d}) and reordering ({r})"));
    }
    Ok(format!(
        "echo={}B injected_drops={d} injected_reorders={r}",
        echoed.len()
    ))
}

// ---------------------------------------------------------------------------
// QUIC-5: Peer address change (NAT rebinding) + spoofed source drop.
//
// A valid packet does not prove that its source address can receive, so the
// server asks the new port with a PATH_CHALLENGE (RFC 9000 §8.2, §9.3). quinn
// answers it, and stream 2 completes there. The proxy sees ciphertext only;
// what was asked and answered comes from the endpoint's own counters.
// ---------------------------------------------------------------------------
async fn case_quic_address_change_is_validated() -> Result<String, String> {
    const IDLE: Duration = Duration::from_secs(5);
    let (addr_rx, stop, _served, srv_handle) =
        spawn_asup_managed_echo_server(RetryPolicy::Never, Some(5_000));
    let server_addr = addr_rx.await.map_err(|_| "srv bind failed".to_string())?;

    let proxy_front = Arc::new(
        TokioUdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("front bind: {e}"))?,
    );
    let proxy_leg_a = Arc::new(
        TokioUdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("leg_a bind: {e}"))?,
    );
    let proxy_leg_b = Arc::new(
        TokioUdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("leg_b bind: {e}"))?,
    );
    let port_a = proxy_leg_a.local_addr().unwrap().port();
    let port_b = proxy_leg_b.local_addr().unwrap().port();
    let proxy_addr = proxy_front.local_addr().unwrap();
    let client_addr_slot = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
    let migrated = Arc::new(AtomicBool::new(false));
    let observed_1rtt_from_a = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));

    let pf = Arc::clone(&proxy_front);
    let pa = Arc::clone(&proxy_leg_a);
    let pb = Arc::clone(&proxy_leg_b);
    let slot_in = Arc::clone(&client_addr_slot);
    let mig_flag = Arc::clone(&migrated);
    let cap_pkt = Arc::clone(&observed_1rtt_from_a);
    let fwd_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, src)) = pf.recv_from(&mut buf).await else {
                break;
            };
            *slot_in.lock().await = Some(src);
            if n > 20 && (buf[0] & 0x80 == 0) {
                let mut g = cap_pkt.lock().await;
                if g.is_empty() {
                    *g = buf[..n].to_vec();
                }
            }
            if mig_flag.load(Ordering::Acquire) {
                let _ = pb.send_to(&buf[..n], server_addr).await;
            } else {
                let _ = pa.send_to(&buf[..n], server_addr).await;
            }
        }
    });

    let pf_a = Arc::clone(&proxy_front);
    let pa_r = Arc::clone(&proxy_leg_a);
    let slot_a = Arc::clone(&client_addr_slot);
    let mig_a = Arc::clone(&migrated);
    let back_a = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, _)) = pa_r.recv_from(&mut buf).await else {
                break;
            };
            if mig_a.load(Ordering::Acquire) {
                continue; // the NAT has forgotten the old port
            }
            if let Some(cli) = *slot_a.lock().await {
                let _ = pf_a.send_to(&buf[..n], cli).await;
            }
        }
    });

    let pf_b = Arc::clone(&proxy_front);
    let pb_r = Arc::clone(&proxy_leg_b);
    let slot_b = Arc::clone(&client_addr_slot);
    let back_b_packets = Arc::new(AtomicUsize::new(0));
    let back_b_cnt = Arc::clone(&back_b_packets);
    let back_b = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, _)) = pb_r.recv_from(&mut buf).await else {
                break;
            };
            back_b_cnt.fetch_add(1, Ordering::AcqRel);
            if let Some(cli) = *slot_b.lock().await {
                let _ = pf_b.send_to(&buf[..n], cli).await;
            }
        }
    });

    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
        .map_err(|e| format!("quinn bind: {e}"))?;
    client_ep.set_default_client_config(quinn_client_config(QUIC_ALPN, None, IDLE));
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        client_ep
            .connect(proxy_addr, "localhost")
            .map_err(|e| format!("connect: {e}"))?,
    )
    .await
    .map_err(|_| "mig connect timeout".to_string())?
    .map_err(|e| format!("mig connect: {e}"))?;

    // Stream 1 on original source port A
    let (mut s1, mut r1) = conn.open_bi().await.map_err(|e| format!("s1 open: {e}"))?;
    s1.write_all(b"before-nat-rebind").await.unwrap();
    s1.finish().unwrap();
    let e1 = tokio::time::timeout(Duration::from_secs(4), r1.read_to_end(1024))
        .await
        .map_err(|_| "s1 timeout".to_string())?
        .map_err(|e| format!("s1 read: {e}"))?;
    if e1 != b"before-nat-rebind" {
        return Err("s1 mismatch".into());
    }

    // Inject forged/tampered 1-RTT packet carrying the same DCID from a 3rd foreign port!
    let mut forged = observed_1rtt_from_a.lock().await.clone();
    if forged.len() <= 24 {
        return Err("no 1-RTT packet was captured, so nothing could be forged".into());
    }
    let last = forged.len() - 1;
    forged[last] ^= 0xff; // corrupt AEAD tag
    let spoofer = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    spoofer.set_nonblocking(true).unwrap();
    spoofer
        .send_to(&forged, server_addr)
        .map_err(|e| format!("spoofer send: {e}"))?;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Now switch the NAT mapping from port_a -> port_b.
    migrated.store(true, Ordering::Release);

    // Two streams leave from the NEW source port B, and their echoes come back
    // there. The first may arrive before quinn has answered the full-size
    // challenge; the second request leaves after that answer.
    let mut echoed_at_b = 0;
    for request in [&b"after-nat-rebind"[..], &b"still-there"[..]] {
        let (mut s, mut r) = conn
            .open_bi()
            .await
            .map_err(|e| format!("open at b: {e}"))?;
        s.write_all(request).await.unwrap();
        s.finish().unwrap();
        let echo = tokio::time::timeout(IDLE, r.read_to_end(1024))
            .await
            .map_err(|_| "echo at b: timeout".to_string())?
            .map_err(|e| format!("echo at b: {e}"))?;
        if echo != request {
            return Err("echo at b: mismatch".into());
        }
        echoed_at_b += echo.len();
    }
    conn.close(0_u32.into(), b"done");
    client_ep.wait_idle().await;

    fwd_task.abort();
    back_a.abort();
    back_b.abort();
    stop.store(true, Ordering::Release);
    if let Ok(poke) = StdUdpSocket::bind("127.0.0.1:0") {
        let _ = poke.send_to(b"poke", server_addr);
    }
    let (_, _, path) = srv_handle.await.map_err(|e| format!("srv join: {e}"))??;

    let mut answer = [0u8; 2048];
    if let Ok((n, _)) = spoofer.recv_from(&mut answer) {
        return Err(format!(
            "the server answered a forged packet with {n} bytes"
        ));
    }
    let rx_b = back_b_packets.load(Ordering::Acquire);
    if rx_b == 0 {
        return Err("nothing came to the new port".into());
    }
    if (path.addresses_validated, path.addresses_abandoned) != (1, 0) || path.responses_matched == 0
    {
        return Err(format!("the new port was not validated once: {path:?}"));
    }
    Ok(format!(
        "port={port_a}->{port_b} echo_at_new_port={echoed_at_b}B server_packets_to_new_port={rx_b} answers_to_forged_packet=0 challenges_sent={} responses_matched={} addresses_validated={}",
        path.challenges_sent, path.responses_matched, path.addresses_validated,
    ))
}

// ---------------------------------------------------------------------------
// QUIC-6: Idle close (reaped after 3*PTO) and reconnect on same UDP port
// ---------------------------------------------------------------------------
async fn case_quic_idle_close_and_reconnect() -> Result<String, String> {
    let (addr_rx, stop, served_total, srv_handle) =
        spawn_asup_managed_echo_server(RetryPolicy::Never, Some(300));
    let server_addr = addr_rx.await.map_err(|_| "srv bind failed".to_string())?;

    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
        .map_err(|e| format!("quinn bind: {e}"))?;
    client_ep.set_default_client_config(quinn_client_config(
        QUIC_ALPN,
        None,
        Duration::from_millis(300),
    ));

    let conn1 = tokio::time::timeout(
        Duration::from_secs(5),
        client_ep.connect(server_addr, "localhost").unwrap(),
    )
    .await
    .map_err(|_| "c1 timeout".to_string())?
    .map_err(|e| format!("c1 connect: {e}"))?;
    let (mut s1, mut r1) = conn1.open_bi().await.map_err(|e| format!("s1: {e}"))?;
    s1.write_all(b"before-idle").await.unwrap();
    s1.finish().unwrap();
    let e1 = r1.read_to_end(1024).await.map_err(|e| format!("r1: {e}"))?;
    if e1 != b"before-idle" {
        return Err("c1 mismatch".into());
    }
    // Let conn1 sit idle past 3*PTO (~1.5s) so both sides reap it via idle timeout
    tokio::time::sleep(Duration::from_millis(2_100)).await;

    let conn2 = tokio::time::timeout(
        Duration::from_secs(5),
        client_ep.connect(server_addr, "localhost").unwrap(),
    )
    .await
    .map_err(|_| "reconnect timeout".to_string())?
    .map_err(|e| format!("reconnect: {e}"))?;
    let (mut s2, mut r2) = conn2.open_bi().await.map_err(|e| format!("s2: {e}"))?;
    s2.write_all(b"after-idle-reconnect").await.unwrap();
    s2.finish().unwrap();
    let e2 = r2.read_to_end(1024).await.map_err(|e| format!("r2: {e}"))?;
    if e2 != b"after-idle-reconnect" {
        return Err("c2 mismatch".into());
    }
    conn2.close(0u32.into(), b"done");
    tokio::time::sleep(Duration::from_millis(150)).await;
    stop.store(true, Ordering::Release);
    if let Ok(poke) = StdUdpSocket::bind("127.0.0.1:0") {
        let _ = poke.send_to(b"poke", server_addr);
    }
    let (active, established, _) = srv_handle.await.map_err(|e| format!("srv join: {e}"))??;
    if active > 1 || established != 0 {
        return Err(format!(
            "idle connection not reaped cleanly: active={active} established={established}"
        ));
    }
    Ok(format!(
        "served={} reaped_prior_idle=true active_draining={active} established={established}",
        served_total.load(Ordering::Acquire)
    ))
}

// ---------------------------------------------------------------------------
// QUIC-7: Version mismatch (RFC 9000 §6 Version Negotiation, both directions)
// ---------------------------------------------------------------------------
async fn case_quic_version_negotiation_both_directions() -> Result<String, String> {
    // Direction A: send a 1200-byte QUIC v2 (0x6b3343cf) Initial to asupersync ManagedQuicEndpoint
    let (addr_rx, stop, _served, srv_handle) =
        spawn_asup_managed_echo_server(RetryPolicy::Never, None);
    let server_addr = addr_rx.await.map_err(|_| "srv bind failed".to_string())?;

    let raw_client = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    raw_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    // The first ID fits into version 1, the second (21 bytes) does not.
    for dcid in [&b"badvdcid"[..], b"badvdcid-of-21-bytes."] {
        let mut bad_ver_initial = Vec::with_capacity(1200);
        bad_ver_initial.push(0xd0); // a version 2 Initial has the type bits 01 (RFC 9369 3.2)
        bad_ver_initial.extend_from_slice(&0x6b33_43cfu32.to_be_bytes()); // QUIC v2
        bad_ver_initial.push(dcid.len() as u8);
        bad_ver_initial.extend_from_slice(dcid);
        bad_ver_initial.push(8);
        bad_ver_initial.extend_from_slice(b"badvscid");
        bad_ver_initial.push(0); // token len 0
        bad_ver_initial.extend_from_slice(&[0x40, 0x20]); // varint payload len 32
        bad_ver_initial.resize(1200, 0x00);
        raw_client.send_to(&bad_ver_initial, server_addr).unwrap();

        let mut vn_buf = [0u8; 256];
        let (vn_len, _) = raw_client.recv_from(&mut vn_buf).map_err(|e| {
            format!(
                "no Version Negotiation for an ID of {} bytes: {e}",
                dcid.len()
            )
        })?;
        // Form bit and version 0, both IDs exchanged, then a list with version 1.
        let mut ids = vec![0, 0, 0, 0, 8];
        ids.extend_from_slice(b"badvscid");
        ids.push(dcid.len() as u8);
        ids.extend_from_slice(dcid);
        let versions = vn_buf[1..vn_len].strip_prefix(&ids[..]).unwrap_or_default();
        if vn_buf[0] & 0x80 == 0
            || versions.len() % 4 != 0
            || !versions.chunks(4).any(|version| version == [0, 0, 0, 1])
        {
            return Err(format!(
                "unexpected Version Negotiation: {:02x?}",
                &vn_buf[..vn_len]
            ));
        }
    }

    stop.store(true, Ordering::Release);
    let _ = raw_client.send_to(b"poke", server_addr);
    let _ = srv_handle.await;

    // Direction B: independent UDP peer replies with RFC 9000 §6 Version Negotiation
    // offering ONLY QUIC v2 (0x6b3343cf) -> asupersync client fails fast with explicit error!
    let vn_peer = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
    let vn_peer_addr = vn_peer.local_addr().unwrap();
    let vn_peer_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        if let Ok((n, src)) = vn_peer.recv_from(&mut buf).await {
            if let Ok(ProtectedHeaderPrefix::Long(long)) =
                ProtectedHeaderPrefix::decode(&buf[..n], 0)
            {
                let mut resp = Vec::new();
                encode_version_negotiation(
                    long.src_cid.as_bytes(),
                    long.dst_cid.as_bytes(),
                    &[0x6b33_43cf],
                    &mut resp,
                )
                .unwrap();
                let _ = vn_peer.send_to(&resp, src).await;
            }
        }
    });

    let t0 = Instant::now();
    let cli_err = tokio::task::spawn_blocking(move || {
        run_asup(move |cx| async move {
            asup_connect_to(
                &cx,
                vn_peer_addr,
                H3_ALPN,
                vec![parse_cert(CA_CERT_PEM)],
                "localhost",
                0,
            )
            .await
        })
    })
    .await
    .map_err(|e| format!("vn client join: {e}"))?;
    let elapsed = t0.elapsed();
    let _ = vn_peer_task.await;

    let Err(err_msg) = cli_err else {
        return Err("client unexpectedly succeeded against v2-only VN peer".into());
    };
    if !err_msg.contains("version_negotiation_mismatch") || elapsed > Duration::from_secs(2) {
        return Err(format!(
            "expected fast version_negotiation_mismatch, got {err_msg} in {elapsed:?}"
        ));
    }

    Ok(format!(
        "server_sent_vn_v1=true client_fast_failed_vn_v2=true elapsed_ms={}",
        elapsed.as_millis()
    ))
}

// ---------------------------------------------------------------------------
// Streaming reader & deliberately backpressured sink for HTTP/3 tests
// ---------------------------------------------------------------------------
struct ChunkedUploadReader {
    data: Vec<u8>,
    pos: usize,
    chunk_size: usize,
    pending_ticks: usize,
}

impl AsyncRead for ChunkedUploadReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos >= self.data.len() {
            return Poll::Ready(Ok(()));
        }
        if self.pending_ticks > 0 {
            self.pending_ticks -= 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let n = (self.data.len() - self.pos)
            .min(self.chunk_size)
            .min(buf.remaining());
        buf.put_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        self.pending_ticks = 1;
        Poll::Ready(Ok(()))
    }
}

struct BackpressuredSink {
    buf: Vec<u8>,
    max_per_write: usize,
    pending_every: usize,
    polls: usize,
    pending_count: usize,
}

impl AsyncWrite for BackpressuredSink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.polls += 1;
        if self.polls % self.pending_every == 0 {
            self.pending_count += 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let n = src.len().min(self.max_per_write);
        self.buf.extend_from_slice(&src[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.polls += 1;
        if self.polls % self.pending_every == 0 {
            self.pending_count += 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// H3-1: asupersync NativeH3Client streaming upload + backpressured download +
//       trailers -> quinn + h3/h3-quinn independent H3 server
// ---------------------------------------------------------------------------
async fn case_h3_asup_client_streaming_and_backpressure_to_quinn_h3() -> Result<String, String> {
    let server_ep = quinn::Endpoint::server(
        quinn_server_config(H3_ALPN, None),
        "127.0.0.1:0".parse().unwrap(),
    )
    .map_err(|e| format!("h3 quinn bind: {e}"))?;
    let server_addr = server_ep.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let incoming = server_ep.accept().await.ok_or("no h3 incoming")?;
        let conn = incoming.await.map_err(|e| format!("h3 quinn accept: {e}"))?;
        let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
            .await
            .map_err(|e| format!("h3 server new: {e}"))?;

        let mut handled = 0usize;
        if let Ok(Some(resolver)) = h3_conn.accept().await {
            let (req, mut stream) = resolver
                .resolve_request()
                .await
                .map_err(|e| format!("h3 resolve: {e}"))?;
            let _req_path = req.uri().path();
            let mut body = Vec::new();
            while let Some(mut chunk) = stream
                .recv_data()
                .await
                .map_err(|e| format!("h3 recv_data: {e}"))?
            {
                while chunk.has_remaining() {
                    let b = chunk.chunk();
                    body.extend_from_slice(b);
                    let len = b.len();
                    chunk.advance(len);
                }
            }
            let resp = http::Response::builder()
                .status(200)
                .header("x-peer-impl", "quinn+h3")
                .body(())
                .unwrap();
            stream
                .send_response(resp)
                .await
                .map_err(|e| format!("h3 send_response: {e}"))?;
            // Stream back the full uploaded body in 4 KiB chunks
            for chunk in body.chunks(4096) {
                stream
                    .send_data(bytes::Bytes::copy_from_slice(chunk))
                    .await
                    .map_err(|e| format!("h3 send_data: {e}"))?;
            }
            let mut trailers = http::HeaderMap::new();
            trailers.insert("x-trailer-ok", "yes".parse().unwrap());
            stream
                .send_trailers(trailers)
                .await
                .map_err(|e| format!("h3 send_trailers: {e}"))?;
            stream.finish().await.map_err(|e| format!("h3 finish: {e}"))?;
            handled += 1;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        Ok::<usize, String>(handled)
    });

    let upload_payload: Vec<u8> = (0..32_768).map(|i| (i % 199) as u8).collect();
    let expected_payload = upload_payload.clone();
    let res = tokio::task::spawn_blocking(move || {
        run_asup(move |cx| async move {
            let conn = asup_connect_to(
                &cx,
                server_addr,
                H3_ALPN,
                vec![parse_cert(CA_CERT_PEM)],
                "localhost",
                0,
            )
            .await?;
            let client = NativeH3Client::new(conn, NativeH3ClientConfig::default())
                .map_err(|e| format!("NativeH3Client::new: {e:?}"))?;
            let head = H3RequestHead::new(
                H3PseudoHeaders {
                    method: Some("POST".into()),
                    scheme: Some("https".into()),
                    authority: Some("localhost".into()),
                    path: Some("/stream-echo".into()),
                    status: None,
                    protocol: None,
                },
                vec![("x-client".into(), "asupersync".into())],
            )
            .map_err(|e| format!("head: {e:?}"))?;
            let reader = ChunkedUploadReader {
                data: upload_payload,
                pos: 0,
                chunk_size: 2048,
                pending_ticks: 1,
            };
            let mut sink = BackpressuredSink {
                buf: Vec::new(),
                max_per_write: 1024,
                pending_every: 3,
                polls: 0,
                pending_count: 0,
            };
            let summary = client
                .execute_stream_to(&cx, head, reader, &mut sink)
                .await
                .map_err(|e| format!("h3 execute_stream_to: {e:?}"))?;
            if summary.head.status != 200 || sink.buf != expected_payload {
                return Err(format!(
                    "stream echo mismatch: status={} got={}B expected={}B",
                    summary.head.status,
                    sink.buf.len(),
                    expected_payload.len()
                ));
            }
            if sink.pending_count == 0 {
                return Err("sink did not exercise backpressure".into());
            }
            Ok::<String, String>(format!(
                "status={} streamed_bytes={} sink_backpressure_stalls={} trailers={:?}",
                summary.head.status, summary.body_bytes, sink.pending_count, summary.trailers
            ))
        })
    })
    .await
    .map_err(|e| format!("h3 client join: {e}"))??;

    let handled = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .map_err(|_| "h3 server timeout".to_string())?
        .map_err(|e| format!("h3 srv join: {e}"))??;
    Ok(format!("{res} server_handled={handled}"))
}

// ---------------------------------------------------------------------------
// H3-2: quinn + h3/h3-quinn client -> asupersync ManagedQuicEndpoint + NativeH3Router
// ---------------------------------------------------------------------------
/// Serve one HTTP/3 connection at a time with `NativeH3Router` until `stop`.
/// The stream window is 64 KiB, the connection's 2 MiB.
async fn serve_h3_router(
    cx: Cx,
    router: Router,
    address: tokio::sync::oneshot::Sender<SocketAddr>,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    let cfg = asup_conn_config(0);
    let mut ep = ManagedQuicEndpoint::bind(
        &cx,
        "127.0.0.1:0".parse().unwrap(),
        ManagedEndpointConfig {
            is_server: true,
            packet_batch_size: 16,
            connection_config: cfg,
            ..ManagedEndpointConfig::default()
        },
    )
    .await
    .map_err(|e| format!("asup h3 bind: {e:?}"))?;

    let tls = asup_server_tls(
        vec![parse_cert(LEAF_CERT_PEM)],
        parse_key(LEAF_KEY_PEM),
        vec![H3_ALPN.to_vec()],
    )
    .map_err(|e| format!("tls: {e:?}"))?;
    let tp = encode_asup_tp(cfg, Some(10_000), false);
    ep.configure_authenticated_server(&cx, tls, tp, H3_ALPN)
        .map_err(|e| format!("cfg srv: {e:?}"))?;
    let _ = address.send(ep.local_addr());

    let mut h3_router = NativeH3Router::new(router);
    let mut h3_session = NativeH3Session::server();
    let mut active: Option<ConnectionId> = None;
    let started = Instant::now();

    let _ = ep
        .run_event_loop_with_application(&cx, |cx, endpoint, _task_cx| {
            while let Some((cid, res)) = endpoint.take_authenticated_accept_result_with_id() {
                if res.is_ok() {
                    let _ = endpoint.with_connection_mut(cx, cid, |conn| {
                        let _ = h3_session.initialize(cx, conn, H3Settings::default());
                    });
                    active = Some(cid);
                }
            }
            if let Some(cid) = active {
                let _ = endpoint.with_connection_mut(cx, cid, |conn| {
                    while let Ok(Some(ev)) = h3_session.next_event(cx, conn) {
                        if let Ok(NativeH3RouterIngress::Dispatch(dispatch)) =
                            h3_router.ingest_event_with_cx(cx, &mut h3_session, conn, ev)
                        {
                            let prepared = futures_lite::future::block_on(dispatch.run(cx));
                            let _ = h3_router.complete_dispatch_with_cx(
                                cx,
                                &mut h3_session,
                                conn,
                                &prepared,
                            );
                        }
                    }
                });
            }
            if stop.load(Ordering::Acquire) || started.elapsed() > SERVE_H3_LIMIT {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        })
        .await;
    let _ = ep.shutdown(&cx).await;
    Ok(())
}

/// How long [`serve_h3_router`] waits for its `stop`.
const SERVE_H3_LIMIT: Duration = Duration::from_secs(30);

async fn case_h3_quinn_h3_client_to_asup_server() -> Result<String, String> {
    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel::<SocketAddr>();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv_handle = tokio::task::spawn_blocking(move || {
        run_asup(move |cx| {
            let router = Router::new()
                .route(
                    "/hello",
                    get(FnHandler::new(|| {
                        Response::new(StatusCode::OK, b"from-asupersync-h3".to_vec())
                    })),
                )
                .route(
                    "/submit",
                    post(FnHandler::new(|| {
                        Response::new(StatusCode::CREATED, b"created-by-asupersync".to_vec())
                    })),
                )
                .without_default_trace();
            serve_h3_router(cx, router, addr_tx, stop_srv)
        })
    });

    let server_addr = addr_rx
        .await
        .map_err(|_| "asup h3 srv failed before bind".to_string())?;
    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
        .map_err(|e| format!("client bind: {e}"))?;
    client_ep.set_default_client_config(quinn_client_config(
        H3_ALPN,
        None,
        Duration::from_secs(10),
    ));

    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        client_ep
            .connect(server_addr, "localhost")
            .map_err(|e| format!("connect: {e}"))?,
    )
    .await
    .map_err(|_| "connect timeout".to_string())?
    .map_err(|e| format!("connect err: {e}"))?;

    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| format!("h3 client new: {e}"))?;
    let drv_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    // GET /hello
    let mut s1 = send_req
        .send_request(
            http::Request::builder()
                .method("GET")
                .uri("https://localhost/hello")
                .body(())
                .unwrap(),
        )
        .await
        .map_err(|e| format!("GET send_request: {e}"))?;
    s1.finish().await.map_err(|e| format!("GET finish: {e}"))?;
    let r1 = tokio::time::timeout(Duration::from_secs(5), s1.recv_response())
        .await
        .map_err(|_| "GET recv_response timeout".to_string())?
        .map_err(|e| format!("GET recv_response: {e}"))?;
    let mut b1 = Vec::new();
    while let Some(mut chunk) = s1.recv_data().await.map_err(|e| format!("GET data: {e}"))? {
        while chunk.has_remaining() {
            let b = chunk.chunk();
            b1.extend_from_slice(b);
            let n = b.len();
            chunk.advance(n);
        }
    }

    // POST /submit
    let mut s2 = send_req
        .send_request(
            http::Request::builder()
                .method("POST")
                .uri("https://localhost/submit")
                .body(())
                .unwrap(),
        )
        .await
        .map_err(|e| format!("POST send_request: {e}"))?;
    s2.send_data(bytes::Bytes::from_static(b"client-post-body"))
        .await
        .map_err(|e| format!("POST data: {e}"))?;
    s2.finish().await.map_err(|e| format!("POST finish: {e}"))?;
    let r2 = tokio::time::timeout(Duration::from_secs(5), s2.recv_response())
        .await
        .map_err(|_| "POST recv_response timeout".to_string())?
        .map_err(|e| format!("POST recv_response: {e}"))?;
    let mut b2 = Vec::new();
    while let Some(mut chunk) = s2.recv_data().await.map_err(|e| format!("POST data: {e}"))? {
        while chunk.has_remaining() {
            let b = chunk.chunk();
            b2.extend_from_slice(b);
            let n = b.len();
            chunk.advance(n);
        }
    }

    stop.store(true, Ordering::Release);
    if let Ok(poke) = StdUdpSocket::bind("127.0.0.1:0") {
        let _ = poke.send_to(b"poke", server_addr);
    }
    let _ = srv_handle.await;
    drv_task.abort();

    if r1.status() != 200 || b1 != b"from-asupersync-h3" {
        return Err(format!("GET mismatch: {} {:?}", r1.status(), b1));
    }
    if r2.status() != 201 || b2 != b"created-by-asupersync" {
        return Err(format!("POST mismatch: {} {:?}", r2.status(), b2));
    }
    Ok(format!(
        "GET={}({}) POST={}({})",
        r1.status(),
        String::from_utf8_lossy(&b1),
        r2.status(),
        String::from_utf8_lossy(&b2)
    ))
}

/// The bytes of an upload of `len` bytes.
fn upload_body(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 253) as u8).collect()
}

/// E2E-QUIC-05: an h3 client posts `len` bytes to `NativeH3Router`, whose
/// stream window is 64 KiB. A longer body needs credit from the session while
/// it arrives; without it the client stops at the window.
async fn case_h3_quinn_h3_client_uploads(len: usize) -> Result<String, String> {
    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel::<SocketAddr>();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let srv_handle = tokio::task::spawn_blocking(move || {
        run_asup(move |cx| {
            let router = Router::new()
                .route(
                    "/upload",
                    post(FnHandler1::<_, RawBody>::new(|RawBody(body): RawBody| {
                        let identical = body[..] == upload_body(body.len())[..];
                        let text = format!("{} bytes, identical={identical}", body.len());
                        Response::new(StatusCode::OK, text.into_bytes())
                    })),
                )
                .without_default_trace();
            serve_h3_router(cx, router, addr_tx, stop_srv)
        })
    });
    let server_addr = addr_rx
        .await
        .map_err(|_| "asup h3 srv failed before bind".to_string())?;
    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
        .map_err(|e| format!("client bind: {e}"))?;
    client_ep.set_default_client_config(quinn_client_config(
        H3_ALPN,
        None,
        Duration::from_secs(10),
    ));
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        client_ep
            .connect(server_addr, "localhost")
            .map_err(|e| format!("connect: {e}"))?,
    )
    .await
    .map_err(|_| "connect timeout".to_string())?
    .map_err(|e| format!("connect err: {e}"))?;
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| format!("h3 client new: {e}"))?;
    let drv_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let mut uploaded = 0;
    let upload = async {
        let request = http::Request::builder()
            .method("POST")
            .uri("https://localhost/upload")
            .body(())
            .unwrap();
        let mut stream = send_req
            .send_request(request)
            .await
            .map_err(|e| format!("send_request: {e}"))?;
        for chunk in upload_body(len).chunks(16_000) {
            stream
                .send_data(bytes::Bytes::copy_from_slice(chunk))
                .await
                .map_err(|e| format!("send_data: {e}"))?;
            uploaded += chunk.len();
        }
        stream.finish().await.map_err(|e| format!("finish: {e}"))?;
        let response = stream
            .recv_response()
            .await
            .map_err(|e| format!("recv_response: {e}"))?;
        let mut text = Vec::new();
        while let Some(mut chunk) = stream
            .recv_data()
            .await
            .map_err(|e| format!("recv_data: {e}"))?
        {
            text.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        Ok::<_, String>((
            response.status(),
            String::from_utf8_lossy(&text).into_owned(),
        ))
    };
    let outcome = tokio::time::timeout(Duration::from_secs(20), upload).await;
    let credit = conn.stats().frame_rx;
    let frames = format!(
        "max_data_frames={} max_stream_data_frames={}",
        credit.max_data, credit.max_stream_data
    );

    stop.store(true, Ordering::Release);
    if let Ok(poke) = StdUdpSocket::bind("127.0.0.1:0") {
        let _ = poke.send_to(b"poke", server_addr);
    }
    let _ = srv_handle.await;
    drv_task.abort();

    let (status, text) = outcome
        .map_err(|_| format!("stalled after {uploaded} of {len} bytes, {frames}"))?
        .map_err(|e| format!("{e} after {uploaded} of {len} bytes, {frames}"))?;
    if status != 200 || text != format!("{len} bytes, identical=true") {
        return Err(format!("{status} {text:?}, {frames}"));
    }
    if len > 1 << 16 && (credit.max_data < 2 || credit.max_stream_data < 2) {
        return Err(format!("the credit was not renewed: {frames}"));
    }
    Ok(format!("{text} {frames}"))
}

// ---------------------------------------------------------------------------
// H3-3: Negative H3 cases against live quinn+h3 peer:
//   cert rejection (wrong SNI + untrusted CA), response body budget exceeded
//   (including peer immediate close after response!), timeout budget exceeded,
//   explicit cancellation — ALL with explicit errors and ZERO HTTP/1 retry!
// ---------------------------------------------------------------------------
async fn case_h3_negative_cert_budgets_cancel() -> Result<String, String> {
    let server_ep = quinn::Endpoint::server(
        quinn_server_config(H3_ALPN, None),
        "127.0.0.1:0".parse().unwrap(),
    )
    .map_err(|e| format!("bind: {e}"))?;
    let server_addr = server_ep.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        for _ in 0..6 {
            let Some(incoming) = server_ep.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3_conn) =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                if let Ok(Some(resolver)) = h3_conn.accept().await {
                    if let Ok((req, mut stream)) = resolver.resolve_request().await {
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        if stream.send_response(resp).await.is_ok() {
                            if req.uri().path() == "/large" {
                                let _ = stream
                                    .send_data(bytes::Bytes::from(vec![b'Z'; 4096]))
                                    .await;
                                let _ = stream.finish().await;
                                // Allow quinn to transmit the DATA+FIN packets before
                                // closing the connection right behind them (exercising
                                // Draining read-drain on the client).
                                tokio::time::sleep(Duration::from_millis(60)).await;
                            } else if req.uri().path() == "/slow" {
                                tokio::time::sleep(Duration::from_secs(3)).await;
                                let _ = stream
                                    .send_data(bytes::Bytes::from_static(b"late"))
                                    .await;
                                let _ = stream.finish().await;
                            }
                        }
                    }
                }
            });
        }
    });

    let res = tokio::task::spawn_blocking(move || {
        run_asup(move |cx| async move {
            // 1a. Wrong hostname SNI -> explicit TLS rejection, zero HTTP/1 fallback
            let wrong_sni = asup_connect_to(
                &cx,
                server_addr,
                H3_ALPN,
                vec![parse_cert(CA_CERT_PEM)],
                "wrong.example.test",
                0,
            )
            .await;
            if wrong_sni.is_ok() {
                return Err("wrong SNI unexpectedly succeeded".into());
            }

            // 1b. Untrusted CA (empty root store) -> explicit TLS rejection
            let untrusted_ca =
                asup_connect_to(&cx, server_addr, H3_ALPN, vec![], "localhost", 0).await;
            if untrusted_ca.is_ok() {
                return Err("empty root store unexpectedly trusted server cert".into());
            }

            // 2. Response body budget exceeded -> explicit LimitExceeded(512) even on immediate peer close!
            let conn = asup_connect_to(
                &cx,
                server_addr,
                H3_ALPN,
                vec![parse_cert(CA_CERT_PEM)],
                "localhost",
                0,
            )
            .await?;
            let cfg = NativeH3ClientConfig {
                max_response_body_bytes: 512,
                timeout: Duration::from_secs(5),
                ..NativeH3ClientConfig::default()
            };
            let client = NativeH3Client::new(conn, cfg).map_err(|e| format!("new: {e:?}"))?;
            let head = H3RequestHead::new(
                H3PseudoHeaders {
                    method: Some("GET".into()),
                    scheme: Some("https".into()),
                    authority: Some("localhost".into()),
                    path: Some("/large".into()),
                    status: None,
                    protocol: None,
                },
                vec![],
            )
            .unwrap();
            match client.execute(&cx, head, AsupBytes::new()).await {
                Err(NativeH3ClientError::LimitExceeded { limit: 512, .. }) => {}
                other => return Err(format!("expected LimitExceeded(512), got {other:?}")),
            }

            // 3. Timeout budget exceeded -> explicit TimedOut
            let conn2 = asup_connect_to(
                &cx,
                server_addr,
                H3_ALPN,
                vec![parse_cert(CA_CERT_PEM)],
                "localhost",
                0,
            )
            .await?;
            let cfg2 = NativeH3ClientConfig {
                timeout: Duration::from_millis(250),
                ..NativeH3ClientConfig::default()
            };
            let client2 = NativeH3Client::new(conn2, cfg2).map_err(|e| format!("new2: {e:?}"))?;
            let head2 = H3RequestHead::new(
                H3PseudoHeaders {
                    method: Some("GET".into()),
                    scheme: Some("https".into()),
                    authority: Some("localhost".into()),
                    path: Some("/slow".into()),
                    status: None,
                    protocol: None,
                },
                vec![],
            )
            .unwrap();
            match client2.execute(&cx, head2, AsupBytes::new()).await {
                Err(NativeH3ClientError::TimedOut) => {}
                other => return Err(format!("expected TimedOut, got {other:?}")),
            }

            // 4. Explicit Cx cancellation -> NativeH3ClientError::Cancelled
            let conn3 = asup_connect_to(
                &cx,
                server_addr,
                H3_ALPN,
                vec![parse_cert(CA_CERT_PEM)],
                "localhost",
                0,
            )
            .await?;
            let client3 = NativeH3Client::new(conn3, NativeH3ClientConfig::default())
                .map_err(|e| format!("new3: {e:?}"))?;
            let head3 = H3RequestHead::new(
                H3PseudoHeaders {
                    method: Some("GET".into()),
                    scheme: Some("https".into()),
                    authority: Some("localhost".into()),
                    path: Some("/slow".into()),
                    status: None,
                    protocol: None,
                },
                vec![],
            )
            .unwrap();
            cx.cancel_with(CancelKind::User, Some("audit104-cancel"));
            match client3.execute(&cx, head3, AsupBytes::new()).await {
                Err(NativeH3ClientError::Cancelled) => {}
                other => return Err(format!("expected Cancelled, got {other:?}")),
            }

            Ok::<String, String>(
                "wrong_sni_rejected=true untrusted_ca_rejected=true budget_limit_rejected=true timeout_rejected=true cancel_rejected=true h1_fallback=none".into(),
            )
        })
    })
    .await
    .map_err(|e| format!("join: {e}"))??;

    server_task.abort();
    Ok(res)
}

// ---------------------------------------------------------------------------
// asupersync-bi2462.276: transport parameter initial_source_connection_id
// (0x0f, RFC 9000 section 7.3), against quinn and between two versions
// ---------------------------------------------------------------------------
#[path = "../../../../examples/http3_get.rs"]
#[allow(dead_code)]
mod http3_get;

/// The same peer built from this checkout and from the published 0.7.0, whose
/// clients never send `initial_source_connection_id`.
macro_rules! asupersync_peer {
    ($module:ident, $asupersync:ident) => {
        mod $module {
            use std::fmt::Debug;
            use std::future::Future;
            use std::net::SocketAddr;
            use std::path::PathBuf;
            use std::time::{Duration, Instant};

            use rustls::pki_types::ServerName;
            use tokio::sync::oneshot;
            use $asupersync::bytes::Bytes;
            use $asupersync::cx::Cx;
            use $asupersync::net::atp::transport_quic::native_link::{
                QuicClientTls, QuicServerTls, bind_server_endpoint, receive_on_endpoint,
            };
            use $asupersync::net::atp::transport_quic::{QuicConfig, send_path};
            use $asupersync::net::quic_core::{ConnectionId, TransportParameters};
            use $asupersync::net::quic_native::handshake_driver::{
                ATP_QUIC_ALPN, QuicHandshakeDriver, client_config, server_config,
            };
            use $asupersync::net::quic_native::{
                NativeQuicConnectionConfig, NativeQuicUdpConnection, QuicUdpEndpoint,
                QuicUdpEndpointConfig,
            };
            use $asupersync::runtime::RuntimeBuilder;

            use crate::{
                CA_CERT_PEM, LEAF_CERT_PEM, LEAF_KEY_PEM, QUIC_ALPN, parse_cert, parse_key,
            };

            const MESSAGE: &[u8] = b"one message and its copy";

            fn text(error: impl Debug) -> String {
                format!("{error:?}")
            }

            fn run<F>(work: impl FnOnce(Cx) -> F + Send + 'static) -> Result<(), String>
            where
                F: Future<Output = Result<(), String>> + Send + 'static,
            {
                let runtime = RuntimeBuilder::current_thread().build().map_err(text)?;
                let handle = runtime.handle();
                runtime.block_on(
                    handle
                        .spawn(async move { work(Cx::current().expect("runtime task Cx")).await }),
                )
            }

            pub fn parameters() -> Vec<u8> {
                let limits = NativeQuicConnectionConfig::default();
                let mut encoded = Vec::new();
                TransportParameters {
                    initial_max_data: Some(limits.connection_recv_limit),
                    initial_max_stream_data_bidi_local: Some(limits.recv_window),
                    initial_max_stream_data_bidi_remote: Some(limits.recv_window),
                    initial_max_streams_bidi: Some(limits.max_local_bidi),
                    ..TransportParameters::default()
                }
                .encode(&mut encoded)
                .expect("encode transport parameters");
                encoded
            }

            async fn bind(cx: &Cx) -> Result<QuicUdpEndpoint, String> {
                let address = "127.0.0.1:0".parse().unwrap();
                QuicUdpEndpoint::bind(cx, address, QuicUdpEndpointConfig::default())
                    .await
                    .map_err(text)
            }

            /// Send a message on a new stream and wait for the server's copy.
            pub async fn ping(
                cx: &Cx,
                connection: &mut NativeQuicUdpConnection,
            ) -> Result<(), String> {
                let quic = connection.connection_mut();
                let stream = quic.open_bidi_stream(cx).map_err(text)?;
                quic.write_stream(cx, stream, Bytes::from_static(MESSAGE), true)
                    .map_err(text)?;
                let mut copy = Vec::new();
                let deadline = Instant::now() + Duration::from_secs(5);
                while copy.len() < MESSAGE.len() && Instant::now() < deadline {
                    connection.flush(cx).await.map_err(text)?;
                    connection
                        .drive_io_once(cx, Duration::from_millis(50))
                        .await
                        .map_err(text)?;
                    let quic = connection.connection_mut();
                    copy.extend_from_slice(&quic.read_stream(cx, stream, 1024).map_err(text)?);
                }
                if copy == MESSAGE {
                    Ok(())
                } else {
                    Err(format!("the server's copy: {copy:?}"))
                }
            }

            /// Connect as every published client does, then [`ping`].
            pub fn client_without_source_cid(server: SocketAddr) -> Result<(), String> {
                run(move |cx| async move {
                    let tls =
                        client_config(vec![parse_cert(CA_CERT_PEM)], vec![QUIC_ALPN.to_vec()])
                            .map_err(text)?;
                    let name = ServerName::try_from("localhost").map_err(text)?;
                    let mut connection = NativeQuicUdpConnection::connect(
                        &cx,
                        bind(&cx).await?,
                        server,
                        QuicHandshakeDriver::client(tls, name, parameters()).map_err(text)?,
                        ConnectionId::new(b"a104init").unwrap(),
                        ConnectionId::new(b"a104cli1").unwrap(),
                        NativeQuicConnectionConfig::default(),
                        QUIC_ALPN,
                    )
                    .await
                    .map_err(text)?;
                    ping(&cx, &mut connection).await
                })
            }

            /// Accept one client whose first Destination Connection ID is
            /// `a104init`, and send its message back.
            pub fn echo_server(address: oneshot::Sender<SocketAddr>) -> Result<(), String> {
                run(move |cx| async move {
                    let endpoint = bind(&cx).await?;
                    let _ = address.send(endpoint.local_addr());
                    let tls = server_config(
                        vec![parse_cert(LEAF_CERT_PEM)],
                        parse_key(LEAF_KEY_PEM),
                        vec![QUIC_ALPN.to_vec()],
                    )
                    .map_err(text)?;
                    let mut connection = NativeQuicUdpConnection::accept(
                        &cx,
                        endpoint,
                        QuicHandshakeDriver::server(tls, parameters()).map_err(text)?,
                        ConnectionId::new(b"a104init").unwrap(),
                        ConnectionId::new(b"a104srv1").unwrap(),
                        NativeQuicConnectionConfig::default(),
                        QUIC_ALPN,
                    )
                    .await
                    .map_err(text)?;
                    let mut received = Vec::new();
                    let mut echoed = false;
                    let mut end = Instant::now() + Duration::from_secs(5);
                    while Instant::now() < end {
                        connection.flush(&cx).await.map_err(text)?;
                        connection
                            .drive_io_once(&cx, Duration::from_millis(50))
                            .await
                            .map_err(text)?;
                        let quic = connection.connection_mut();
                        while let Some(ready) = quic.next_readable_stream(&cx).map_err(text)? {
                            let stream = ready.stream_id;
                            let data = quic.read_stream(&cx, stream, 1024).map_err(text)?;
                            received.extend_from_slice(&data);
                            if !echoed && received == MESSAGE {
                                quic.write_stream(&cx, stream, Bytes::from_static(MESSAGE), true)
                                    .map_err(text)?;
                                echoed = true;
                                // Stay a moment, for a lost packet.
                                end = Instant::now() + Duration::from_millis(500);
                            }
                        }
                    }
                    if echoed {
                        Ok(())
                    } else {
                        Err(format!("received {received:?}"))
                    }
                })
            }

            pub fn atp_config() -> Result<QuicConfig, String> {
                let alpn = || vec![ATP_QUIC_ALPN.to_vec()];
                let mut config = QuicConfig::default().use_transport_authenticated_symbols();
                config.client_tls = Some(QuicClientTls {
                    server_name: ServerName::try_from("localhost").map_err(text)?,
                    config: client_config(vec![parse_cert(CA_CERT_PEM)], alpn()).map_err(text)?,
                });
                let leaf = vec![parse_cert(LEAF_CERT_PEM)];
                config.server_tls = Some(QuicServerTls {
                    config: server_config(leaf, parse_key(LEAF_KEY_PEM), alpn()).map_err(text)?,
                });
                config.idle_timeout = Duration::from_secs(20);
                config.handshake_timeout = Duration::from_secs(20);
                config.accept_timeout = Duration::from_secs(20);
                Ok(config)
            }

            pub fn atp_send(server: SocketAddr, source: PathBuf) -> Result<(), String> {
                run(move |cx| async move {
                    send_path(&cx, server, &source, atp_config()?, "audit104-sender")
                        .await
                        .map(drop)
                        .map_err(text)
                })
            }

            pub fn atp_receive(
                address: oneshot::Sender<SocketAddr>,
                destination: PathBuf,
            ) -> Result<(), String> {
                run(move |cx| async move {
                    let endpoint = bind_server_endpoint(&cx, "127.0.0.1:0".parse().unwrap())
                        .await
                        .map_err(text)?;
                    let _ = address.send(endpoint.local_addr());
                    let config = atp_config()?;
                    receive_on_endpoint(&cx, endpoint, &destination, &config, "audit104-receiver")
                        .await
                        .map(drop)
                        .map_err(text)
                })
            }
        }
    };
}

asupersync_peer!(this_checkout, asupersync);
asupersync_peer!(published_0_7_0, asupersync_0_7_0);

/// A client of this checkout that sends the parameter.
fn client_with_source_cid(server: SocketAddr) -> Result<(), String> {
    run_asup(move |cx| async move {
        let roots = vec![parse_cert(CA_CERT_PEM)];
        let mut connection =
            asup_connect_to(&cx, server, QUIC_ALPN, roots, "localhost", 1200).await?;
        this_checkout::ping(&cx, &mut connection).await
    })
}

/// Run a server and a client on threads of their own.
async fn run_both(
    server: impl FnOnce(tokio::sync::oneshot::Sender<SocketAddr>) -> Result<(), String> + Send + 'static,
    client: impl FnOnce(SocketAddr) -> Result<(), String> + Send + 'static,
) -> Result<(), String> {
    let (address_tx, address_rx) = tokio::sync::oneshot::channel();
    let server = tokio::task::spawn_blocking(move || server(address_tx));
    let address = address_rx.await.map_err(|_| "the server did not bind")?;
    let client = tokio::task::spawn_blocking(move || client(address)).await;
    let server = tokio::time::timeout(Duration::from_secs(10), server).await;
    match (client, server) {
        (Ok(Ok(())), Ok(Ok(Ok(())))) => Ok(()),
        (client, server) => Err(format!("client: {client:?}, server: {server:?}")),
    }
}

async fn case_atp_transfer(
    direction: &str,
    receive: fn(tokio::sync::oneshot::Sender<SocketAddr>, PathBuf) -> Result<(), String>,
    send: fn(SocketAddr, PathBuf) -> Result<(), String>,
) -> Result<String, String> {
    let directory =
        std::env::temp_dir().join(format!("audit104-{}-{direction}", std::process::id()));
    let received = directory.join("received");
    let source = directory.join("payload.bin");
    let payload: Vec<u8> = (0..300_000u32).map(|i| (i * 31 % 253) as u8).collect();
    std::fs::create_dir_all(&received).map_err(|e| format!("{}: {e}", received.display()))?;
    std::fs::write(&source, &payload).map_err(|e| format!("{}: {e}", source.display()))?;
    let destination = received.clone();
    let outcome = run_both(
        move |address| receive(address, destination),
        move |server| send(server, source),
    )
    .await;
    let copy = std::fs::read(received.join("payload.bin"));
    let _ = std::fs::remove_dir_all(&directory);
    outcome?;
    if copy.map_err(|e| format!("received file: {e}"))? != payload {
        return Err("the received file differs".into());
    }
    Ok(format!("file={}B identical=true", payload.len()))
}

/// Two senders of the published 0.7.0 at one listener of this checkout. The large transfer has its
/// place before the small one starts, and the small one ends first, so both ran at the same time.
async fn case_atp_two_published_senders_at_one_listener() -> Result<String, String> {
    const LARGE: u32 = 16 * 1024 * 1024;
    const SMALL: u32 = 300_000;

    let directory = std::env::temp_dir().join(format!("audit104-{}-two-old", std::process::id()));
    let inbox = directory.join("received");
    std::fs::create_dir_all(&inbox).map_err(|e| format!("{}: {e}", inbox.display()))?;
    let files = [("large.bin", LARGE), ("small.bin", SMALL)].map(|(name, length)| {
        let bytes: Vec<u8> = (0..length).map(|i| (i * 31 % 253) as u8).collect();
        (name, bytes)
    });
    for (name, bytes) in &files {
        std::fs::write(directory.join(name), bytes).map_err(|e| format!("{name}: {e}"))?;
    }

    let limit = TransferLimit::new(2, 2);
    let (event_tx, mut events) = tokio::sync::mpsc::unbounded_channel();
    let (cx_tx, cx_rx) = tokio::sync::oneshot::channel();
    let destination = inbox.clone();
    let places = limit.clone();
    let listener = tokio::task::spawn_blocking(move || {
        run_asup(move |cx| async move {
            let _ = cx_tx.send(cx.clone());
            listen(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                destination,
                this_checkout::atp_config()?,
                "audit104-receiver".to_string(),
                QuicListenOptions::new().with_transfer_limit(places),
                move |event| {
                    let _ = event_tx.send(event);
                },
            )
            .await
            .map_err(|e| format!("{e:?}"))
        })
    });

    let transfers = async {
        let address = match events.recv().await {
            Some(QuicListenEvent::Listening(address)) => address,
            other => return Err(format!("no listener: {other:?}")),
        };
        let send = |name: &str| {
            let source = directory.join(name);
            tokio::task::spawn_blocking(move || published_0_7_0::atp_send(address, source))
        };
        let large = send("large.bin");
        while limit.running() == 0 {
            if large.is_finished() {
                return Err(format!("the large sender got no place: {:?}", large.await));
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let small = send("small.bin").await;
        let large = large.await;
        if !matches!((&small, &large), (Ok(Ok(())), Ok(Ok(())))) {
            return Err(format!("small: {small:?}, large: {large:?}"));
        }
        let mut received = Vec::new();
        while received.len() < 2 {
            match events.recv().await {
                Some(QuicListenEvent::Finished { result, .. }) => {
                    let report = result
                        .and_then(QuicReceiveOutcome::into_result)
                        .map_err(|e| format!("a transfer failed: {e:?}"))?;
                    received.push(report.bytes_received);
                }
                other => return Err(format!("instead of a finished transfer: {other:?}")),
            }
        }
        if received == [u64::from(SMALL), u64::from(LARGE)] {
            Ok(())
        } else {
            Err(format!(
                "the small transfer did not end first: {received:?}"
            ))
        }
    };
    let transfers = tokio::time::timeout(Duration::from_secs(120), transfers)
        .await
        .unwrap_or_else(|_| Err("not done after two minutes".into()));

    if let Ok(cx) = cx_rx.await {
        cx.cancel_with(CancelKind::User, Some("audit104-two-old"));
    }
    let stopped = tokio::time::timeout(Duration::from_secs(10), listener).await;
    let copies = files
        .each_ref()
        .map(|(name, bytes)| std::fs::read(inbox.join(name)).is_ok_and(|copy| copy == *bytes));
    let _ = std::fs::remove_dir_all(&directory);
    transfers?;
    if !matches!(stopped, Ok(Ok(Ok(())))) {
        return Err(format!("the listener did not stop cleanly: {stopped:?}"));
    }
    if copies != [true, true] {
        return Err(format!("large and small file identical: {copies:?}"));
    }
    Ok(format!(
        "files={LARGE}B+{SMALL}B identical=true overlapped=true"
    ))
}

/// quinn closes the handshake with TRANSPORT_PARAMETER_ERROR; the caller has to
/// learn which parameter is missing and what adds it.
async fn case_quic_missing_source_cid_is_named_against_quinn() -> Result<String, String> {
    let server_ep = quinn::Endpoint::server(
        quinn_server_config(QUIC_ALPN, None),
        "127.0.0.1:0".parse().unwrap(),
    )
    .map_err(|e| format!("quinn server bind: {e}"))?;
    let server_addr = server_ep.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let refusal = match server_ep.accept().await {
            Some(incoming) => match incoming.await {
                Ok(_) => "accepted".to_string(),
                Err(error) => error.to_string(),
            },
            None => "no connection".to_string(),
        };
        // The endpoint has to live until the close is on its way.
        tokio::time::sleep(Duration::from_millis(100)).await;
        refusal
    });
    let client =
        tokio::task::spawn_blocking(move || this_checkout::client_without_source_cid(server_addr))
            .await
            .map_err(|e| format!("client join: {e}"))?;
    let refusal = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .map_err(|_| "quinn saw no connection".to_string())?
        .map_err(|e| format!("server join: {e}"))?;
    match client {
        Err(error)
            if error.starts_with("TransportParameters(")
                && error.contains("error 0x08")
                && error.contains("initial_source_connection_id (0x0f)")
                && error.contains("client_for_connection_id") =>
        {
            let sent = TransportParameters::decode(&this_checkout::parameters());
            Ok(format!("quinn={refusal:?} client={error} sent={sent:?}"))
        }
        other => Err(format!("quinn={refusal:?} client={other:?}")),
    }
}

/// One GET through `examples/http3_get.rs` and one POST with a body.
async fn case_h3_asup_client_get_and_post_to_quinn_h3() -> Result<String, String> {
    let server_ep = quinn::Endpoint::server(
        quinn_server_config(H3_ALPN, None),
        "127.0.0.1:0".parse().unwrap(),
    )
    .map_err(|e| format!("bind: {e}"))?;
    let server_addr = server_ep.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..2 {
            let incoming = server_ep.accept().await.ok_or("no connection")?;
            let conn = incoming.await.map_err(|e| format!("quinn: {e}"))?;
            let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                .await
                .map_err(|e| format!("h3 server: {e}"))?;
            let resolver = h3_conn
                .accept()
                .await
                .map_err(|e| format!("h3 accept: {e}"))?
                .ok_or("no request")?;
            let (request, mut stream) = resolver
                .resolve_request()
                .await
                .map_err(|e| format!("h3 request: {e}"))?;
            let mut body = format!("{} {} ", request.method(), request.uri()).into_bytes();
            while let Some(mut chunk) = stream
                .recv_data()
                .await
                .map_err(|e| format!("h3 body: {e}"))?
            {
                while chunk.has_remaining() {
                    let bytes = chunk.chunk();
                    body.extend_from_slice(bytes);
                    let length = bytes.len();
                    chunk.advance(length);
                }
            }
            requests.push(String::from_utf8_lossy(&body).into_owned());
            let response = http::Response::builder().status(200).body(()).unwrap();
            stream
                .send_response(response)
                .await
                .map_err(|e| format!("h3 response: {e}"))?;
            stream
                .send_data(bytes::Bytes::from(body))
                .await
                .map_err(|e| format!("h3 data: {e}"))?;
            stream.finish().await.map_err(|e| format!("h3 end: {e}"))?;
            // Until the client closes, so that nothing it still needs is lost.
            let _ = tokio::time::timeout(Duration::from_secs(5), h3_conn.accept()).await;
        }
        Ok::<Vec<String>, String>(requests)
    });

    let answers = tokio::task::spawn_blocking(move || {
        run_asup(move |cx| async move {
            let roots = vec![parse_cert(CA_CERT_PEM)];
            let got = http3_get::get(&cx, server_addr, "localhost", "/hello?a=1", roots.clone())
                .await
                .map_err(|e| format!("GET: {e}"))?;
            let connection =
                asup_connect_to(&cx, server_addr, H3_ALPN, roots, "localhost", 0).await?;
            let client = NativeH3Client::new(connection, NativeH3ClientConfig::default())
                .map_err(|e| format!("client: {e:?}"))?;
            let head = H3RequestHead::new(
                H3PseudoHeaders {
                    method: Some("POST".into()),
                    scheme: Some("https".into()),
                    authority: Some("localhost".into()),
                    path: Some("/submit".into()),
                    ..H3PseudoHeaders::default()
                },
                Vec::new(),
            )
            .map_err(|e| format!("head: {e:?}"))?;
            let posted = client
                .execute(&cx, head, AsupBytes::from_static(b"body of the POST"))
                .await
                .map_err(|e| format!("POST: {e:?}"))?;
            Ok::<_, String>([got, posted].map(|answer| {
                let body = String::from_utf8_lossy(&answer.body).into_owned();
                (answer.head.status, body)
            }))
        })
    })
    .await
    .map_err(|e| format!("client join: {e}"))?;
    let requests = tokio::time::timeout(Duration::from_secs(10), server_task)
        .await
        .map_err(|_| format!("server timeout, client: {answers:?}"))?
        .map_err(|e| format!("server join: {e}"))?;
    let port = server_addr.port();
    let expected = [
        format!("GET https://localhost:{port}/hello?a=1 "),
        "POST https://localhost/submit body of the POST".to_string(),
    ];
    let answers = answers.map_err(|e| format!("{e}, server: {requests:?}"))?;
    if requests.as_deref() != Ok(expected.as_slice())
        || answers != expected.map(|request| (200, request))
    {
        return Err(format!("answers={answers:?} requests={requests:?}"));
    }
    Ok("GET=200 (examples/http3_get.rs) POST=200, both bodies as sent".into())
}

/// What a live adapter client reports, and `method :protocol path` of the
/// request a quinn + h3 server with extended CONNECT answered with 200.
/// What follows the 200 is asupersync's own framing and not checked here.
async fn live_connect_to_quinn_h3(
    client: impl FnOnce(SocketAddr) -> (u64, String) + Send + 'static,
    expected: &str,
) -> Result<String, String> {
    let server_ep = quinn::Endpoint::server(
        quinn_server_config(H3_ALPN, Some(1200)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .map_err(|e| format!("bind: {e}"))?;
    let server_addr = server_ep.local_addr().unwrap();
    let (report, reported) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        let mut open = None;
        let seen = async {
            let incoming = server_ep.accept().await.ok_or("no connection")?;
            let conn = incoming.await.map_err(|e| format!("quinn: {e}"))?;
            let mut h3_conn: h3::server::Connection<_, bytes::Bytes> = h3::server::builder()
                .enable_extended_connect(true)
                .enable_datagram(true)
                .build(h3_quinn::Connection::new(conn))
                .await
                .map_err(|e| format!("h3 server: {e}"))?;
            let resolver = h3_conn
                .accept()
                .await
                .map_err(|e| format!("h3 accept: {e}"))?
                .ok_or("no request")?;
            let (request, mut stream) = resolver
                .resolve_request()
                .await
                .map_err(|e| format!("h3 request: {e}"))?;
            let protocol = request
                .extensions()
                .get::<h3::ext::Protocol>()
                .map_or("none", h3::ext::Protocol::as_str)
                .to_string();
            let seen = format!("{} {protocol} {}", request.method(), request.uri().path());
            let response = http::Response::builder().status(200).body(()).unwrap();
            stream
                .send_response(response)
                .await
                .map_err(|e| format!("h3 response: {e}"))?;
            stream.finish().await.map_err(|e| format!("h3 end: {e}"))?;
            open = Some((h3_conn, stream));
            Ok::<String, String>(seen)
        }
        .await;
        let _ = report.send(seen);
        // The live clients leave without a CONNECTION_CLOSE, so waiting for their end here would
        // take until the idle timeout. The connection stays open until the client has reported.
        std::future::pending::<()>().await;
        drop(open);
    });
    let (negotiated, outcome) = tokio::task::spawn_blocking(move || client(server_addr))
        .await
        .map_err(|e| format!("client join: {e}"))?;
    let seen = tokio::time::timeout(Duration::from_secs(5), reported)
        .await
        .map_err(|_| format!("server timeout, client: {outcome}"))?
        .map_err(|e| format!("server: {e}"))?;
    server_task.abort();
    if negotiated != 1 || seen.as_deref() != Ok(expected) {
        return Err(format!(
            "negotiated_connections={negotiated} server={seen:?} client={outcome}"
        ));
    }
    Ok(format!(
        "negotiated_connections=1 request={expected:?} answered=200"
    ))
}

fn live_security() -> LiveSessionSecurity {
    LiveSessionSecurity::new(
        [0x5a; 32],
        [0x11; 16],
        "audit104-live",
        TransportCipherSuite::Aes256Gcm,
    )
}

async fn case_h3_live_webtransport_client_to_quinn_h3() -> Result<String, String> {
    let client = |server| {
        run_asup(move |cx| async move {
            let config = LiveWebTransportConfig {
                root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
                server_name: "localhost".into(),
                authority: "localhost".into(),
                path: "/atp/wt".into(),
                origin: "https://browser.example.test".into(),
                budget: LiveAdapterBudget::default(),
            };
            let mut client = LiveWebTransportClient::new();
            let dcid = ConnectionId::new(b"a104init").unwrap();
            let outcome = client
                .transfer(&cx, server, dcid, &config, &live_security(), b"payload")
                .await;
            (
                client.ledger().negotiated_connections,
                format!("{outcome:?}"),
            )
        })
    };
    live_connect_to_quinn_h3(client, "CONNECT webtransport /atp/wt").await
}

async fn case_h3_live_masque_client_to_quinn_h3() -> Result<String, String> {
    let client = |proxy| {
        run_asup(move |cx| async move {
            let config = LiveMasqueConnectUdpConfig {
                root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
                proxy_server_name: "localhost".into(),
                proxy_authority: "localhost".into(),
                authorization: None,
                target_addr: "192.0.2.1:4433".parse().unwrap(),
                budget: LiveAdapterBudget::default(),
            };
            let mut client = LiveMasqueConnectUdpClient::new();
            let dcid = ConnectionId::new(b"a104init").unwrap();
            let outcome = client
                .transfer(&cx, proxy, dcid, &config, &live_security(), b"payload")
                .await;
            (
                client.ledger().negotiated_connections,
                format!("{outcome:?}"),
            )
        })
    };
    let request = "CONNECT connect-udp /.well-known/masque/udp/192.0.2.1/4433/";
    live_connect_to_quinn_h3(client, request).await
}

#[tokio::main]
async fn main() {
    println!("=== audit104-quinn-h3-interop (independent-peer qualification) ===");
    println!(
        "effective_protocols: QUICv1 (RFC 9000/9001/9221, ALPN=asup-interop), HTTP/3 (RFC 9114/9204, ALPN=h3)"
    );
    println!(
        "peers: local=asupersync-checkout published=asupersync-0.7.0 independent_quic=quinn-0.11.12(quinn-proto-0.11.19) independent_h3=h3-0.0.9+h3-quinn-0.0.12 tls=rustls-0.23(ring)"
    );

    let quic_cases: Vec<(&str, Result<String, String>)> = vec![
        (
            "asup_client_to_quinn_server_flow_uni_datagram",
            case_quic_asup_client_to_quinn_server().await,
        ),
        (
            "asup_client_sends_5_mb_through_quinns_default_window",
            case_quic_asup_client_fills_quinn_window(true).await,
        ),
        (
            "asup_client_stops_when_quinn_grants_no_credit",
            case_quic_asup_client_fills_quinn_window(false).await,
        ),
        (
            "quinn_3_concurrent_clients_single_port",
            case_quic_quinn_clients_to_asup_managed(3, RetryPolicy::Never).await,
        ),
        (
            "quinn_to_asup_retry_address_validation",
            case_quic_quinn_clients_to_asup_managed(1, RetryPolicy::Always).await,
        ),
        (
            "quinn_to_asup_loss_and_reordering_proxy",
            case_quic_loss_and_reordering_proxy().await,
        ),
        (
            "quinn_to_asup_address_change_is_validated_and_spoof_drop",
            case_quic_address_change_is_validated().await,
        ),
        (
            "quinn_to_asup_idle_close_and_reconnect",
            case_quic_idle_close_and_reconnect().await,
        ),
        (
            "version_negotiation_both_directions",
            case_quic_version_negotiation_both_directions().await,
        ),
        (
            "missing_source_cid_is_named_against_quinn",
            case_quic_missing_source_cid_is_named_against_quinn().await,
        ),
        (
            "client_without_source_cid_to_this_server",
            run_both(
                this_checkout::echo_server,
                this_checkout::client_without_source_cid,
            )
            .await
            .map(|()| "echo ok".to_string()),
        ),
        (
            "published_0_7_0_client_to_this_server",
            run_both(
                this_checkout::echo_server,
                published_0_7_0::client_without_source_cid,
            )
            .await
            .map(|()| "echo ok".to_string()),
        ),
        (
            "this_client_to_published_0_7_0_server",
            run_both(published_0_7_0::echo_server, client_with_source_cid)
                .await
                .map(|()| "echo ok".to_string()),
        ),
        (
            "atp_published_0_7_0_sender_to_this_receiver",
            case_atp_transfer(
                "old-to-new",
                this_checkout::atp_receive,
                published_0_7_0::atp_send,
            )
            .await,
        ),
        (
            "atp_this_sender_to_published_0_7_0_receiver",
            case_atp_transfer(
                "new-to-old",
                published_0_7_0::atp_receive,
                this_checkout::atp_send,
            )
            .await,
        ),
        (
            "atp_two_published_0_7_0_senders_at_one_listener",
            case_atp_two_published_senders_at_one_listener().await,
        ),
    ];

    let h3_cases: Vec<(&str, Result<String, String>)> = vec![
        (
            "asup_h3_client_streaming_backpressure_to_quinn_h3_server",
            case_h3_asup_client_streaming_and_backpressure_to_quinn_h3().await,
        ),
        (
            "quinn_h3_client_get_post_to_asup_h3_server",
            case_h3_quinn_h3_client_to_asup_server().await,
        ),
        (
            "quinn_h3_client_uploads_32_kb_to_asup_h3_server",
            case_h3_quinn_h3_client_uploads(32_000).await,
        ),
        (
            "quinn_h3_client_uploads_1_mb_to_asup_h3_server",
            case_h3_quinn_h3_client_uploads(1_000_000).await,
        ),
        (
            "asup_h3_negative_cert_budgets_cancel_no_h1_retry",
            case_h3_negative_cert_budgets_cancel().await,
        ),
        (
            "asup_h3_client_get_and_post_to_quinn_h3_server",
            case_h3_asup_client_get_and_post_to_quinn_h3().await,
        ),
        (
            "asup_live_webtransport_client_to_quinn_h3_server",
            case_h3_live_webtransport_client_to_quinn_h3().await,
        ),
        (
            "asup_live_masque_client_to_quinn_h3_server",
            case_h3_live_masque_client_to_quinn_h3().await,
        ),
    ];

    let (mut q_pass, mut q_fail) = (0usize, 0usize);
    println!("\n--- PEER-TO-PEER QUIC INTEROP (asupersync <-> quinn 0.11.12) ---");
    for (name, res) in quic_cases {
        match res {
            Ok(detail) => {
                q_pass += 1;
                println!("PASS [QUIC] {name}: {detail}");
            }
            Err(err) => {
                q_fail += 1;
                println!("FAIL [QUIC] {name}: {err}");
            }
        }
    }

    let (mut h_pass, mut h_fail) = (0usize, 0usize);
    println!("\n--- PUBLIC HTTP/3 INTEROP (asupersync <-> quinn 0.11.12 + h3 0.0.9/h3-quinn 0.0.12) ---");
    for (name, res) in h3_cases {
        match res {
            Ok(detail) => {
                h_pass += 1;
                println!("PASS [HTTP/3] {name}: {detail}");
            }
            Err(err) => {
                h_fail += 1;
                println!("FAIL [HTTP/3] {name}: {err}");
            }
        }
    }

    println!(
        "\nSUMMARY: quic_passed={q_pass} quic_failed={q_fail} h3_passed={h_pass} h3_failed={h_fail} unrun=0"
    );
    if q_fail + h_fail > 0 {
        std::process::exit(1);
    }
}
