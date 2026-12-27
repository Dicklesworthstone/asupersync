//! FrankenOS audit #116 acceptance suite:
//! Separate deterministic ATP adapter models from live TCP/TLS, WebTransport
//! over HTTP/3, and MASQUE CONNECT-UDP proxy delivery.

#![cfg(all(feature = "http3", feature = "tls", not(target_arch = "wasm32")))]
#![forbid(unsafe_code)]
#![recursion_limit = "256"]

use asupersync::atp::adapter::live::{
    AdapterRouteProbe, BackpressureGate, ControlledConnectUdpProxy,
    ControlledConnectUdpProxyConfig, ControlledMasqueTarget, ControlledTlsServer,
    ControlledTlsServerConfig, ControlledWebTransportConfig, ControlledWebTransportServer,
    LiveAdapterBudget, LiveAdapterError, LiveMasqueConnectUdpClient, LiveMasqueConnectUdpConfig,
    LiveServerStop, LiveSessionSecurity, LiveTcpTlsClient, LiveTcpTlsConfig, LiveTransferReceipt,
    LiveWebTransportClient, LiveWebTransportConfig, PeerObservationSnapshot,
    encode_connect_udp_capsule, try_pop_connect_udp_capsule,
};
use asupersync::atp::adapter::masque::{MasqueAdapter, MasqueConfig};
use asupersync::atp::adapter::tcptls::{TcpTlsAdapter, TcpTlsConfig};
use asupersync::atp::adapter::webtransport::{WebTransportAdapter, WebTransportConfig};
use asupersync::atp::object::{ContentId, ObjectId};
use asupersync::atp::{
    AdapterConfig, AdapterManager, AdapterType, ExecutionProvenance, ObservedProviderCapabilities,
    RequiredFeature, RouteAvailability,
};
use asupersync::cx::{ChildRegionSpec, Cx};
use asupersync::net::atp::crypto::TransportCipherSuite;
use asupersync::net::atp::embedded::CallerTransferBudget;
use asupersync::net::quic_core::{ConnectionId, TransportParameters};
use asupersync::net::quic_native::handshake_driver::{QuicHandshakeDriver, server_config};
use asupersync::time::sleep;
use asupersync::types::{CancelReason, TraceId};
use futures_lite::future::{block_on, zip};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

// Canonical test CA + leaf certificate chain (leaf has SAN DNS:localhost + IP:127.0.0.1
// and serverAuth EKU; clients verify against CA_CERT_PEM via real WebPKI).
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

// Independent unrelated CA fixture so untrusted-certificate handshake rejection
// exercises real WebPKI verification failure.
const UNTRUSTED_CA_PEM: &[u8] = include_bytes!("fixtures/tls/admission_peer.crt");

fn synthetic_payload(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(37) ^ (i >> 3)) as u8))
        .collect()
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn make_security(tag: u8, transfer_id: &str) -> LiveSessionSecurity {
    let mut secret = [0x5Au8; 32];
    secret[0] = tag;
    secret[31] = tag.wrapping_mul(3);
    let mut sid = [0x11u8; 16];
    sid[0] = tag;
    LiveSessionSecurity::new(secret, sid, transfer_id, TransportCipherSuite::Aes256Gcm)
}

fn default_budget() -> LiveAdapterBudget {
    let caller_budget = CallerTransferBudget {
        total_memory_budget_bytes: 32 * 1024,
        per_transfer_overhead_bytes: 2 * 1024,
        max_send_queue_depth: 8,
        max_concurrent_transfers: 2,
        max_chunk_payload_bytes: 1024,
    };
    LiveAdapterBudget::from_caller_budget(&caller_budget, Duration::from_secs(5))
}

fn run_live_h3<R, F, Fut>(f: F) -> R
where
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = R> + Send + 'static,
    R: Send + 'static,
{
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(
            asupersync::runtime::reactor::create_reactor().expect("actual native reactor"),
        )
        .build()
        .expect("native runtime");
    let handle = runtime.handle().spawn(async move {
        let cx = Cx::current().expect("native task Cx with active I/O reactor");
        f(cx).await
    });
    runtime.block_on(handle)
}

fn tls_config(budget: LiveAdapterBudget) -> LiveTcpTlsConfig {
    LiveTcpTlsConfig {
        root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
        server_name: "localhost".to_string(),
        alpn_protocols: vec![b"atp/1".to_vec()],
        required_alpn: Some(b"atp/1".to_vec()),
        budget,
    }
}

/// One transfer of the TCP/TLS client as a task of a native runtime. Gives the client back, for
/// its ledger.
fn transfer_tls(
    mut client: LiveTcpTlsClient,
    endpoint: SocketAddr,
    config: &LiveTcpTlsConfig,
    security: &LiveSessionSecurity,
    payload: &[u8],
) -> (
    LiveTcpTlsClient,
    Result<LiveTransferReceipt, LiveAdapterError>,
) {
    let (config, security, payload) = (config.clone(), security.clone(), payload.to_vec());
    run_live_h3(move |cx| async move {
        let result = client
            .transfer(&cx, endpoint, &config, &security, &payload)
            .await;
        (client, result)
    })
}

/// Run `transfer` as a task in a region of its own and cancel that region once the peer behind
/// `gate` holds its answers back. Returns what the task returned, and how long after the
/// cancellation it did.
async fn cancel_once_paused<T, F, Fut>(
    cx: &Cx,
    gate: &BackpressureGate,
    transfer: F,
) -> (T, Duration)
where
    T: Send + 'static,
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    let region = cx
        .open_child_region(ChildRegionSpec::inherit())
        .await
        .expect("open a region for the transfer");
    let mut task = region.cx().spawn(transfer).expect("spawn the transfer");
    let give_up = Instant::now() + Duration::from_secs(20);
    while !gate.wait_until_paused(Duration::ZERO) {
        assert!(
            Instant::now() < give_up,
            "the peer did not reach its pause point"
        );
        sleep(cx.now(), Duration::from_millis(5)).await;
    }
    // The chunk that gets no answer is on the wire. Give the client time to fill its queue.
    sleep(cx.now(), Duration::from_millis(50)).await;
    let cancelled = Instant::now();
    region
        .cancel(CancelReason::user("the caller gives up"))
        .expect("cancel the region of the transfer");
    let returned = task.join(cx).await.expect("the transfer returns by itself");
    let took = cancelled.elapsed();
    region.close().await.expect("the region closes");
    (returned, took)
}

fn unused_tcp_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral tcp bind");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);
    addr
}

fn unused_udp_addr() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("ephemeral udp bind");
    let addr = sock.local_addr().expect("local addr");
    drop(sock);
    addr
}

#[test]
fn acceptance_1_live_tcptls_webtransport_and_connect_udp_negotiation_peer_bytes_and_verified_object()
{
    let payload = synthetic_payload(0x41, 12 * 1024);
    let expected_sha = sha256_bytes(&payload);
    let expected_chunks = 12u32;
    let budget = default_budget();

    // ------------------------------------------------------------------------
    // 1. Live TCP/TLS route against controlled rustls TLS endpoint
    // ------------------------------------------------------------------------
    let tls_security = make_security(1, "audit116-live-tcptls");
    let tls_server = ControlledTlsServer::start(ControlledTlsServerConfig {
        cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
        private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
        alpn_protocols: vec![b"atp/1".to_vec()],
        security: tls_security.clone(),
        budget: budget.clone(),
        pause_after_chunks: None,
        backpressure_gate: None,
        drop_after_chunks: None,
        split_replies: None,
    })
    .expect("start controlled TLS server");

    let (tls_client, tls_result) = transfer_tls(
        LiveTcpTlsClient::new(),
        tls_server.local_addr(),
        &tls_config(budget.clone()),
        &tls_security,
        &payload,
    );
    let tls_receipt =
        tls_result.expect("live TCP/TLS transfer must succeed with verified commit receipt");
    let tls_peer_snap = tls_server.shutdown();

    assert_eq!(tls_receipt.provenance, ExecutionProvenance::LiveProvider);
    assert_eq!(tls_receipt.adapter_type, AdapterType::TcpTlsFallback);
    assert!(tls_receipt.committed);
    assert_eq!(tls_receipt.payload_sha256, expected_sha);
    assert_eq!(tls_receipt.peer_verified_chunks, expected_chunks);
    assert_eq!(tls_receipt.capabilities.negotiated_alpn.as_deref(), Some("atp/1"));
    assert!(tls_receipt.capabilities.negotiated_protocol.is_some());
    assert!(tls_receipt.capabilities.negotiated_cipher_suite.is_some());
    assert!(tls_receipt.capabilities.peer_cert_sha256.is_some());
    assert_eq!(tls_receipt.accounting.queued_bytes, 0);
    assert_eq!(tls_receipt.accounting.accepted_bytes, payload.len() as u64);
    assert_eq!(tls_receipt.accounting.written_bytes, payload.len() as u64);
    assert_eq!(
        tls_receipt.accounting.acknowledged_bytes,
        payload.len() as u64
    );
    assert_eq!(tls_receipt.accounting.verified_bytes, payload.len() as u64);
    assert!(tls_receipt.accounting.wire_overhead_bytes > 0);
    assert!(tls_receipt.accounting.is_monotonically_consistent());
    assert!(tls_peer_snap.observed_wire_bytes_in > payload.len() as u64);
    assert_eq!(tls_peer_snap.committed_sha256, Some(expected_sha));
    assert_eq!(tls_peer_snap.committed_bytes, payload.len() as u64);
    assert_eq!(tls_peer_snap.active_workers, 0);
    assert!(
        tls_peer_snap.orderly_end,
        "the TLS client sends close_notify"
    );
    assert_eq!(tls_client.ledger().active_live_sessions, 0);
    assert_eq!(tls_client.ledger().receipts_issued, 1);
    assert_eq!(tls_client.ledger().throughput_samples_bps.len(), 1);

    // ------------------------------------------------------------------------
    // 2. Live WebTransport-over-HTTP/3 route against controlled H3 endpoint
    // ------------------------------------------------------------------------
    let wt_security = make_security(2, "audit116-live-webtransport");
    let wt_budget = budget.clone();
    let wt_payload = payload.clone();
    let (wt_receipt, wt_peer_snap, wt_ledger) = run_live_h3(move |cx| async move {
        let wt_server = ControlledWebTransportServer::bind(
            &cx,
            ControlledWebTransportConfig {
                cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
                private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
                allowed_origins: vec!["https://browser.example.test".to_string()],
                allowed_path: "/atp/wt".to_string(),
                enable_connect_protocol: true,
                security: wt_security.clone(),
                budget: wt_budget.clone(),
                pause_after_chunks: None,
                backpressure_gate: None,
                drop_after_chunks: None,
            },
        )
        .await
        .expect("bind controlled WebTransport server");
        let wt_addr = wt_server.local_addr();
        let wt_dcid = wt_server.initial_dcid();
        let stop = LiveServerStop::new();
        let stop_client = Arc::clone(&stop);

        let mut wt_client = LiveWebTransportClient::new();
        let wt_cfg = LiveWebTransportConfig {
            root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
            server_name: "localhost".to_string(),
            authority: "localhost:443".to_string(),
            path: "/atp/wt".to_string(),
            origin: "https://browser.example.test".to_string(),
            budget: wt_budget.clone(),
        };

        let client_fut = async {
            let res = wt_client
                .transfer(&cx, wt_addr, wt_dcid, &wt_cfg, &wt_security, &wt_payload)
                .await;
            stop_client.stop();
            res
        };
        let (client_res, server_res) = zip(client_fut, wt_server.serve_one(&cx, stop)).await;
        (
            client_res.expect("live WebTransport transfer must commit"),
            server_res.expect("WebTransport server must exit cleanly"),
            wt_client.ledger().clone(),
        )
    });

    assert_eq!(wt_receipt.provenance, ExecutionProvenance::LiveProvider);
    assert_eq!(wt_receipt.adapter_type, AdapterType::WebTransport);
    assert!(wt_receipt.committed);
    assert_eq!(wt_receipt.payload_sha256, expected_sha);
    assert_eq!(wt_receipt.peer_verified_chunks, expected_chunks);
    assert_eq!(wt_receipt.capabilities.negotiated_alpn.as_deref(), Some("h3"));
    assert_eq!(
        wt_receipt.capabilities.negotiated_protocol.as_deref(),
        Some("h3/webtransport (HTTP 200)")
    );
    assert_eq!(wt_receipt.accounting.queued_bytes, 0);
    assert_eq!(wt_receipt.accounting.accepted_bytes, payload.len() as u64);
    assert_eq!(wt_receipt.accounting.written_bytes, payload.len() as u64);
    assert_eq!(
        wt_receipt.accounting.acknowledged_bytes,
        payload.len() as u64
    );
    assert_eq!(wt_receipt.accounting.verified_bytes, payload.len() as u64);
    assert!(wt_receipt.accounting.wire_overhead_bytes > 0);
    assert!(wt_receipt.accounting.is_monotonically_consistent());
    assert!(wt_peer_snap.observed_wire_bytes_in > payload.len() as u64);
    assert_eq!(wt_peer_snap.committed_sha256, Some(expected_sha));
    assert_eq!(wt_peer_snap.committed_bytes, payload.len() as u64);
    assert_eq!(wt_peer_snap.active_workers, 0);
    assert!(
        wt_peer_snap.orderly_end,
        "the WebTransport client sends FIN"
    );
    assert_eq!(wt_ledger.active_live_sessions, 0);
    assert_eq!(wt_ledger.receipts_issued, 1);
    assert_eq!(wt_ledger.throughput_samples_bps.len(), 1);

    // ------------------------------------------------------------------------
    // 3. Live MASQUE CONNECT-UDP route through controlled H3 proxy -> target UDP peer
    // ------------------------------------------------------------------------
    let masque_security = make_security(3, "audit116-live-masque");
    let target = ControlledMasqueTarget::start(masque_security.clone(), budget.clone())
        .expect("start independent MASQUE UDP target");
    let target_addr = target.local_addr();

    let mq_budget = budget.clone();
    let mq_payload = payload.clone();
    let (mq_receipt, proxy_snap, mq_ledger) = run_live_h3(move |cx| async move {
        let proxy = ControlledConnectUdpProxy::bind(
            &cx,
            ControlledConnectUdpProxyConfig {
                cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
                private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
                required_authorization: Some("Bearer audit116-proxy-token".to_string()),
                allowed_target: Some(target_addr),
                budget: mq_budget.clone(),
                pause_after_capsules: None,
                backpressure_gate: None,
                drop_after_capsules: None,
            },
        )
        .await
        .expect("bind controlled CONNECT-UDP proxy");
        let proxy_addr = proxy.local_addr();
        let proxy_dcid = proxy.initial_dcid();
        let stop = LiveServerStop::new();
        let stop_client = Arc::clone(&stop);

        let mut mq_client = LiveMasqueConnectUdpClient::new();
        let mq_cfg = LiveMasqueConnectUdpConfig {
            root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
            proxy_server_name: "localhost".to_string(),
            proxy_authority: "localhost:443".to_string(),
            authorization: Some("Bearer audit116-proxy-token".to_string()),
            target_addr,
            budget: mq_budget.clone(),
        };

        let client_fut = async {
            let res = mq_client
                .transfer(
                    &cx,
                    proxy_addr,
                    proxy_dcid,
                    &mq_cfg,
                    &masque_security,
                    &mq_payload,
                )
                .await;
            stop_client.stop();
            res
        };
        let (client_res, proxy_res) = zip(client_fut, proxy.serve_one(&cx, stop)).await;
        (
            client_res.expect("live MASQUE CONNECT-UDP transfer must commit"),
            proxy_res.expect("CONNECT-UDP proxy must exit cleanly"),
            mq_client.ledger().clone(),
        )
    });
    let target_snap = target.shutdown();

    assert_eq!(mq_receipt.provenance, ExecutionProvenance::LiveProvider);
    assert_eq!(mq_receipt.adapter_type, AdapterType::MasqueConnectUdp);
    assert!(mq_receipt.committed);
    assert_eq!(mq_receipt.payload_sha256, expected_sha);
    assert_eq!(mq_receipt.peer_verified_chunks, expected_chunks);
    assert_eq!(mq_receipt.capabilities.negotiated_alpn.as_deref(), Some("h3"));
    assert_eq!(
        mq_receipt.capabilities.negotiated_protocol.as_deref(),
        Some("h3/connect-udp (HTTP 200)")
    );
    assert_eq!(mq_receipt.accounting.queued_bytes, 0);
    assert_eq!(mq_receipt.accounting.accepted_bytes, payload.len() as u64);
    assert_eq!(mq_receipt.accounting.written_bytes, payload.len() as u64);
    assert_eq!(
        mq_receipt.accounting.acknowledged_bytes,
        payload.len() as u64
    );
    assert_eq!(mq_receipt.accounting.verified_bytes, payload.len() as u64);
    assert!(mq_receipt.accounting.wire_overhead_bytes > 0);
    assert!(mq_receipt.accounting.is_monotonically_consistent());
    // Both proxy AND independent UDP target observed real wire bytes and exact commit!
    assert!(proxy_snap.observed_wire_bytes_in > payload.len() as u64);
    assert_eq!(proxy_snap.active_workers, 0);
    assert!(proxy_snap.orderly_end, "the CONNECT-UDP client sends FIN");
    assert!(target_snap.observed_wire_bytes_in > payload.len() as u64);
    assert_eq!(target_snap.committed_sha256, Some(expected_sha));
    assert_eq!(target_snap.committed_bytes, payload.len() as u64);
    assert_eq!(target_snap.active_workers, 0);
    assert_eq!(mq_ledger.active_live_sessions, 0);
    assert_eq!(mq_ledger.receipts_issued, 1);
    assert_eq!(mq_ledger.throughput_samples_bps.len(), 1);

    // ------------------------------------------------------------------------
    // 4. Diagnostics & eligibility derived strictly from observed capabilities
    // ------------------------------------------------------------------------
    let observed = vec![
        tls_receipt.capabilities.clone(),
        wt_receipt.capabilities.clone(),
        mq_receipt.capabilities.clone(),
    ];
    let mut manager = AdapterManager::new(AdapterConfig::default());
    for cap in &observed {
        let decision =
            manager.evaluate_live_route_eligibility(cap, &[RequiredFeature::ObjectVerification]);
        assert!(decision.eligible, "observed live route should be eligible: {decision:?}");
        assert_eq!(decision.provenance, ExecutionProvenance::LiveProvider);
        assert!(decision.availability.is_available());
    }
    let negotiated = manager
        .negotiate_from_observed_providers(
            &observed,
            &[RequiredFeature::ObjectVerification, RequiredFeature::StreamProtocol],
            TraceId::from_parts(116, 1),
        )
        .expect("observed live providers should negotiate a live route");
    let route = negotiated.negotiation();
    assert_eq!(route.selected_adapter, AdapterType::WebTransport);
    assert!(
        route
            .adapter_metadata
            .security_params
            .security_flags
            .iter()
            .any(|f| f == "ALPN:h3")
    );
    let session = manager
        .start_live_session(
            negotiated,
            ObjectId::content(ContentId::from_bytes(b"observed-route")),
        )
        .expect("the observed route starts a session");
    assert_eq!(
        manager.session_provenance(&session),
        Some(ExecutionProvenance::LiveProvider)
    );
}

#[test]
fn acceptance_2_no_listener_rejected_handshake_rejected_proxy_and_explicit_simulated_models() {
    let payload = synthetic_payload(0x52, 4 * 1024);
    let short_budget = LiveAdapterBudget {
        max_queued_bytes: 8 * 1024,
        max_chunk_bytes: 1024,
        max_inflight_frames: 4,
        io_timeout: Duration::from_millis(350),
        max_records_per_epoch: 1024,
    };

    // 1. No listener across all three live routes
    let (tls_client, result) = transfer_tls(
        LiveTcpTlsClient::new(),
        unused_tcp_addr(),
        &tls_config(short_budget.clone()),
        &make_security(10, "no-listener-tls"),
        &payload,
    );
    let err = result.expect_err("TCP/TLS without listener must fail closed");
    assert!(matches!(err, LiveAdapterError::ConnectionRefused { .. }), "got {err:?}");
    assert_eq!(tls_client.ledger().active_live_sessions, 0);
    assert_eq!(tls_client.ledger().negotiated_connections, 0);
    assert_eq!(tls_client.ledger().receipts_issued, 0);
    assert!(tls_client.ledger().throughput_samples_bps.is_empty());

    let no_listener_budget = short_budget.clone();
    let no_listener_payload = payload.clone();
    run_live_h3(move |cx| async move {
        let mut wt_client = LiveWebTransportClient::new();
        let wt_cfg = LiveWebTransportConfig {
            root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
            server_name: "localhost".to_string(),
            authority: "localhost:443".to_string(),
            path: "/atp/wt".to_string(),
            origin: "https://browser.example.test".to_string(),
            budget: no_listener_budget.clone(),
        };
        let dcid = ConnectionId::new(b"atpwt001").expect("dcid");
        let wt_err = wt_client
            .transfer(
                &cx,
                unused_udp_addr(),
                dcid,
                &wt_cfg,
                &make_security(11, "no-listener-wt"),
                &no_listener_payload,
            )
            .await
            .expect_err("WebTransport without listener must fail closed");
        assert!(
            matches!(wt_err, LiveAdapterError::ConnectionRefused { .. }),
            "got {wt_err:?}"
        );
        assert_eq!(wt_client.ledger().active_live_sessions, 0);
        assert_eq!(wt_client.ledger().negotiated_connections, 0);
        assert_eq!(wt_client.ledger().receipts_issued, 0);
        assert!(wt_client.ledger().throughput_samples_bps.is_empty());

        let mut mq_client = LiveMasqueConnectUdpClient::new();
        let mq_cfg = LiveMasqueConnectUdpConfig {
            root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
            proxy_server_name: "localhost".to_string(),
            proxy_authority: "localhost:443".to_string(),
            authorization: Some("Bearer ok".to_string()),
            target_addr: unused_udp_addr(),
            budget: no_listener_budget.clone(),
        };
        let mq_err = mq_client
            .transfer(
                &cx,
                unused_udp_addr(),
                ConnectionId::new(b"atpmq001").expect("dcid"),
                &mq_cfg,
                &make_security(12, "no-listener-mq"),
                &no_listener_payload,
            )
            .await
            .expect_err("MASQUE proxy without listener must fail closed");
        assert!(
            matches!(mq_err, LiveAdapterError::ConnectionRefused { .. }),
            "got {mq_err:?}"
        );
        assert_eq!(mq_client.ledger().active_live_sessions, 0);
        assert_eq!(mq_client.ledger().negotiated_connections, 0);
        assert_eq!(mq_client.ledger().receipts_issued, 0);
        assert!(mq_client.ledger().throughput_samples_bps.is_empty());
    });

    // 2. Rejected TLS handshake (untrusted root CA + ALPN mismatch)
    let tls_sec = make_security(13, "rejected-tls");
    let tls_server = ControlledTlsServer::start(ControlledTlsServerConfig {
        cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
        private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
        alpn_protocols: vec![b"atp/1".to_vec()],
        security: tls_sec.clone(),
        budget: default_budget(),
        pause_after_chunks: None,
        backpressure_gate: None,
        drop_after_chunks: None,
        split_replies: None,
    })
    .expect("start TLS server for rejection checks");
    let untrusted_cfg = LiveTcpTlsConfig {
        root_ca_pem: UNTRUSTED_CA_PEM.to_vec(),
        server_name: "localhost".to_string(),
        alpn_protocols: vec![b"atp/1".to_vec()],
        required_alpn: Some(b"atp/1".to_vec()),
        budget: default_budget(),
    };
    let (tls_client, result) = transfer_tls(
        tls_client,
        tls_server.local_addr(),
        &untrusted_cfg,
        &tls_sec,
        &payload,
    );
    let untrusted_err = result.expect_err("untrusted server cert must fail TLS handshake");
    assert!(
        matches!(untrusted_err, LiveAdapterError::TlsHandshakeRejected { .. }),
        "got {untrusted_err:?}"
    );

    let bad_alpn_cfg = LiveTcpTlsConfig {
        root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
        server_name: "localhost".to_string(),
        alpn_protocols: vec![b"atp/99".to_vec()],
        required_alpn: Some(b"atp/99".to_vec()),
        budget: default_budget(),
    };
    let (tls_client, result) = transfer_tls(
        tls_client,
        tls_server.local_addr(),
        &bad_alpn_cfg,
        &tls_sec,
        &payload,
    );
    let alpn_err = result.expect_err("ALPN mismatch must fail closed");
    assert!(
        matches!(alpn_err, LiveAdapterError::TlsHandshakeRejected { .. }),
        "got {alpn_err:?}"
    );
    let tls_reject_snap = tls_server.shutdown();
    assert_eq!(tls_reject_snap.verified_chunks, 0);
    assert!(tls_reject_snap.committed_sha256.is_none());
    assert_eq!(tls_client.ledger().active_live_sessions, 0);
    assert_eq!(tls_client.ledger().receipts_issued, 0);
    assert!(tls_client.ledger().throughput_samples_bps.is_empty());

    // 3. Rejected WebTransport Extended CONNECT (disallowed Origin -> 403)
    let wt_reject_payload = payload.clone();
    run_live_h3(move |cx| async move {
        let wt_sec = make_security(14, "rejected-wt");
        let wt_server = ControlledWebTransportServer::bind(
            &cx,
            ControlledWebTransportConfig {
                cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
                private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
                allowed_origins: vec!["https://trusted.example.test".to_string()],
                allowed_path: "/atp/wt".to_string(),
                enable_connect_protocol: true,
                security: wt_sec.clone(),
                budget: default_budget(),
                pause_after_chunks: None,
                backpressure_gate: None,
                drop_after_chunks: None,
            },
        )
        .await
        .expect("bind WebTransport server");
        let wt_addr = wt_server.local_addr();
        let wt_dcid = wt_server.initial_dcid();
        let stop = LiveServerStop::new();
        let stop_c = Arc::clone(&stop);

        let mut wt_client = LiveWebTransportClient::new();
        let bad_origin_cfg = LiveWebTransportConfig {
            root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
            server_name: "localhost".to_string(),
            authority: "localhost:443".to_string(),
            path: "/atp/wt".to_string(),
            origin: "https://untrusted.attacker.test".to_string(),
            budget: default_budget(),
        };
        let (res, server_snap) = zip(
            async {
                let r = wt_client
                    .transfer(
                        &cx,
                        wt_addr,
                        wt_dcid,
                        &bad_origin_cfg,
                        &wt_sec,
                        &wt_reject_payload,
                    )
                    .await;
                stop_c.stop();
                r
            },
            wt_server.serve_one(&cx, stop),
        )
        .await;
        let err = res.expect_err("disallowed origin must reject WebTransport handshake");
        assert!(
            matches!(
                err,
                LiveAdapterError::ProtocolNegotiationRejected {
                    status: Some(403),
                    ..
                }
            ),
            "expected HTTP 403 rejection, got {err:?}"
        );
        let snap = server_snap.expect("server snapshot");
        assert_eq!(snap.verified_chunks, 0);
        assert!(snap.committed_sha256.is_none());
        assert_eq!(wt_client.ledger().active_live_sessions, 0);
        assert_eq!(wt_client.ledger().receipts_issued, 0);
        assert!(wt_client.ledger().throughput_samples_bps.is_empty());
    });

    // 4. Rejected MASQUE CONNECT-UDP proxy (wrong auth -> HTTP 407, zero target packets)
    let target = ControlledMasqueTarget::start(make_security(15, "rejected-mq"), default_budget())
        .expect("start target");
    let target_addr = target.local_addr();
    let mq_reject_payload = payload.clone();
    run_live_h3(move |cx| async move {
        let proxy = ControlledConnectUdpProxy::bind(
            &cx,
            ControlledConnectUdpProxyConfig {
                cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
                private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
                required_authorization: Some("Bearer expected-secret".to_string()),
                allowed_target: Some(target_addr),
                budget: default_budget(),
                pause_after_capsules: None,
                backpressure_gate: None,
                drop_after_capsules: None,
            },
        )
        .await
        .expect("bind CONNECT-UDP proxy");
        let proxy_addr = proxy.local_addr();
        let proxy_dcid = proxy.initial_dcid();
        let stop = LiveServerStop::new();
        let stop_c = Arc::clone(&stop);

        let mut mq_client = LiveMasqueConnectUdpClient::new();
        let wrong_auth_cfg = LiveMasqueConnectUdpConfig {
            root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
            proxy_server_name: "localhost".to_string(),
            proxy_authority: "localhost:443".to_string(),
            authorization: Some("Bearer wrong-secret".to_string()),
            target_addr,
            budget: default_budget(),
        };
        let (res, _proxy_res) = zip(
            async {
                let r = mq_client
                    .transfer(
                        &cx,
                        proxy_addr,
                        proxy_dcid,
                        &wrong_auth_cfg,
                        &make_security(15, "rejected-mq"),
                        &mq_reject_payload,
                    )
                    .await;
                stop_c.stop();
                r
            },
            proxy.serve_one(&cx, stop),
        )
        .await;
        let err = res.expect_err("wrong proxy credentials must fail with 407");
        assert!(
            matches!(
                err,
                LiveAdapterError::ProxyRejected {
                    status: Some(407),
                    ..
                }
            ),
            "expected HTTP 407 rejection, got {err:?}"
        );
        assert_eq!(mq_client.ledger().active_live_sessions, 0);
        assert_eq!(mq_client.ledger().receipts_issued, 0);
        assert!(mq_client.ledger().throughput_samples_bps.is_empty());
    });
    let target_snap = target.shutdown();
    assert_eq!(target_snap.observed_wire_bytes_in, 0);
    assert_eq!(target_snap.verified_chunks, 0);
    assert!(target_snap.committed_sha256.is_none());

    // 5. In-memory deterministic models stay explicitly SimulatedModel and never
    //    produce live delivery accounting or satisfy live route eligibility.
    block_on(async {
        let obj = ObjectId::content(ContentId::from_bytes(b"simulated-model-check"));

        let mut tls_model = TcpTlsAdapter::new(TcpTlsConfig::default());
        assert_eq!(tls_model.provenance(), ExecutionProvenance::SimulatedModel);
        let neg = tls_model
            .negotiate(TraceId::from_parts(116, 2))
            .await
            .expect("model negotiate");
        let conn_id = tls_model
            .connect(obj.clone(), "model.example.test:443")
            .await
            .expect("model connect");
        tls_model
            .send_frame(&conn_id, b"queued-in-memory-only")
            .await
            .expect("model queue");
        let conn = tls_model.connection(&conn_id).expect("model conn");
        assert_eq!(conn.provenance(), ExecutionProvenance::SimulatedModel);
        let acct = conn.byte_accounting();
        assert_eq!(acct.queued_bytes, 21);
        assert_eq!(acct.accepted_bytes, 0);
        assert_eq!(acct.written_bytes, 0);
        assert_eq!(acct.acknowledged_bytes, 0);
        assert_eq!(acct.verified_bytes, 0);

        let mut wt_model = WebTransportAdapter::new(WebTransportConfig::default());
        assert_eq!(wt_model.provenance(), ExecutionProvenance::SimulatedModel);
        let wt_neg = wt_model
            .negotiate(TraceId::from_parts(116, 3))
            .await
            .expect("wt model negotiate");
        // The manager takes both for models too, whatever a caller does with them.
        let mut models = AdapterManager::new(AdapterConfig::default());
        for negotiation in [neg, wt_neg] {
            let session = models
                .start_session(negotiation, obj.clone())
                .await
                .expect("model session");
            assert_eq!(
                models.session_provenance(&session),
                Some(ExecutionProvenance::SimulatedModel)
            );
        }
        let sid = wt_model
            .start_session(obj.clone(), "https://model.example.test/atp")
            .await
            .expect("wt model session");
        let st = wt_model.create_stream(&sid, 1).await.expect("wt stream");
        wt_model
            .send_frame(&sid, st, b"wt-queued")
            .await
            .expect("wt queue");
        let wt_sess = wt_model.session(&sid).expect("wt session");
        assert_eq!(wt_sess.provenance(), ExecutionProvenance::SimulatedModel);
        let wt_acct = wt_sess.byte_accounting();
        assert_eq!(wt_acct.queued_bytes, 9);
        assert_eq!(wt_acct.written_bytes, 0);
        assert_eq!(wt_acct.verified_bytes, 0);

        let mut mq_model = MasqueAdapter::new(MasqueConfig::default());
        assert_eq!(mq_model.provenance(), ExecutionProvenance::SimulatedModel);
        let cx = Cx::for_testing();
        let tid = mq_model
            .establish_tunnel(
                &cx,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 443),
            )
            .await
            .expect("masque model tunnel");
        mq_model
            .send_datagram(&cx, &tid, b"masque-queued")
            .await
            .expect("masque queue");
        let tun = mq_model.tunnel(&tid).expect("masque tunnel");
        assert_eq!(tun.provenance(), ExecutionProvenance::SimulatedModel);
        let mq_acct = tun.byte_accounting();
        assert_eq!(mq_acct.queued_bytes, 13);
        assert_eq!(mq_acct.written_bytes, 0);
        assert_eq!(mq_acct.verified_bytes, 0);

        // AdapterManager rejects simulated or unavailable observations for live selection.
        let mut manager = AdapterManager::new(AdapterConfig::default());
        let simulated_obs = ObservedProviderCapabilities {
            adapter_type: AdapterType::TcpTlsFallback,
            provenance: ExecutionProvenance::SimulatedModel,
            availability: RouteAvailability::Available,
            provider_name: "in-memory-model".to_string(),
            local_endpoint: None,
            remote_endpoint: None,
            negotiated_protocol: None,
            negotiated_cipher_suite: None,
            negotiated_alpn: None,
            peer_cert_sha256: None,
            supports_streams: true,
            supports_datagrams: false,
            observed_max_frame_bytes: Some(1024),
            diagnostics: vec![],
        };
        let unavailable_obs = ObservedProviderCapabilities {
            adapter_type: AdapterType::WebTransport,
            provenance: ExecutionProvenance::LiveProvider,
            availability: RouteAvailability::Unavailable {
                reason: "no live browser provider reachable".to_string(),
            },
            provider_name: "asupersync-h3-webtransport".to_string(),
            local_endpoint: None,
            remote_endpoint: None,
            negotiated_protocol: None,
            negotiated_cipher_suite: None,
            negotiated_alpn: None,
            peer_cert_sha256: None,
            supports_streams: false,
            supports_datagrams: false,
            observed_max_frame_bytes: None,
            diagnostics: vec![],
        };
        assert!(!manager
            .evaluate_live_route_eligibility(&simulated_obs, &[RequiredFeature::ObjectVerification])
            .eligible);
        assert!(!manager
            .evaluate_live_route_eligibility(
                &unavailable_obs,
                &[RequiredFeature::ObjectVerification]
            )
            .eligible);
        assert!(manager
            .negotiate_from_observed_providers(
                &[simulated_obs, unavailable_obs],
                &[RequiredFeature::ObjectVerification],
                TraceId::from_parts(116, 4),
            )
            .is_err());

        // Compiled capability probe reports live providers honestly.
        let probed_tls = AdapterRouteProbe::probe_compiled_capabilities(AdapterType::TcpTlsFallback);
        assert_eq!(probed_tls.provenance, ExecutionProvenance::LiveProvider);
        assert!(probed_tls.availability.is_available());
    });
}

#[test]
fn acceptance_3_backpressure_path_drop_cancel_bounded_memory_drain_and_overhead_comparison() {
    let payload = synthetic_payload(0x63, 16 * 1024);
    let tight_budget = LiveAdapterBudget {
        max_queued_bytes: 2048,
        max_chunk_bytes: 512,
        max_inflight_frames: 4,
        io_timeout: Duration::from_secs(3),
        max_records_per_epoch: 2048,
    };

    // ------------------------------------------------------------------------
    // 1. Backpressure + Cancellation while data is queued (Live TCP/TLS)
    // ------------------------------------------------------------------------
    let bp_gate = BackpressureGate::new();
    let bp_sec = make_security(20, "audit116-bp-cancel-tls");
    let bp_server = ControlledTlsServer::start(ControlledTlsServerConfig {
        cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
        private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
        alpn_protocols: vec![b"atp/1".to_vec()],
        security: bp_sec.clone(),
        budget: tight_budget.clone(),
        pause_after_chunks: Some(2),
        backpressure_gate: Some(Arc::clone(&bp_gate)),
        drop_after_chunks: None,
        split_replies: None,
    })
    .expect("start backpressure TLS server");
    let bp_addr = bp_server.local_addr();
    let gate = Arc::clone(&bp_gate);
    let bp_cfg = tls_config(tight_budget.clone());
    let bp_payload = payload.clone();
    // The server stays paused, so the cancellation meets an unacknowledged chunk and a full
    // bounded queue.
    let (bp_client, bp_result) = run_live_h3(move |cx| async move {
        let transfer = move |cx: Cx| async move {
            let mut client = LiveTcpTlsClient::new();
            let result = client
                .transfer(&cx, bp_addr, &bp_cfg, &bp_sec, &bp_payload)
                .await;
            (client, result)
        };
        cancel_once_paused(&cx, &gate, transfer).await.0
    });
    let bp_err = bp_result.expect_err("cancelled transfer under backpressure must fail closed");
    bp_gate.release();
    let bp_snap = bp_server.shutdown();

    let LiveAdapterError::Cancelled { partial } = bp_err else {
        panic!("expected LiveAdapterError::Cancelled, got {bp_err:?}");
    };
    assert_eq!(partial.provenance, ExecutionProvenance::LiveProvider);
    assert!(!partial.committed);
    assert!(partial.provider_drained);
    assert_eq!(partial.queued_bytes_after_drain, 0);
    assert!(
        partial.peak_queued_bytes > 0
            && partial.peak_queued_bytes <= tight_budget.max_queued_bytes as u64,
        "queued memory must stay strictly bounded: peak={} > cap={}",
        partial.peak_queued_bytes,
        tight_budget.max_queued_bytes
    );
    assert_eq!(partial.accounting.queued_bytes, 0);
    assert_eq!(partial.accounting.verified_bytes, 0);
    assert!(partial.accounting.written_bytes > partial.accounting.acknowledged_bytes);
    assert!(partial.accounting.acknowledged_bytes < payload.len() as u64);
    assert_eq!(bp_client.ledger().active_live_sessions, 0);
    assert_eq!(bp_client.ledger().receipts_issued, 0);
    assert!(bp_client.ledger().throughput_samples_bps.is_empty());
    assert_eq!(bp_snap.active_workers, 0);
    assert!(bp_snap.committed_sha256.is_none());

    // ------------------------------------------------------------------------
    // 2. Mid-transfer Path Drop reconciliation (Live TCP/TLS + Live MASQUE)
    // ------------------------------------------------------------------------
    let drop_sec = make_security(21, "audit116-drop-tls");
    let drop_server = ControlledTlsServer::start(ControlledTlsServerConfig {
        cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
        private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
        alpn_protocols: vec![b"atp/1".to_vec()],
        security: drop_sec.clone(),
        budget: tight_budget.clone(),
        pause_after_chunks: None,
        backpressure_gate: None,
        drop_after_chunks: Some(4),
        split_replies: None,
    })
    .expect("start drop TLS server");
    let (drop_client, result) = transfer_tls(
        LiveTcpTlsClient::new(),
        drop_server.local_addr(),
        &tls_config(tight_budget.clone()),
        &drop_sec,
        &payload,
    );
    let drop_err = result.expect_err("mid-transfer TLS path drop must fail closed");
    let drop_snap = drop_server.shutdown();

    let LiveAdapterError::PathDropped { partial: drop_p } = drop_err else {
        panic!("expected LiveAdapterError::PathDropped, got {drop_err:?}");
    };
    assert!(!drop_p.committed);
    assert!(drop_p.provider_drained);
    assert_eq!(drop_p.queued_bytes_after_drain, 0);
    assert_eq!(drop_p.accounting.verified_bytes, 0);
    assert_eq!(drop_p.accounting.acknowledged_bytes, 3 * 512);
    assert_eq!(drop_p.accounting.written_bytes, 4 * 512);
    assert_eq!(drop_client.ledger().active_live_sessions, 0);
    assert_eq!(drop_client.ledger().receipts_issued, 0);
    assert!(drop_client.ledger().throughput_samples_bps.is_empty());
    assert_eq!(drop_snap.active_workers, 0);
    assert!(drop_snap.committed_sha256.is_none());

    // Mid-transfer CONNECT-UDP proxy path drop with tight timeout
    let drop_mq_budget = LiveAdapterBudget {
        max_queued_bytes: 2048,
        max_chunk_bytes: 512,
        max_inflight_frames: 4,
        io_timeout: Duration::from_millis(600),
        max_records_per_epoch: 2048,
    };
    let drop_mq_sec = make_security(22, "audit116-drop-masque");
    let drop_target = ControlledMasqueTarget::start(drop_mq_sec.clone(), drop_mq_budget.clone())
        .expect("start MASQUE target for drop");
    let drop_target_addr = drop_target.local_addr();
    let drop_mq_budget_h3 = drop_mq_budget.clone();
    let drop_mq_sec_h3 = drop_mq_sec.clone();
    let drop_mq_payload = payload.clone();
    let (mq_drop_err, mq_drop_ledger) = run_live_h3(move |cx| async move {
        let proxy = ControlledConnectUdpProxy::bind(
            &cx,
            ControlledConnectUdpProxyConfig {
                cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
                private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
                required_authorization: Some("Bearer drop-token".to_string()),
                allowed_target: Some(drop_target_addr),
                budget: drop_mq_budget_h3.clone(),
                pause_after_capsules: None,
                backpressure_gate: None,
                // Forward manifest (1) + 3 chunks (2,3,4), drop on 4th chunk (capsule 5)
                drop_after_capsules: Some(5),
            },
        )
        .await
        .expect("bind drop proxy");
        let proxy_addr = proxy.local_addr();
        let proxy_dcid = proxy.initial_dcid();
        let stop = LiveServerStop::new();
        let stop_c = Arc::clone(&stop);
        let mut mq_client = LiveMasqueConnectUdpClient::new();
        let mq_cfg = LiveMasqueConnectUdpConfig {
            root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
            proxy_server_name: "localhost".to_string(),
            proxy_authority: "localhost:443".to_string(),
            authorization: Some("Bearer drop-token".to_string()),
            target_addr: drop_target_addr,
            budget: drop_mq_budget_h3.clone(),
        };
        let (res, _proxy_res) = zip(
            async {
                let r = mq_client
                    .transfer(
                        &cx,
                        proxy_addr,
                        proxy_dcid,
                        &mq_cfg,
                        &drop_mq_sec_h3,
                        &drop_mq_payload,
                    )
                    .await;
                stop_c.stop();
                r
            },
            proxy.serve_one(&cx, stop),
        )
        .await;
        (res.expect_err("dropped proxy must fail"), mq_client.ledger().clone())
    });
    let drop_target_snap = drop_target.shutdown();
    let LiveAdapterError::PathDropped { partial: mq_p } = mq_drop_err else {
        panic!("expected MASQUE PathDropped, got {mq_drop_err:?}");
    };
    assert!(!mq_p.committed);
    assert!(mq_p.provider_drained);
    assert_eq!(mq_p.queued_bytes_after_drain, 0);
    assert!(mq_p.peak_queued_bytes <= drop_mq_budget.max_queued_bytes as u64);
    assert_eq!(mq_p.accounting.verified_bytes, 0);
    assert_eq!(mq_p.accounting.acknowledged_bytes, 3 * 512);
    assert_eq!(mq_drop_ledger.active_live_sessions, 0);
    assert_eq!(mq_drop_ledger.receipts_issued, 0);
    assert!(mq_drop_ledger.throughput_samples_bps.is_empty());
    assert_eq!(drop_target_snap.active_workers, 0);
    assert!(drop_target_snap.committed_sha256.is_none());

    // ------------------------------------------------------------------------
    // 3. Compare actual per-route measured wire overhead separately from model estimates
    // ------------------------------------------------------------------------
    let compare_payload = synthetic_payload(0x74, 8 * 1024);
    let compare_budget = default_budget();

    // TCP/TLS measured overhead
    let sec_tls = make_security(30, "overhead-tls");
    let srv_tls = ControlledTlsServer::start(ControlledTlsServerConfig {
        cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
        private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
        alpn_protocols: vec![b"atp/1".to_vec()],
        security: sec_tls.clone(),
        budget: compare_budget.clone(),
        pause_after_chunks: None,
        backpressure_gate: None,
        drop_after_chunks: None,
        split_replies: None,
    })
    .expect("start tls overhead server");
    let (_, rec_tls) = transfer_tls(
        LiveTcpTlsClient::new(),
        srv_tls.local_addr(),
        &tls_config(compare_budget.clone()),
        &sec_tls,
        &compare_payload,
    );
    let rec_tls = rec_tls.expect("tls overhead run");
    let _ = srv_tls.shutdown();

    // WebTransport measured overhead
    let sec_wt = make_security(31, "overhead-wt");
    let wt_cmp_budget = compare_budget.clone();
    let wt_cmp_payload = compare_payload.clone();
    let rec_wt = run_live_h3(move |cx| async move {
        let srv = ControlledWebTransportServer::bind(
            &cx,
            ControlledWebTransportConfig {
                cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
                private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
                allowed_origins: vec![],
                allowed_path: "/atp/wt".to_string(),
                enable_connect_protocol: true,
                security: sec_wt.clone(),
                budget: wt_cmp_budget.clone(),
                pause_after_chunks: None,
                backpressure_gate: None,
                drop_after_chunks: None,
            },
        )
        .await
        .expect("bind wt overhead");
        let addr = srv.local_addr();
        let dcid = srv.initial_dcid();
        let stop = LiveServerStop::new();
        let stop_c = Arc::clone(&stop);
        let mut cli = LiveWebTransportClient::new();
        let (res, _) = zip(
            async {
                let r = cli
                    .transfer(
                        &cx,
                        addr,
                        dcid,
                        &LiveWebTransportConfig {
                            root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
                            server_name: "localhost".to_string(),
                            authority: "localhost:443".to_string(),
                            path: "/atp/wt".to_string(),
                            origin: "https://app.example.test".to_string(),
                            budget: wt_cmp_budget.clone(),
                        },
                        &sec_wt,
                        &wt_cmp_payload,
                    )
                    .await;
                stop_c.stop();
                r
            },
            srv.serve_one(&cx, stop),
        )
        .await;
        res.expect("wt overhead run")
    });

    // MASQUE CONNECT-UDP measured overhead
    let sec_mq = make_security(32, "overhead-mq");
    let tgt_mq = ControlledMasqueTarget::start(sec_mq.clone(), compare_budget.clone())
        .expect("start mq overhead target");
    let tgt_addr = tgt_mq.local_addr();
    let mq_cmp_budget = compare_budget.clone();
    let mq_cmp_payload = compare_payload.clone();
    let rec_mq = run_live_h3(move |cx| async move {
        let proxy = ControlledConnectUdpProxy::bind(
            &cx,
            ControlledConnectUdpProxyConfig {
                cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
                private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
                required_authorization: None,
                allowed_target: Some(tgt_addr),
                budget: mq_cmp_budget.clone(),
                pause_after_capsules: None,
                backpressure_gate: None,
                drop_after_capsules: None,
            },
        )
        .await
        .expect("bind mq overhead proxy");
        let addr = proxy.local_addr();
        let dcid = proxy.initial_dcid();
        let stop = LiveServerStop::new();
        let stop_c = Arc::clone(&stop);
        let mut cli = LiveMasqueConnectUdpClient::new();
        let (res, _) = zip(
            async {
                let r = cli
                    .transfer(
                        &cx,
                        addr,
                        dcid,
                        &LiveMasqueConnectUdpConfig {
                            root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
                            proxy_server_name: "localhost".to_string(),
                            proxy_authority: "localhost:443".to_string(),
                            authorization: None,
                            target_addr: tgt_addr,
                            budget: mq_cmp_budget.clone(),
                        },
                        &sec_mq,
                        &mq_cmp_payload,
                    )
                    .await;
                stop_c.stop();
                r
            },
            proxy.serve_one(&cx, stop),
        )
        .await;
        res.expect("mq overhead run")
    });
    let _ = tgt_mq.shutdown();

    for (label, receipt, expected_model_ratio) in [
        (
            "tcp-tls-443",
            &rec_tls,
            TcpTlsAdapter::MODEL_ESTIMATED_OVERHEAD_RATIO,
        ),
        (
            "webtransport",
            &rec_wt,
            WebTransportAdapter::MODEL_ESTIMATED_OVERHEAD_RATIO,
        ),
        (
            "masque-connect-udp",
            &rec_mq,
            MasqueAdapter::MODEL_ESTIMATED_OVERHEAD_RATIO,
        ),
    ] {
        let cmp = &receipt.overhead_comparison;
        assert_eq!(cmp.provenance, ExecutionProvenance::LiveProvider);
        assert_eq!(cmp.payload_bytes, compare_payload.len() as u64);
        assert!(cmp.measured_wire_bytes > cmp.payload_bytes);
        assert_eq!(
            cmp.measured_overhead_bytes,
            cmp.measured_wire_bytes - cmp.payload_bytes
        );
        assert!(cmp.measured_overhead_ratio > 0.0);
        assert!(
            (cmp.model_estimated_overhead_ratio - expected_model_ratio).abs() < 1e-12,
            "{label}: model estimate must stay separate"
        );
        assert!(
            (cmp.overhead_delta_ratio
                - (cmp.measured_overhead_ratio - cmp.model_estimated_overhead_ratio))
                .abs()
                < 1e-12
        );
        eprintln!(
            "audit116 overhead [{label}]: payload={}B wire={}B measured_overhead={}B ({:.4}) vs model_est={:.4} delta={:+.4}",
            cmp.payload_bytes,
            cmp.measured_wire_bytes,
            cmp.measured_overhead_bytes,
            cmp.measured_overhead_ratio,
            cmp.model_estimated_overhead_ratio,
            cmp.overhead_delta_ratio
        );
    }
}

/// The transport parameters of the ClientHello waiting on `socket`, and the
/// Source Connection ID of the packets that carried it.
fn first_offer(socket: &UdpSocket, initial_dcid: &[u8]) -> (TransportParameters, ConnectionId) {
    let leaf = CertificateDer::from_pem_slice(LEAF_CERT_PEM.as_bytes()).expect("leaf certificate");
    let key = PrivateKeyDer::from_pem_slice(LEAF_KEY_PEM.as_bytes()).expect("leaf key");
    let tls = server_config(vec![leaf], key, vec![b"h3".to_vec()]).expect("server TLS");
    let mut server = QuicHandshakeDriver::server(tls, Vec::new()).expect("server driver");
    server
        .install_initial_keys(initial_dcid)
        .expect("Initial keys");
    let mut datagram = [0u8; 2048];
    while server.peer_transport_parameters().is_none() {
        let (length, _) = socket
            .recv_from(&mut datagram)
            .expect("the client's first flight");
        server
            .recv_handshake_packet(&datagram[..length])
            .expect("a client Initial");
    }
    let encoded = server.peer_transport_parameters().expect("offer");
    (
        TransportParameters::decode(encoded).expect("standard transport parameters"),
        server.peer_connection_id().expect("client connection ID"),
    )
}

/// asupersync-bi2462.276: a standard server closes the handshake of a client
/// whose parameters lack `initial_source_connection_id` (RFC 9000 section 7.3).
/// `ControlledWebTransportServer` and `ControlledConnectUdpProxy` accept such a
/// client, so this reads what both HTTP/3 clients put on the wire.
/// `tests/fixtures/audit104-quinn-h3-interop` runs them against quinn and h3.
#[test]
fn both_http3_clients_offer_their_source_connection_id() {
    let budget = LiveAdapterBudget {
        io_timeout: Duration::from_millis(300),
        ..default_budget()
    };
    let silent_peer = || {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("UDP bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        let address = socket.local_addr().expect("local address");
        (socket, address)
    };

    let (peer, address) = silent_peer();
    let wt_config = LiveWebTransportConfig {
        root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
        server_name: "localhost".to_string(),
        authority: "localhost:443".to_string(),
        path: "/atp/wt".to_string(),
        origin: "https://browser.example.test".to_string(),
        budget: budget.clone(),
    };
    run_live_h3(move |cx| async move {
        LiveWebTransportClient::new()
            .transfer(
                &cx,
                address,
                ConnectionId::new(b"atpwt001").expect("dcid"),
                &wt_config,
                &make_security(61, "offer-wt"),
                b"payload",
            )
            .await
            .expect_err("the peer never answers");
    });
    let (offer, source_cid) = first_offer(&peer, b"atpwt001");
    assert_eq!(offer.initial_source_connection_id(), Some(source_cid));

    let (peer, address) = silent_peer();
    let masque_config = LiveMasqueConnectUdpConfig {
        root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
        proxy_server_name: "localhost".to_string(),
        proxy_authority: "localhost:443".to_string(),
        authorization: None,
        target_addr: unused_udp_addr(),
        budget,
    };
    run_live_h3(move |cx| async move {
        LiveMasqueConnectUdpClient::new()
            .transfer(
                &cx,
                address,
                ConnectionId::new(b"atpmq001").expect("dcid"),
                &masque_config,
                &make_security(62, "offer-mq"),
                b"payload",
            )
            .await
            .expect_err("the proxy never answers");
    });
    let (offer, source_cid) = first_offer(&peer, b"atpmq001");
    assert_eq!(offer.initial_source_connection_id(), Some(source_cid));
}

fn tls_peer(
    security: &LiveSessionSecurity,
    budget: &LiveAdapterBudget,
    gate: Option<Arc<BackpressureGate>>,
    split_replies: Option<Duration>,
) -> ControlledTlsServer {
    ControlledTlsServer::start(ControlledTlsServerConfig {
        cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
        private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
        alpn_protocols: vec![b"atp/1".to_vec()],
        security: security.clone(),
        budget: budget.clone(),
        pause_after_chunks: gate.is_some().then_some(2),
        backpressure_gate: gate,
        drop_after_chunks: None,
        split_replies,
    })
    .expect("start the TLS peer")
}

/// Threads and open descriptors of this process, where the system lists them.
fn own_threads_and_descriptors() -> Option<(usize, usize)> {
    let threads = std::fs::read_dir("/proc/self/task").ok()?.count();
    let descriptors = std::fs::read_dir("/proc/self/fd").ok()?.count();
    Some((threads, descriptors))
}

/// One row of the suite `atp-files` (asupersync-bi2462.294.9) for a step that has passed.
fn suite_row(step: &str, observed: &Value, started: Instant) {
    let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    let row = json!({
        "schema_version": 1, "bead_id": "asupersync-bi2462.189",
        "scenario_id": "E2E-ATPFILE-13", "step": step, "commit": commit,
        "transport": "tcp-tls", "peer": "ControlledTlsServer (rustls)",
        "observed": observed, "duration_ms": started.elapsed().as_secs_f64() * 1000.0,
    });
    println!("E2E_ROW {row}");
}

/// asupersync-bi2462.189: the TCP/TLS client waited on std sockets. That stopped every other task
/// of its worker, and cancelling the region did not reach it.
///
/// This is E2E-ATPFILE-13 without its step "same parameters twice" (asupersync-bi2462.193). The
/// test repeats itself in a process of its own, because the threads and sockets of the tests
/// beside it would count here.
#[test]
fn a_waiting_tls_transfer_leaves_the_worker_free_and_ends_with_its_region() {
    const NAME: &str = "a_waiting_tls_transfer_leaves_the_worker_free_and_ends_with_its_region";
    const ALONE: &str = "AUDIT116_ALONE";
    if std::env::var_os(ALONE).is_none() {
        let run = Command::new(std::env::current_exe().expect("the path of this test"))
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(ALONE, "1")
            .output()
            .expect("start this test on its own");
        let report = [run.stdout, run.stderr].concat();
        let report = String::from_utf8_lossy(&report);
        for line in report.lines() {
            if line.starts_with("E2E_ROW ") {
                println!("{line}");
            } else {
                eprintln!("  alone | {line}");
            }
        }
        assert!(
            run.status.success() && report.contains("1 passed"),
            "the run on its own failed: {}",
            run.status
        );
        return;
    }

    let payload = synthetic_payload(0x28, 16 * 1024);
    let security = make_security(40, "one-worker");
    // Far longer than every bound below, so that no timeout can pass for the cancellation.
    let budget = LiveAdapterBudget {
        io_timeout: Duration::from_secs(10),
        ..default_budget()
    };
    let peer_budget = LiveAdapterBudget {
        io_timeout: Duration::from_secs(60),
        ..budget.clone()
    };

    // One whole transfer first: what the process keeps for good exists afterwards.
    let started = Instant::now();
    let peer = tls_peer(&security, &peer_budget, None, None);
    let config = tls_config(budget);
    let (_, sent) = transfer_tls(
        LiveTcpTlsClient::new(),
        peer.local_addr(),
        &config,
        &security,
        &payload,
    );
    let sent = sent.expect("a transfer to a peer that reads");
    let seen = peer.shutdown();
    assert_eq!(seen.committed_sha256, Some(sha256_bytes(&payload)));
    suite_row(
        "a reading peer gets the file",
        &json!({
            "provenance": format!("{:?}", sent.provenance), "bytes_file": payload.len(),
            "bytes_wire": sent.peer_observed_wire_bytes, "outcome": "receipt verified",
        }),
        started,
    );
    let before = own_threads_and_descriptors();

    let started = Instant::now();
    let gate = BackpressureGate::new();
    let peer = tls_peer(&security, &peer_budget, Some(Arc::clone(&gate)), None);
    let address = peer.local_addr();
    let paused = Arc::clone(&gate);
    let (result, took, longest_gap) = run_live_h3(move |cx| async move {
        let done = Arc::new(AtomicBool::new(false));
        let ended = Arc::clone(&done);
        let mut other = cx
            .spawn(move |cx| async move {
                let (mut last, mut longest) = (Instant::now(), Duration::ZERO);
                while !ended.load(Ordering::SeqCst) {
                    sleep(cx.now(), Duration::from_millis(5)).await;
                    longest = longest.max(last.elapsed());
                    last = Instant::now();
                }
                longest
            })
            .expect("spawn the other task");
        let transfer = move |cx: Cx| async move {
            LiveTcpTlsClient::new()
                .transfer(&cx, address, &config, &security, &payload)
                .await
        };
        let (result, took) = cancel_once_paused(&cx, &paused, transfer).await;
        done.store(true, Ordering::SeqCst);
        let longest = other.join(&cx).await.expect("the other task ends");
        (result, took, longest)
    });

    // The peer still holds its answer back. When it goes on, it must find the connection closed.
    let still_served = peer.snapshot().active_workers;
    gate.release();
    let settle = Instant::now();
    while peer.snapshot().active_workers > 0 && settle.elapsed() < Duration::from_secs(5) {
        thread::sleep(Duration::from_millis(5));
    }
    let served_after_release = peer.snapshot().active_workers;
    let seen = peer.shutdown();
    let fits = |after: Option<(usize, usize)>| match (before, after) {
        (Some(before), Some(after)) => after.0 <= before.0 && after.1 <= before.1,
        _ => true,
    };
    let settle = Instant::now();
    let mut after = own_threads_and_descriptors();
    while !fits(after) && settle.elapsed() < Duration::from_secs(5) {
        thread::sleep(Duration::from_millis(20));
        after = own_threads_and_descriptors();
    }
    eprintln!(
        "audit116 one worker: route=tcp-tls peer=ControlledTlsServer/rustls peer_saw={}B \
         longest_gap_of_the_other_task={longest_gap:?} ended={took:?} after the cancellation, \
         threads and descriptors {before:?} -> {after:?}, outcome={result:?}",
        seen.observed_wire_bytes_in
    );

    assert!(
        longest_gap < Duration::from_secs(3),
        "the other task stood still for {longest_gap:?} while the transfer waited"
    );
    let Err(LiveAdapterError::Cancelled { partial }) = result else {
        panic!("expected LiveAdapterError::Cancelled, got {result:?}");
    };
    assert_eq!(partial.provenance, ExecutionProvenance::LiveProvider);
    assert!(partial.accounting.written_bytes > partial.accounting.acknowledged_bytes);
    assert!(
        took < Duration::from_secs(1),
        "the transfer ended {took:?} after the cancellation"
    );
    assert_eq!(still_served, 1, "the peer waits at its gate");
    assert_eq!(
        served_after_release, 0,
        "the client's connection is still open"
    );
    assert!(seen.committed_sha256.is_none());
    assert!(
        !seen.orderly_end,
        "a cancelled transfer is no finished session"
    );
    assert!(
        fits(after),
        "threads and descriptors grew from {before:?} to {after:?}"
    );
    suite_row(
        "the peer stops reading, then the region is cancelled",
        &json!({
            "provenance": format!("{:?}", partial.provenance),
            "bytes_acknowledged": partial.accounting.acknowledged_bytes,
            "bytes_wire": seen.observed_wire_bytes_in, "outcome": "Cancelled",
            "longest_gap_of_the_other_task_ms": longest_gap.as_secs_f64() * 1000.0,
            "ended_after_ms": took.as_secs_f64() * 1000.0,
            "threads_and_descriptors_before": before, "threads_and_descriptors_after": after,
        }),
        started,
    );
}

/// asupersync-bi2462.189: the client read in slices of 30 ms and forgot what a slice had read when
/// the rest of the answer came later.
#[test]
fn an_answer_in_two_tls_records_is_read_whole() {
    let payload = synthetic_payload(0x29, 3 * 1024);
    let security = make_security(41, "split-answers");
    let budget = default_budget();
    let pause = Some(Duration::from_millis(100));
    let peer = tls_peer(&security, &budget, None, pause);
    let (_, result) = transfer_tls(
        LiveTcpTlsClient::new(),
        peer.local_addr(),
        &tls_config(budget),
        &security,
        &payload,
    );
    let seen = peer.shutdown();
    let receipt = result.expect("a slow answer is still an answer");
    assert_eq!(receipt.accounting.verified_bytes, payload.len() as u64);
    assert_eq!(seen.committed_sha256, Some(sha256_bytes(&payload)));
}

/// One WebTransport transfer between a client and a peer on the same worker. With a gate the
/// region of the client is cancelled while the peer holds its third answer back.
fn transfer_webtransport(
    security: LiveSessionSecurity,
    budget: LiveAdapterBudget,
    payload: Vec<u8>,
    gate: Option<Arc<BackpressureGate>>,
) -> (
    LiveWebTransportClient,
    Result<LiveTransferReceipt, LiveAdapterError>,
    Duration,
    PeerObservationSnapshot,
) {
    run_live_h3(move |cx| async move {
        let server = ControlledWebTransportServer::bind(
            &cx,
            ControlledWebTransportConfig {
                cert_chain_pem: LEAF_CERT_PEM.as_bytes().to_vec(),
                private_key_pem: LEAF_KEY_PEM.as_bytes().to_vec(),
                allowed_origins: vec!["https://browser.example.test".to_string()],
                allowed_path: "/atp/wt".to_string(),
                enable_connect_protocol: true,
                security: security.clone(),
                budget: budget.clone(),
                pause_after_chunks: gate.is_some().then_some(2),
                backpressure_gate: gate.clone(),
                drop_after_chunks: None,
            },
        )
        .await
        .expect("bind the WebTransport peer");
        let config = LiveWebTransportConfig {
            root_ca_pem: CA_CERT_PEM.as_bytes().to_vec(),
            server_name: "localhost".to_string(),
            authority: "localhost:443".to_string(),
            path: "/atp/wt".to_string(),
            origin: "https://browser.example.test".to_string(),
            budget,
        };
        let (address, dcid) = (server.local_addr(), server.initial_dcid());
        let transfer = move |cx: Cx| async move {
            let mut client = LiveWebTransportClient::new();
            let result = client
                .transfer(&cx, address, dcid, &config, &security, &payload)
                .await;
            (client, result)
        };
        let stop = LiveServerStop::new();
        let client_side = async {
            let ended = match &gate {
                Some(gate) => cancel_once_paused(&cx, gate, transfer).await,
                None => (transfer(cx.clone()).await, Duration::ZERO),
            };
            stop.stop();
            ended
        };
        let (((client, result), took), seen) =
            zip(client_side, server.serve_one(&cx, Arc::clone(&stop))).await;
        (client, result, took, seen.expect("the peer ends"))
    })
}

/// asupersync-bi2462.189: a cancelled region used to look like a lost path here.
#[test]
fn a_cancelled_region_ends_a_waiting_webtransport_transfer() {
    let budget = LiveAdapterBudget {
        io_timeout: Duration::from_secs(10),
        ..default_budget()
    };
    let (client, result, took, seen) = transfer_webtransport(
        make_security(42, "cancelled-webtransport"),
        budget,
        synthetic_payload(0x2A, 16 * 1024),
        Some(BackpressureGate::new()),
    );
    let Err(LiveAdapterError::Cancelled { partial }) = result else {
        panic!("expected LiveAdapterError::Cancelled, got {result:?}");
    };
    assert!(partial.accounting.written_bytes > partial.accounting.acknowledged_bytes);
    assert!(
        took < Duration::from_secs(1),
        "the transfer ended {took:?} after the cancellation"
    );
    assert_eq!(client.ledger().negotiated_connections, 1);
    assert_eq!(client.ledger().active_live_sessions, 0);
    assert_eq!(client.ledger().receipts_issued, 0);
    assert!(seen.committed_sha256.is_none());
}

/// asupersync-bi2462.189: the size limit of an ordinary HTTP/3 request body, 16 MiB, also ended
/// every longer transfer.
#[test]
fn a_webtransport_transfer_may_exceed_the_limit_of_a_request_body() {
    let payload = synthetic_payload(0x2B, 16 * 1024 * 1024 + 1);
    let expected = sha256_bytes(&payload);
    let budget = LiveAdapterBudget {
        max_queued_bytes: 256 * 1024,
        max_chunk_bytes: 128 * 1024,
        max_inflight_frames: 2,
        // The peer serves for two such spans.
        io_timeout: Duration::from_secs(120),
        max_records_per_epoch: 4096,
    };
    let security = make_security(43, "large-webtransport");
    let (_, result, _, seen) = transfer_webtransport(security, budget, payload, None);
    let receipt = result.expect("a payload above 16 MiB arrives");
    assert_eq!(receipt.payload_sha256, expected);
    assert_eq!(seen.committed_sha256, Some(expected));
}

/// RFC 9297 section 3.2: a receiver drops capsules of a type that it does not know. A packet
/// behind such a capsule used to stay in the buffer until more bytes came. RFC 9298 section 5: it
/// also drops datagrams with an unknown context ID, which used to end the session.
#[test]
fn an_unknown_capsule_does_not_hide_the_packet_behind_it() {
    let mut buffer = vec![0x17, 0x03, 1, 2, 3];
    buffer.extend(encode_connect_udp_capsule(b"first"));
    buffer.extend([0x17, 0x00]);
    buffer.extend([0x00, 0x03, 0x05, 8, 9]);
    buffer.extend(encode_connect_udp_capsule(b"second"));
    buffer.extend([0x17, 0x05, 1, 2]);
    let mut next = || try_pop_connect_udp_capsule(&mut buffer).expect("well-formed capsules");
    assert_eq!(next().as_deref(), Some(&b"first"[..]));
    assert_eq!(next().as_deref(), Some(&b"second"[..]));
    assert_eq!(next(), None);
    assert_eq!(buffer, [0x17, 0x05, 1, 2], "an incomplete capsule stays");
}

/// asupersync-bi2462.189: a payload with more chunks than one key epoch may seal ran almost to its
/// end and then looked like a lost path.
#[test]
fn a_payload_beyond_the_records_of_one_session_is_refused_before_connecting() {
    let budget = LiveAdapterBudget {
        max_chunk_bytes: 64,
        max_records_per_epoch: 64,
        ..default_budget()
    };
    let security = make_security(44, "too-many-records");
    let peer = tls_peer(&security, &budget, None, None);
    let config = tls_config(budget);
    let transfer = |payload: Vec<u8>| {
        let client = LiveTcpTlsClient::new();
        transfer_tls(client, peer.local_addr(), &config, &security, &payload)
    };
    let (client, refused) = transfer(vec![7; 62 * 64 + 1]);
    let attempts = client.ledger().attempted_connections;
    let (_, largest) = transfer(vec![7; 62 * 64]);
    drop(peer);
    assert!(
        matches!(refused, Err(LiveAdapterError::BudgetExceeded { .. })),
        "got {refused:?}"
    );
    assert_eq!(attempts, 0);
    let receipt = largest.expect("62 chunks and two more answers fit into 64 records");
    assert_eq!(receipt.peer_verified_chunks, 62);
}
