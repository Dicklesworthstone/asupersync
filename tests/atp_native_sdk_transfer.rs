//! Public native SDK journeys over actual UDP sockets and native runtime tasks.
//!
//! These tests use the same public test CA as atp_quic_real_udp_transfer_e2e.rs.
//! No verifier bypass, synthetic session, or progress-only success is used.
//! Fixture directories are deliberately retained; tests do not delete files.

#![cfg(all(
    feature = "tls",
    feature = "test-internals",
    not(target_arch = "wasm32")
))]
// An integration test is its own crate and does not inherit `src/lib.rs`'s
// `recursion_limit`. Proving `Send` for its async chains exceeds rustc's default
// depth, which the future-incompatible `recursion_depth_exceeding_limit` lint
// (rust-lang #159228) will turn into a hard error.
#![recursion_limit = "256"]

use asupersync::Cx;
use asupersync::net::atp::protocol::{AtpError, AtpOutcome, PeerId, TransportError};
use asupersync::net::atp::sdk::{
    ActiveTransfer, AtpSdk, NativeReceiveOutcome, NativeReceiveOutcomeTask, NativeReceiveTask,
    NativeSendOperation, NativeSendProgress, NativeTransferClient, NativeTransferError,
    SessionConfig, TransferId, TransferOptions, TransferPhase, TransferProgress,
};
use asupersync::net::atp::transport_common::{FilterRule, FilterSet};
use asupersync::net::atp::transport_quic::native_link::{QuicClientTls, QuicServerTls};
use asupersync::net::atp::transport_quic::{
    QuicConfig, QuicReceiveOptions, QuicTransportError, ReceiveReport, SendReport,
};
use asupersync::net::quic_native::handshake_driver::{ATP_QUIC_ALPN, client_config, server_config};
use asupersync::runtime::{JoinError, RuntimeBuilder};
use asupersync::types::CancelReason;
use futures_lite::future::{poll_once, zip};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use std::future::Future;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
#[cfg(feature = "zstd")]
use {
    asupersync::net::atp::sdk::native::NativeUploadOptions,
    asupersync::net::atp::transport_common::CompressionMode,
    asupersync::net::atp::transport_quic::QuicSendOptions,
};

// Public fixture key, not a production credential. The CA/leaf chain is shared
// with the existing native handshake and transfer suites; leaf SAN is localhost
// and 127.0.0.1, with serverAuth EKU. Its validity ends in 2126.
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

fn certificate(pem: &str) -> CertificateDer<'static> {
    CertificateDer::pem_reader_iter(&mut std::io::BufReader::new(pem.as_bytes()))
        .next()
        .expect("fixture contains a certificate")
        .expect("fixture certificate parses")
}

fn transport_config(timeout: Duration) -> QuicConfig {
    QuicConfig {
        chunk_size: 4096,
        enable_delta: false,
        idle_timeout: timeout,
        handshake_timeout: timeout,
        accept_timeout: timeout,
        ..QuicConfig::default().use_transport_authenticated_symbols()
    }
}

fn sender_config(name: &'static str, timeout: Duration) -> QuicConfig {
    let mut config = transport_config(timeout);
    config.client_tls = Some(QuicClientTls {
        server_name: ServerName::try_from(name).unwrap(),
        config: client_config(vec![certificate(CA_CERT_PEM)], vec![ATP_QUIC_ALPN.to_vec()])
            .expect("real WebPKI client configuration"),
    });
    config
}

fn receiver_config(timeout: Duration) -> QuicConfig {
    let key = PrivateKeyDer::pem_reader_iter(&mut std::io::BufReader::new(LEAF_KEY_PEM.as_bytes()))
        .next()
        .expect("fixture contains a key")
        .expect("fixture key parses");
    let mut config = transport_config(timeout);
    config.server_tls = Some(QuicServerTls {
        config: server_config(
            vec![certificate(LEAF_CERT_PEM)],
            key,
            vec![ATP_QUIC_ALPN.to_vec()],
        )
        .expect("real TLS server configuration"),
    });
    config
}

fn native_client(label: &str, config: QuicConfig, capacity: u32) -> NativeTransferClient {
    AtpSdk::new_in_process(SessionConfig {
        local_peer: PeerId::from_label(label),
        max_concurrent_transfers: capacity,
        ..SessionConfig::default()
    })
    .native_transfers(config)
    .expect("explicit native client configuration")
}

fn fixture(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "asupersync-native-sdk-{label}-{}-{stamp}-{sequence}",
        std::process::id()
    ));
    std::fs::create_dir(&path).expect("create a fresh, retained fixture directory");
    path
}

fn run_native<T: Send + 'static>(
    workers: usize,
    future: impl Future<Output = T> + Send + 'static,
) -> T {
    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .with_sharded_state(true)
    }
    .build()
    .expect("native runtime must build");
    let future: Pin<Box<dyn Future<Output = T> + Send>> = Box::pin(future);
    let result = runtime.block_on(runtime.handle().spawn(future));
    let start = Instant::now();
    // A current-thread block_on registers its own root task. Check outside
    // that task, then drive another turn if previously spawned work remains.
    while !runtime.is_quiescent() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "native children did not drain"
        );
        runtime.block_on(asupersync::runtime::yield_now());
    }
    assert!(
        runtime
            .task_inspector(Default::default())
            .list_tasks()
            .is_empty()
    );
    assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
    assert!(runtime.shutdown_timeout(Duration::from_secs(5)));
    result
}

/// Retain one snapshot while checking every observation. Observing progress
/// must neither require an unbounded event queue nor consume a task's receipt.
#[derive(Debug, Default)]
struct ObservedProgress {
    latest: Option<NativeSendProgress>,
    saw_partial: bool,
}

impl ObservedProgress {
    fn record(&mut self, progress: NativeSendProgress) {
        assert!(progress.raw_bytes_queued <= progress.total_raw_bytes);
        if let Some(previous) = self.latest {
            assert_eq!(progress.total_raw_bytes, previous.total_raw_bytes);
            assert!(progress.raw_bytes_queued > previous.raw_bytes_queued);
        } else {
            assert_eq!(
                progress.raw_bytes_queued, 0,
                "first snapshot must start at zero"
            );
        }
        self.saw_partial |=
            progress.raw_bytes_queued > 0 && progress.raw_bytes_queued < progress.total_raw_bytes;
        self.latest = Some(progress);
    }

    fn assert_streamed(&self, raw_bytes: u64) {
        let latest = self.latest.expect("native stream must publish progress");
        assert_eq!(latest.raw_bytes_queued, raw_bytes);
        assert_eq!(latest.total_raw_bytes, raw_bytes);
        assert!(
            self.saw_partial,
            "the native stream skipped intermediate progress"
        );
    }
}

async fn transfer(
    source: PathBuf,
    destination: PathBuf,
    scoped_workers: bool,
) -> (SendReport, ReceiveReport) {
    let cx = Cx::current().expect("native root context");
    let timeout = Duration::from_secs(20);
    let send_config = sender_config("localhost", timeout);
    let read_bound = u64::try_from(send_config.chunk_size).unwrap();
    let sender = native_client("native-sdk-sender", send_config, 1);
    let receiver_client = native_client("native-sdk-receiver", receiver_config(timeout), 1);
    let receiver = receiver_client
        .bind_receiver(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            destination,
            QuicReceiveOptions::default(),
        )
        .await
        .expect("bind actual receiver before advertising its address");
    let address = receiver.local_addr();
    assert_ne!(address.port(), 0);
    assert_eq!(receiver_client.active_transfers(), 1);
    let progress = Arc::new(Mutex::new(ObservedProgress::default()));
    let observed = Arc::clone(&progress);
    let observe = move |snapshot: NativeSendProgress| {
        let mut observed = observed.lock().unwrap();
        if let Some(previous) = observed.latest {
            assert!(
                snapshot
                    .raw_bytes_queued
                    .saturating_sub(previous.raw_bytes_queued)
                    <= read_bound,
                "source-stream progress exceeded the configured read bound: {previous:?} -> {snapshot:?}, bound {read_bound}",
            );
        }
        observed.record(snapshot);
    };
    let (sent, received) = if scoped_workers {
        let scope = cx.scope();
        let mut receive = receiver.spawn(&cx, &scope).expect("admit receiver child");
        let mut send = sender
            .spawn_send_path_with_progress(&cx, &scope, address, source, observe)
            .expect("admit sender child");
        let (sent, received) = zip(send.join(&cx), receive.join(&cx)).await;
        (
            sent.expect("sender must reach canonical join"),
            received.expect("receiver must reach canonical join"),
        )
    } else {
        zip(
            sender.send_path_with_progress(&cx, address, &source, observe),
            receiver.receive(&cx),
        )
        .await
    };
    // Both operations have terminated before asserting either result.
    assert_eq!(sender.active_transfers(), 0);
    assert_eq!(receiver_client.active_transfers(), 0);
    let sent = sent.expect("actual sender must receive verified commit proof");
    let received = received.expect("actual receiver must publish verified files");
    assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
    assert!(received.committed);
    assert_eq!(sent.transfer_id, received.transfer_id);
    assert_eq!(sent.receipt.bytes_received, received.bytes_received);
    assert_eq!(sent.receipt.files, received.files);
    if sent.bytes_sent > 0 && sent.symbols_sent == 0 {
        progress.lock().unwrap().assert_streamed(sent.bytes_sent);
    }
    (sent, received)
}

fn assert_content(report: &ReceiveReport, destination: &Path, relative: &str, bytes: &[u8]) {
    let path = report
        .committed_paths
        .iter()
        .find(|path| path.ends_with(relative))
        .expect("receipt must identify the expected committed path");
    assert!(
        path.starts_with(destination),
        "publication escaped the supplied destination"
    );
    assert_eq!(
        std::fs::read(path).unwrap(),
        bytes,
        "wrong committed bytes at {path:?}"
    );
}

#[test]
fn native_sdk_receive_outcomes_preserve_verified_reports_and_retire_admission() {
    for (workers, scoped) in [(1, false), (2, true)] {
        let root = fixture("receive-outcome").canonicalize().unwrap();
        let bytes = vec![0x5a; 128 * 1024 + 17];
        let expected_bytes = u64::try_from(bytes.len()).unwrap();
        let source = if scoped {
            let tree = root.join("project");
            std::fs::create_dir_all(tree.join("nested")).unwrap();
            std::fs::write(tree.join("payload.bin"), &bytes).unwrap();
            std::fs::write(tree.join("nested/empty.bin"), []).unwrap();
            tree
        } else {
            let file = root.join("payload.bin");
            std::fs::write(&file, &bytes).unwrap();
            file
        };
        let destination = root.join("received");
        let receive_root = destination.clone();
        let report = run_native(workers, async move {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let timeout = Duration::from_secs(20);
            let sender = native_client("outcome-sender", sender_config("localhost", timeout), 1);
            let receiver_client = native_client("outcome-receiver", receiver_config(timeout), 1);
            let receiver = receiver_client
                .bind_receiver(
                    &cx,
                    "127.0.0.1:0".parse().unwrap(),
                    &receive_root,
                    QuicReceiveOptions::default(),
                )
                .await
                .expect("bind admitted outcome receiver");
            let address = receiver.local_addr();
            assert_eq!(receiver_client.active_transfers(), 1);
            assert!(
                UdpSocket::bind(address).is_err(),
                "receiver owns its live socket"
            );
            assert!(matches!(
                receiver_client
                    .bind_receiver(
                        &cx,
                        "127.0.0.1:0".parse().unwrap(),
                        &receive_root,
                        QuicReceiveOptions::default(),
                    )
                    .await,
                Err(NativeTransferError::CapacityExceeded { limit: 1 }),
            ));
            let observed = Arc::new(AtomicU64::new(0));
            let observer = Arc::clone(&observed);
            let receiving_client = receiver_client.clone();
            let observe = move |progress: NativeSendProgress| {
                if progress.raw_bytes_queued < progress.total_raw_bytes {
                    // The sender has not queued all source bytes yet; a
                    // terminal receive is impossible at this witnessed state.
                    assert_eq!(receiving_client.active_transfers(), 1);
                    assert!(UdpSocket::bind(address).is_err());
                    observer.fetch_add(1, Ordering::Relaxed);
                }
            };
            let (sent, received) = if scoped {
                let mut receive: NativeReceiveOutcomeTask = receiver
                    .spawn_with_outcome(&cx, &scope)
                    .expect("scope owns outcome receive");
                let mut send = sender
                    .spawn_send_path_with_progress(&cx, &scope, address, source, observe)
                    .expect("scope owns real sender");
                let (sent, received) = zip(send.join(&cx), receive.join(&cx)).await;
                (
                    sent.expect("sender joined after retirement"),
                    received.expect("receive outcome crossed canonical join"),
                )
            } else {
                let mut receiving = Box::pin(receiver.receive_with_outcome(&cx));
                let monitored = std::future::poll_fn(|task| {
                    let state = receiving.as_mut().poll(task);
                    if state.is_pending() {
                        assert_eq!(
                            receiver_client.active_transfers(),
                            1,
                            "admission must survive every pending native receive stage",
                        );
                    } else {
                        assert_eq!(
                            receiver_client.active_transfers(),
                            0,
                            "completed receive retires admission before its future is dropped",
                        );
                    }
                    state
                });
                zip(
                    sender.send_path_with_progress(&cx, address, &source, observe),
                    monitored,
                )
                .await
            };
            assert_eq!(sender.active_transfers(), 0);
            assert_eq!(receiver_client.active_transfers(), 0);
            let rebound = UdpSocket::bind(address)
                .expect("terminal native receive releases its actual endpoint");
            drop(rebound);
            let sent = sent.expect("sender received real verified proof");
            let outcome: NativeReceiveOutcome = received.expect("verified local publication");
            assert!(
                outcome.receipt_error.is_none(),
                "clean receipt write: {outcome:?}"
            );
            assert!(
                outcome.cleanup_error.is_none(),
                "clean native drain: {outcome:?}"
            );
            assert!(outcome.report.committed);
            assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
            assert_eq!(outcome.report.transfer_id, sent.transfer_id);
            assert_eq!(outcome.report.bytes_received, expected_bytes);
            assert_eq!(outcome.report.files, if scoped { 2 } else { 1 });
            assert_eq!(sent.receipt.files, outcome.report.files);
            assert_eq!(sent.receipt.bytes_received, outcome.report.bytes_received);
            if !scoped {
                assert!(
                    observed.load(Ordering::Relaxed) > 0,
                    "live stream state witnessed"
                );
            }
            outcome
                .into_result()
                .expect("legacy projection of clean outcome")
        });
        let mut expected_paths = if scoped {
            vec![
                destination.join("project/payload.bin"),
                destination.join("project/nested/empty.bin"),
            ]
        } else {
            vec![destination.join("payload.bin")]
        };
        let mut committed_paths = report.committed_paths.clone();
        expected_paths.sort();
        committed_paths.sort();
        assert_eq!(committed_paths, expected_paths);
        assert_content(&report, &destination, "payload.bin", &bytes);
        if scoped {
            assert_content(&report, &destination, "nested/empty.bin", &[]);
        }
    }
}

#[test]
fn native_sdk_observed_receive_retains_publication_and_distinguishes_unstarted_work() {
    let root = fixture("observed-receive").canonicalize().unwrap();
    run_native(1, async move {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let timeout = Duration::from_secs(20);
        let client = native_client("observed-receiver", receiver_config(timeout), 1);
        let dest = root.join("received");
        let receiver = client
            .bind_receiver(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                &dest,
                QuicReceiveOptions::default(),
            )
            .await
            .unwrap();
        let address = receiver.local_addr();
        let (mut worker, observer) = receiver.spawn_observed(&cx, &scope).unwrap();
        let reason = CancelReason::user("before observed receive starts");
        worker.abort_with_reason(reason.clone());
        assert!(matches!(worker.join(&cx).await, Err(JoinError::Cancelled(r)) if r == reason));
        assert!(observer.outcome().is_none());
        assert!(!dest.exists());
        assert_eq!(client.active_transfers(), 0);

        let receiver = client
            .bind_receiver(&cx, address, &dest, QuicReceiveOptions::default())
            .await
            .expect("retired worker released its socket and slot");
        let (mut worker, observer) = receiver.spawn_observed(&cx, &scope).unwrap();
        let sender = native_client("observed-sender", sender_config("localhost", timeout), 1);
        let source = root.join("payload.bin");
        let data = b"observed receive over a real connection";
        std::fs::write(&source, data).unwrap();
        let (sent, retired) = zip(sender.send_path(&cx, address, &source), worker.join(&cx)).await;
        retired.expect("receive retired");
        let sent = sent.expect("sender received proof");
        let received = observer.outcome().unwrap().as_ref().unwrap();
        assert!(received.report.committed && sent.receipt.committed);
        assert_eq!(received.report.transfer_id, sent.transfer_id);
        assert!(received.receipt_error.is_none() && received.cleanup_error.is_none());
        assert_content(&received.report, &dest, "payload.bin", data);
        assert_eq!(client.active_transfers(), 0);
    });
}

#[test]
fn native_sdk_receive_outcome_pre_poll_cancel_and_spawn_refusal_release_resources() {
    let root = fixture("receive-outcome-cancel").canonicalize().unwrap();
    let destination = root.join("unpublished");
    run_native(1, async move {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let client = native_client("outcome-cancel", receiver_config(Duration::from_secs(2)), 1);
        let receiver = client
            .bind_receiver(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                &destination,
                QuicReceiveOptions::default(),
            )
            .await
            .unwrap();
        let address = receiver.local_addr();
        let mut receive: NativeReceiveOutcomeTask =
            receiver.spawn_with_outcome(&cx, &scope).unwrap();
        // This current-thread owner has not yielded after spawn: the bound
        // endpoint and admission belong to the unpolled child factory.
        assert_eq!(client.active_transfers(), 1);
        let reason = CancelReason::user("receive outcome cancelled before first poll");
        receive.abort_with_reason(reason.clone());
        match receive.join(&cx).await {
            Err(JoinError::Cancelled(actual)) => assert_eq!(actual, reason),
            other => panic!("expected exact pre-poll cancellation, got {other:?}"),
        }
        assert_eq!(client.active_transfers(), 0);
        assert!(!destination.exists());
        let rebound = UdpSocket::bind(address).expect("cancelled receive released its socket");
        drop(rebound);

        let receiver = client
            .bind_receiver(&cx, address, &destination, QuicReceiveOptions::default())
            .await
            .expect("same admission and endpoint can be reused after cancellation");
        let unbacked = Cx::for_testing();
        let unavailable_scope = unbacked.scope();
        assert!(matches!(
            receiver.spawn_with_outcome(&unbacked, &unavailable_scope),
            Err(NativeTransferError::Spawn(_)),
        ));
        assert_eq!(client.active_transfers(), 0);
        assert!(!destination.exists());
        let rebound = UdpSocket::bind(address).expect("refused spawn retired captured endpoint");
        drop(rebound);
    });
}

#[test]
fn native_sdk_receive_outcome_configuration_refusal_precedes_publication() {
    let root = fixture("receive-outcome-config").canonicalize().unwrap();
    run_native(1, async move {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let client = native_client("outcome-config", receiver_config(Duration::from_secs(2)), 1);
        for scoped in [false, true] {
            let destination = root.join(if scoped { "scoped" } else { "direct" });
            let receiver = client
                .bind_receiver(
                    &cx,
                    "127.0.0.1:0".parse().unwrap(),
                    &destination,
                    QuicReceiveOptions::new().with_delta_chunks(true),
                )
                .await
                .unwrap();
            let address = receiver.local_addr();
            assert_eq!(client.active_transfers(), 1);
            let result = if scoped {
                let mut receive = receiver.spawn_with_outcome(&cx, &scope).unwrap();
                receive
                    .join(&cx)
                    .await
                    .expect("configuration refusal joined normally")
            } else {
                receiver.receive_with_outcome(&cx).await
            };
            assert!(matches!(
                result,
                Err(NativeTransferError::Transport(QuicTransportError::Config(message)))
                    if message == "QUIC changed chunks require enable_delta and a strict delta control authentication context",
            ));
            assert!(
                !destination.exists(),
                "invalid options must not publish a destination"
            );
            assert_eq!(client.active_transfers(), 0);
            let rebound =
                UdpSocket::bind(address).expect("configuration refusal releases endpoint");
            drop(rebound);
        }
    });
}

#[test]
fn native_sdk_file_progress_preserves_real_receipts_on_both_backends() {
    for (workers, scoped) in [(1, false), (1, true), (2, true)] {
        let root = fixture("file");
        let source = root.join("payload.bin");
        let destination = root.join("received");
        let bytes: Vec<u8> = (0u8..=255).cycle().take(128 * 1024 + 17).collect();
        std::fs::write(&source, &bytes).unwrap();
        let receive_root = destination.clone();
        let (sent, received) = run_native(workers, transfer(source, receive_root, scoped));
        assert_eq!(sent.bytes_sent, u64::try_from(bytes.len()).unwrap());
        assert_eq!(received.bytes_received, u64::try_from(bytes.len()).unwrap());
        assert_content(&received, &destination, "payload.bin", &bytes);
    }
}

#[test]
fn native_sdk_scoped_directory_transfer_publishes_nested_and_empty_files() {
    let root = fixture("tree");
    let source = root.join("source");
    std::fs::create_dir_all(source.join("nested")).unwrap();
    std::fs::write(source.join("first.bin"), b"first file").unwrap();
    std::fs::write(source.join("nested/second.bin"), [0x5au8; 8193]).unwrap();
    std::fs::write(source.join("empty.bin"), []).unwrap();
    let destination = root.join("received");
    let receive_root = destination.clone();
    let (_, received) = run_native(2, transfer(source, receive_root, true));
    assert_content(&received, &destination, "first.bin", b"first file");
    assert_content(
        &received,
        &destination,
        "nested/second.bin",
        &[0x5au8; 8193],
    );
    assert_content(&received, &destination, "empty.bin", &[]);
    assert_eq!(received.bytes_received, 8203);
}

/// Exercise selection through the public SDK, actual TLS/UDP transfer and
/// committed destination, rather than only the transport's filter helper.
/// Beads: asupersync-bi2462.55 / asupersync-bi2462.56.
async fn filtered_transfer(
    source: PathBuf,
    destination: PathBuf,
    filter: FilterSet,
    scoped: bool,
    with_progress: bool,
    max_bytes: u64,
) -> (SendReport, ReceiveReport) {
    let cx = Cx::current().expect("native root context");
    let owner_task = cx.task_id();
    let timeout = Duration::from_secs(20);
    let mut config = sender_config("localhost", timeout);
    config.max_transfer_bytes = max_bytes;
    let sender = native_client("filtered-sender", config, 1);
    let mut config = receiver_config(timeout);
    config.max_transfer_bytes = max_bytes;
    let receiver_client = native_client("filtered-receiver", config, 1);
    let receiver = receiver_client
        .bind_receiver(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            destination,
            QuicReceiveOptions::default(),
        )
        .await
        .expect("bind receiver before the filtered send");
    let address = receiver.local_addr();
    let progress = Arc::new(Mutex::new(ObservedProgress::default()));
    let observed = Arc::clone(&progress);
    let observe = move |snapshot| {
        let task = Cx::current()
            .expect("observer has sender context")
            .task_id();
        assert_eq!(
            task == owner_task,
            !scoped,
            "observer ran outside its sender"
        );
        observed.lock().unwrap().record(snapshot);
    };
    let (sent, received) = if scoped {
        let scope = cx.scope();
        let mut receive = receiver.spawn(&cx, &scope).unwrap();
        let mut send = if with_progress {
            sender.spawn_send_path_with_progress_filtered(
                &cx, &scope, address, source, filter, observe,
            )
        } else {
            sender.spawn_send_path_filtered(&cx, &scope, address, source, filter)
        }
        .expect("admit filtered sender child");
        let (sent, received) = zip(send.join(&cx), receive.join(&cx)).await;
        (
            sent.expect("join filtered sender"),
            received.expect("join receiver"),
        )
    } else if with_progress {
        zip(
            sender.send_path_with_progress_filtered(&cx, address, &source, &filter, observe),
            receiver.receive(&cx),
        )
        .await
    } else {
        zip(
            sender.send_path_filtered(&cx, address, &source, &filter),
            receiver.receive(&cx),
        )
        .await
    };
    assert_eq!(
        sender.active_transfers(),
        0,
        "filtered send leaked admission"
    );
    assert_eq!(receiver_client.active_transfers(), 0);
    let sent = sent.expect("selected source must obtain a real peer receipt");
    let received = received.expect("selected source must actually be published");
    assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
    assert!(received.committed);
    assert_eq!(sent.transfer_id, received.transfer_id);
    assert_eq!(sent.receipt.files, received.files);
    assert_eq!(sent.receipt.bytes_received, received.bytes_received);
    if with_progress && sent.bytes_sent > 0 && sent.symbols_sent == 0 {
        progress.lock().unwrap().assert_streamed(sent.bytes_sent);
    } else if !with_progress {
        assert!(progress.lock().unwrap().latest.is_none());
    }
    (sent, received)
}

#[test]
fn native_sdk_filtered_directory_selection_limits_bytes_and_preserves_excluded_destinations() {
    for (workers, scoped, progress) in [
        (1, false, false),
        (1, false, true),
        (1, true, false),
        (2, true, true),
    ] {
        let root = fixture("filtered-tree");
        let source = root.join("project");
        std::fs::create_dir_all(source.join("nested")).unwrap();
        std::fs::create_dir_all(source.join("target")).unwrap();
        std::fs::create_dir_all(source.join(".git")).unwrap();
        let selected = vec![0x5a; 128 * 1024 + 17];
        let rescued = vec![0xa5; 8193];
        std::fs::write(source.join("payload.bin"), &selected).unwrap();
        std::fs::write(source.join("nested/keep.tmp"), &rescued).unwrap();
        std::fs::write(source.join("nested/private.tmp"), vec![0x1f; 256 * 1024]).unwrap();
        std::fs::write(
            source.join(".git/config"),
            b"private repository configuration",
        )
        .unwrap();
        std::fs::write(source.join("target/build.bin"), vec![0x3f; 256 * 1024]).unwrap();
        // A skipped tree is pruned before validating its inaccessible children.
        #[cfg(unix)]
        std::os::unix::fs::symlink("missing-target", source.join("target/dangling")).unwrap();
        let destination = root.join("received");
        std::fs::create_dir_all(destination.join("project/target")).unwrap();
        std::fs::write(
            destination.join("project/target/keep.txt"),
            b"receiver-only",
        )
        .unwrap();
        let filter = FilterSet::with_rules(vec![
            FilterRule::include("nested/keep.tmp"),
            FilterRule::exclude("*.tmp"),
            FilterRule::exclude("target/"),
            FilterRule::exclude(".git/"),
        ]);
        let selected_bytes = u64::try_from(selected.len() + rescued.len()).unwrap();
        let receive_root = destination.clone();
        let (sent, received) = run_native(
            workers,
            filtered_transfer(
                source,
                receive_root,
                filter,
                scoped,
                progress,
                selected_bytes,
            ),
        );
        assert_eq!(sent.files, 2);
        assert_eq!(sent.bytes_sent, selected_bytes);
        assert_eq!(received.bytes_received, selected_bytes);
        assert_content(&received, &destination, "payload.bin", &selected);
        assert_content(&received, &destination, "nested/keep.tmp", &rescued);
        assert!(!destination.join("project/nested/private.tmp").exists());
        assert!(!destination.join("project/.git").exists());
        assert!(!destination.join("project/target/build.bin").exists());
        assert_eq!(
            std::fs::read(destination.join("project/target/keep.txt")).unwrap(),
            b"receiver-only",
            "source selection must not imply receiver deletions",
        );
    }
}

#[test]
fn native_sdk_filtered_progress_keeps_the_sender_context_and_actual_receipt() {
    for (workers, scoped) in [(1, false), (2, true)] {
        let root = fixture("filtered-file-progress");
        let source = root.join("payload.bin");
        let bytes = vec![0x5a; 128 * 1024 + 17];
        std::fs::write(&source, &bytes).unwrap();
        let destination = root.join("received");
        let receive_root = destination.clone();
        let size = u64::try_from(bytes.len()).unwrap();
        let filter = FilterSet::with_rules(vec![
            FilterRule::include("payload.bin"),
            FilterRule::exclude("**"),
        ]);
        let (sent, received) = run_native(
            workers,
            filtered_transfer(source, receive_root, filter, scoped, true, size),
        );
        assert_eq!(
            sent.symbols_sent, 0,
            "fixture must exercise reliable-stream progress"
        );
        assert_eq!(sent.bytes_sent, size);
        assert_content(&received, &destination, "payload.bin", &bytes);
    }
}

#[test]
fn native_sdk_filtered_single_file_refuses_before_connect_and_releases_admission() {
    let root = fixture("filtered-refusal");
    let source = root.join("secret.bin");
    std::fs::write(&source, b"must never leave the sender").unwrap();
    run_native(1, async move {
        let cx = Cx::current().unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        silent.set_nonblocking(true).unwrap();
        let sender = native_client(
            "filtered-sender",
            sender_config("localhost", Duration::from_millis(250)),
            1,
        );
        let filter = FilterSet::with_rules(vec![FilterRule::exclude("secret.bin")]);
        let result = sender
            .send_path_with_progress_filtered(
                &cx,
                silent.local_addr().unwrap(),
                &source,
                &filter,
                |_| panic!("excluded file emitted progress"),
            )
            .await;
        assert!(
            matches!(
                &result,
                Err(NativeTransferError::Transport(QuicTransportError::Source(
                    _
                )))
            ),
            "excluded source returned the wrong error: {result:?}"
        );
        assert_eq!(sender.active_transfers(), 0);
        let mut datagram = [0; 1500];
        assert_eq!(
            silent.recv(&mut datagram).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    });
}

#[test]
fn native_sdk_filtered_scoped_admission_is_reserved_and_pre_poll_cancel_drains_it() {
    run_native(1, async {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let sender = native_client(
            "filtered-sender",
            sender_config("localhost", Duration::from_secs(2)),
            1,
        );
        let filter = FilterSet::with_rules(vec![FilterRule::exclude("private/")]);
        let mut send = sender
            .spawn_send_path_with_progress_filtered(
                &cx,
                &scope,
                "127.0.0.1:9".parse().unwrap(),
                "never-read-source",
                filter.clone(),
                |_| panic!("unpolled filtered child emitted progress"),
            )
            .unwrap();
        assert_eq!(sender.active_transfers(), 1);
        assert!(matches!(
            sender.spawn_send_path_filtered(
                &cx,
                &scope,
                "127.0.0.1:9".parse().unwrap(),
                "also-never-read",
                filter,
            ),
            Err(NativeTransferError::CapacityExceeded { limit: 1 }),
        ));
        let reason = CancelReason::user("filtered send cancelled before first poll");
        send.abort_with_reason(reason.clone());
        match send.join(&cx).await {
            Err(JoinError::Cancelled(actual)) => assert_eq!(actual, reason),
            other => panic!("filtered child lost pre-poll cancellation: {other:?}"),
        }
        assert_eq!(sender.active_transfers(), 0);
    });
}

/// Beads: asupersync-bi2462.53/.54. The operation exposes the actual peer
/// receipt repeatedly, independently of polling its single progress snapshot.
#[test]
fn native_sdk_send_operation_retains_real_receipts_and_progress() {
    for (workers, filtered) in [(1, false), (2, true)] {
        let root = fixture("send-operation");
        let bytes = vec![0x5a; 128 * 1024 + 17];
        let size = u64::try_from(bytes.len()).unwrap();
        let source = if filtered {
            let source = root.join("project");
            std::fs::create_dir(&source).unwrap();
            std::fs::write(source.join("payload.bin"), &bytes).unwrap();
            // This excluded file also exceeds the entire admitted byte limit.
            std::fs::write(source.join("private.bin"), vec![0xa5; 256 * 1024]).unwrap();
            source
        } else {
            let source = root.join("payload.bin");
            std::fs::write(&source, &bytes).unwrap();
            source
        };
        let destination = root.join("received");
        let receive_root = destination.clone();
        let received = run_native(workers, async move {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let timeout = Duration::from_secs(20);
            let mut config = sender_config("localhost", timeout);
            config.max_transfer_bytes = size;
            let sender = native_client("send-operation-sender", config, 1);
            let mut config = receiver_config(timeout);
            config.max_transfer_bytes = size;
            let receiver_client = native_client("send-operation-receiver", config, 1);
            let receiver = receiver_client
                .bind_receiver(
                    &cx,
                    "127.0.0.1:0".parse().unwrap(),
                    receive_root,
                    QuicReceiveOptions::default(),
                )
                .await
                .unwrap();
            let address = receiver.local_addr();
            let mut receive = receiver.spawn(&cx, &scope).unwrap();
            let mut operation = if filtered {
                sender.open_send_path_filtered(
                    &cx,
                    &scope,
                    address,
                    source,
                    FilterSet::with_rules(vec![FilterRule::exclude("private.bin")]),
                )
            } else {
                sender.open_send_path(&cx, &scope, address, source)
            }
            .expect("admit native send operation");
            let mut previous: Option<NativeSendProgress> = None;
            asupersync::time::timeout(cx.now(), Duration::from_secs(30), async {
                loop {
                    if let Some(progress) = operation.progress() {
                        assert!(progress.raw_bytes_queued <= progress.total_raw_bytes);
                        if let Some(previous) = previous {
                            assert_eq!(progress.total_raw_bytes, previous.total_raw_bytes);
                            assert!(progress.raw_bytes_queued >= previous.raw_bytes_queued);
                        }
                        // A snapshot observer may skip or repeat updates. It
                        // must never consume completion evidence as it polls.
                        previous = Some(progress);
                    }
                    if operation.terminal().is_some() {
                        break;
                    }
                    asupersync::runtime::yield_now().await;
                }
            })
            .await
            .expect("native operation must reach canonical retirement");
            let received = receive.join(&cx).await;
            assert_eq!(sender.active_transfers(), 0);
            assert_eq!(receiver_client.active_transfers(), 0);
            let received = received.unwrap().expect("actual receiver publication");
            let (transfer_id, receipt, symbols) = {
                let terminal = operation.finish().await;
                assert!(terminal.join.is_ok(), "canonical send join: {terminal:?}");
                let sent = terminal
                    .outcome
                    .as_ref()
                    .expect("retained transport outcome")
                    .as_ref()
                    .expect("actual peer commit receipt");
                assert_eq!(sent.transfer_id, received.transfer_id);
                assert_eq!(sent.bytes_sent, size);
                assert_eq!(sent.files, 1);
                assert_eq!(sent.receipt.bytes_received, received.bytes_received);
                assert_eq!(sent.receipt.files, received.files);
                assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
                (
                    sent.transfer_id.clone(),
                    sent.receipt.clone(),
                    sent.symbols_sent,
                )
            };
            assert!(received.committed);
            if !filtered {
                assert_eq!(symbols, 0, "single-file fixture must stream");
            }
            let progress = operation.progress();
            if symbols == 0 {
                let progress = progress.expect("reliable stream snapshot retained");
                assert_eq!(progress.raw_bytes_queued, size);
                assert_eq!(progress.total_raw_bytes, size);
            }
            for _ in 0..3 {
                let terminal = operation
                    .terminal()
                    .expect("terminal evidence remains visible");
                assert!(terminal.join.is_ok());
                let sent = terminal.outcome.as_ref().unwrap().as_ref().unwrap();
                assert_eq!(sent.transfer_id, transfer_id);
                assert_eq!(sent.receipt, receipt);
                assert!(operation.finish().await.join.is_ok());
                assert_eq!(operation.progress(), progress);
            }
            let terminal = operation
                .cancel_and_wait(CancelReason::user("already completed send"))
                .await;
            assert!(
                terminal.join.is_ok(),
                "late request changed a terminal result"
            );
            assert_eq!(
                terminal.outcome.as_ref().unwrap().as_ref().unwrap().receipt,
                receipt
            );
            received
        });
        assert_content(&received, &destination, "payload.bin", &bytes);
        assert_eq!(received.bytes_received, size);
        if filtered {
            assert!(!destination.join("project/private.bin").exists());
        }
    }
}

#[test]
fn native_sdk_send_operation_pre_poll_cancellation_releases_reserved_admission() {
    run_native(1, async {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let sender = native_client(
            "send-operation-pre-poll",
            sender_config("localhost", Duration::from_secs(2)),
            1,
        );
        let address = "127.0.0.1:9".parse().unwrap();
        let mut operation = sender
            .open_send_path(&cx, &scope, address, "never-read-source")
            .unwrap();
        assert_eq!(sender.active_transfers(), 1);
        assert!(matches!(
            sender.open_send_path(&cx, &scope, address, "also-never-read"),
            Err(NativeTransferError::CapacityExceeded { limit: 1 })
        ));
        assert!(operation.progress().is_none());
        let reason = CancelReason::user("send operation cancelled before first poll");
        let terminal = operation.cancel_and_wait(reason.clone()).await;
        assert!(matches!(&terminal.join, Err(JoinError::Cancelled(actual)) if actual == &reason));
        assert!(
            terminal.outcome.is_none(),
            "unpolled transport cannot return a result"
        );
        assert_eq!(sender.active_transfers(), 0);
        assert!(operation.progress().is_none());
        assert!(operation.finish().await.outcome.is_none());

        let unavailable = Cx::for_testing();
        let unavailable_scope = unavailable.scope();
        assert!(matches!(
            sender.open_send_path(
                &unavailable,
                &unavailable_scope,
                address,
                "unavailable-spawn"
            ),
            Err(NativeTransferError::Spawn(_))
        ));
        assert_eq!(
            sender.active_transfers(),
            0,
            "spawn refusal leaked admission"
        );
    });
}

#[test]
fn native_sdk_send_operation_retains_source_refusal_without_network_or_progress() {
    let root = fixture("send-operation-refusal");
    let source = root.join("secret.bin");
    std::fs::write(&source, b"must never leave the sender").unwrap();
    run_native(1, async move {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        silent.set_nonblocking(true).unwrap();
        let sender = native_client(
            "send-operation-refusal",
            sender_config("localhost", Duration::from_millis(250)),
            1,
        );
        let mut operation = sender
            .open_send_path_filtered(
                &cx,
                &scope,
                silent.local_addr().unwrap(),
                source,
                FilterSet::with_rules(vec![FilterRule::exclude("secret.bin")]),
            )
            .unwrap();
        for _ in 0..3 {
            let terminal = operation.finish().await;
            assert!(terminal.join.is_ok());
            assert!(matches!(
                terminal.outcome.as_ref(),
                Some(Err(NativeTransferError::Transport(
                    QuicTransportError::Source(_)
                )))
            ));
            assert!(operation.terminal().is_some());
            assert!(operation.progress().is_none());
        }
        assert_eq!(sender.active_transfers(), 0);
        let mut datagram = [0; 1500];
        assert_eq!(
            silent.recv(&mut datagram).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    });
}

#[test]
fn native_sdk_direct_empty_file_still_requires_a_peer_commit() {
    let root = fixture("empty");
    let source = root.join("empty.bin");
    std::fs::write(&source, []).unwrap();
    let destination = root.join("received");
    let receive_root = destination.clone();
    let (sent, received) = run_native(1, transfer(source, receive_root, false));
    assert_eq!(sent.bytes_sent, 0);
    assert_eq!(received.bytes_received, 0);
    assert_eq!(sent.receipt.files, 1);
    assert_content(&received, &destination, "empty.bin", &[]);
}

#[test]
fn native_sdk_full_progress_does_not_replace_cancelled_sender_result() {
    let root = fixture("progress-cancel");
    let source = root.join("payload.bin");
    std::fs::write(&source, vec![0x5a; 256 * 1024 + 17]).unwrap();
    run_native(2, async move {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let timeout = Duration::from_secs(5);
        let sender = native_client("sender", sender_config("localhost", timeout), 1);
        let receiver_client = native_client("receiver", receiver_config(timeout), 1);
        let receiver = receiver_client
            .bind_receiver(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                root.join("received"),
                QuicReceiveOptions::default(),
            )
            .await
            .unwrap();
        let address = receiver.local_addr();
        let mut receive = receiver.spawn(&cx, &scope).unwrap();
        let progress = Arc::new(Mutex::new(ObservedProgress::default()));
        let observed = Arc::clone(&progress);
        let reason = CancelReason::user("cancel after final local byte observation");
        let cancel_reason = reason.clone();
        let mut send = sender
            .spawn_send_path_with_progress(&cx, &scope, address, source, move |snapshot| {
                observed.lock().unwrap().record(snapshot);
                if snapshot.raw_bytes_queued > 0
                    && snapshot.raw_bytes_queued == snapshot.total_raw_bytes
                {
                    // The callback runs in the actual sender, before source
                    // exhaustion/FIN and the peer's final receipt exchange.
                    Cx::current()
                        .expect("observer runs in native sender child")
                        .cancel_with_reason(cancel_reason.clone());
                }
            })
            .unwrap();
        let sent = send.join(&cx).await;
        // Retire the peer as well, even if asserting the sender would fail.
        // A local cancellation does not make a rollback claim about the peer.
        receive.abort_with_reason(CancelReason::user("drain progress cancellation peer"));
        let _received = receive.join(&cx).await;
        match sent {
            Ok(Err(NativeTransferError::Transport(QuicTransportError::Cancelled))) => {}
            Err(JoinError::Cancelled(actual)) => assert_eq!(actual, reason),
            other => panic!("full byte progress concealed sender cancellation: {other:?}"),
        }
        progress.lock().unwrap().assert_streamed(256 * 1024 + 17);
        assert_eq!(sender.active_transfers(), 0);
        assert_eq!(receiver_client.active_transfers(), 0);
    });
}

#[test]
fn native_sdk_wrong_server_identity_never_returns_commit_success() {
    let root = fixture("wrong-identity");
    let source = root.join("payload.bin");
    std::fs::write(&source, b"must not publish").unwrap();
    let destination = root.join("received");
    let receive_root = destination.clone();
    run_native(2, async move {
        let cx = Cx::current().unwrap();
        let timeout = Duration::from_secs(2);
        let sender = native_client("sender", sender_config("wrong.invalid", timeout), 1);
        let receiver_client = native_client("receiver", receiver_config(timeout), 1);
        let receiver = receiver_client
            .bind_receiver(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                receive_root,
                QuicReceiveOptions::default(),
            )
            .await
            .unwrap();
        let address = receiver.local_addr();
        let (sent, received) = zip(
            sender.send_path(&cx, address, &source),
            receiver.receive(&cx),
        )
        .await;
        assert!(
            matches!(sent, Err(NativeTransferError::Transport(_))),
            "{sent:?}"
        );
        assert!(
            received.is_err(),
            "wrong-identity transfer unexpectedly committed"
        );
        assert_eq!(sender.active_transfers(), 0);
        assert_eq!(receiver_client.active_transfers(), 0);
    });
    assert!(!destination.join("payload.bin").exists());
}

#[test]
fn native_sdk_silent_peer_cannot_pass_by_constructing_a_local_handle() {
    let root = fixture("silent-peer");
    let source = root.join("payload.bin");
    std::fs::write(&source, b"requires a real peer").unwrap();
    run_native(1, async move {
        let cx = Cx::current().unwrap();
        // Keep this UDP port bound, but never process a handshake or data frame.
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender = native_client(
            "sender",
            sender_config("localhost", Duration::from_millis(250)),
            1,
        );
        let result = sender
            .send_path(&cx, silent.local_addr().unwrap(), &source)
            .await;
        assert!(
            matches!(result, Err(NativeTransferError::Transport(_))),
            "{result:?}"
        );
        assert_eq!(sender.active_transfers(), 0);
        drop(silent);
    });
}

/// Both sides are cancelled while the handshake is half done: the receiver has
/// answered, and the relay between them has kept that answer. Only the
/// cancellation can end the handshake within this test.
#[test]
fn native_sdk_cancellation_inside_the_handshake_retires_both_sides() {
    for workers in [1, 2] {
        let root = fixture("handshake-cancel");
        let source = root.join("payload.bin");
        std::fs::write(&source, b"must not publish").unwrap();
        let destination = root.join("received");
        let receive_root = destination.clone();
        run_native(workers, async move {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let handshake_limit = Duration::from_secs(120);
            let sender = native_client("sender", sender_config("localhost", handshake_limit), 1);
            let receiver_client = native_client("receiver", receiver_config(handshake_limit), 1);
            let receiver = receiver_client
                .bind_receiver(
                    &cx,
                    "127.0.0.1:0".parse().unwrap(),
                    receive_root,
                    QuicReceiveOptions::default(),
                )
                .await
                .unwrap();
            let address = receiver.local_addr();
            let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
            relay.set_nonblocking(true).unwrap();
            let mut receive = receiver.spawn(&cx, &scope).unwrap();
            let mut send = sender
                .spawn_send_path(&cx, &scope, relay.local_addr().unwrap(), source)
                .unwrap();

            // The relay passes the sender's packets on until the receiver answers.
            let started = Instant::now();
            let mut packet = vec![0_u8; 65_536];
            loop {
                assert!(
                    started.elapsed() < Duration::from_secs(30),
                    "the receiver never answered the handshake"
                );
                match relay.recv_from(&mut packet) {
                    Ok((_, from)) if from == address => break,
                    Ok((length, _)) => {
                        relay.send_to(&packet[..length], address).unwrap();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
                    }
                    Err(error) => panic!("relay: {error}"),
                }
            }
            assert!(!send.is_finished() && !receive.is_finished());
            assert_eq!(sender.active_transfers(), 1);
            assert_eq!(receiver_client.active_transfers(), 1);

            send.abort_with_reason(CancelReason::user("cancel the sender's handshake"));
            receive.abort_with_reason(CancelReason::user("cancel the receiver's handshake"));
            let (sent, received) = asupersync::time::timeout(
                cx.now(),
                Duration::from_secs(30),
                zip(send.join(&cx), receive.join(&cx)),
            )
            .await
            .expect("a cancelled handshake must end long before its own limit");
            assert!(
                matches!(
                    sent,
                    Ok(Err(NativeTransferError::Transport(
                        QuicTransportError::Cancelled
                    )))
                ),
                "sender, {workers} workers: {sent:?}"
            );
            assert!(
                matches!(
                    received,
                    Ok(Err(NativeTransferError::Transport(
                        QuicTransportError::Cancelled
                    )))
                ),
                "receiver, {workers} workers: {received:?}"
            );
            assert_eq!(sender.active_transfers(), 0);
            assert_eq!(receiver_client.active_transfers(), 0);
            drop(UdpSocket::bind(address).expect("the cancelled receiver has closed its socket"));
        });
        assert!(!destination.join("payload.bin").exists());
    }
}

#[test]
fn native_sdk_bound_receiver_owns_capacity_and_releases_its_actual_socket() {
    let root = fixture("listener-ownership");
    run_native(1, async move {
        let cx = Cx::current().unwrap();
        let client = native_client("receiver", receiver_config(Duration::from_secs(2)), 1);
        let clone = client.clone();
        let receiver = client
            .bind_receiver(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                &root,
                QuicReceiveOptions::default(),
            )
            .await
            .unwrap();
        let address = receiver.local_addr();
        assert_eq!(client.active_transfers(), 1);
        let refused = clone
            .bind_receiver(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                &root,
                QuicReceiveOptions::default(),
            )
            .await;
        assert!(matches!(
            refused,
            Err(NativeTransferError::CapacityExceeded { limit: 1 })
        ));
        assert_eq!(client.active_transfers(), 1);
        drop(receiver);
        assert_eq!(clone.active_transfers(), 0);
        let rebound = UdpSocket::bind(address).expect("dropping receiver closes the actual socket");
        let bind_failure = client
            .bind_receiver(&cx, address, &root, QuicReceiveOptions::default())
            .await;
        assert!(matches!(
            bind_failure,
            Err(NativeTransferError::Transport(_))
        ));
        assert_eq!(
            client.active_transfers(),
            0,
            "bind failure leaked admission"
        );
        drop(rebound);
    });
}

#[test]
fn native_sdk_sender_capacity_is_reserved_before_enqueue_and_cancel_drains_it() {
    run_native(1, async {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let client = native_client(
            "sender",
            sender_config("localhost", Duration::from_secs(2)),
            1,
        );
        let mut send = client
            .spawn_send_path(
                &cx,
                &scope,
                "127.0.0.1:9".parse().unwrap(),
                "never-read-source",
            )
            .unwrap();
        // The current-thread coordinator has not yielded: the child cannot yet
        // have opened a source or socket. Its queued factory nevertheless owns
        // the native slot, rather than admitting unlimited queued send workers.
        assert_eq!(client.active_transfers(), 1);
        assert!(matches!(
            client.spawn_send_path(
                &cx,
                &scope,
                "127.0.0.1:9".parse().unwrap(),
                "also-never-read"
            ),
            Err(NativeTransferError::CapacityExceeded { limit: 1 })
        ));
        let reason = CancelReason::user("native SDK cancellation before first poll");
        send.abort_with_reason(reason.clone());
        match send.join(&cx).await {
            Err(JoinError::Cancelled(actual)) => assert_eq!(actual, reason),
            other => panic!("expected exact pre-poll cancellation, got {other:?}"),
        }
        assert_eq!(client.active_transfers(), 0);
    });
}

#[test]
fn native_sdk_rejected_spawn_retires_sender_and_receiver_admission() {
    let root = fixture("spawn-refusal");
    run_native(1, async move {
        let cx = Cx::current().unwrap();
        let unbacked = Cx::for_testing();
        let scope = unbacked.scope();
        let sender = native_client(
            "sender",
            sender_config("localhost", Duration::from_secs(2)),
            1,
        );
        assert!(matches!(
            sender.spawn_send_path(
                &unbacked,
                &scope,
                "127.0.0.1:9".parse().unwrap(),
                "never-read"
            ),
            Err(NativeTransferError::Spawn(_))
        ));
        assert_eq!(sender.active_transfers(), 0);
        let receiver_client = native_client("receiver", receiver_config(Duration::from_secs(2)), 1);
        let receiver = receiver_client
            .bind_receiver(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                root,
                QuicReceiveOptions::default(),
            )
            .await
            .unwrap();
        let address = receiver.local_addr();
        assert!(matches!(
            receiver.spawn(&unbacked, &scope),
            Err(NativeTransferError::Spawn(_))
        ));
        assert_eq!(receiver_client.active_transfers(), 0);
        let rebound = UdpSocket::bind(address).expect("failed spawn retires captured listener");
        drop(rebound);
    });
}

/// A UDP relay between a native sender and its receiver. It counts the bytes
/// of the sender that it passes on, compressed or not, and keeps packets back
/// as [`Hold`] says until [`Relay::release`]. What it keeps back is lost, as
/// on a real network: after the release QUIC has to send it again.
struct Relay {
    addr: SocketAddr,
    sent: Arc<AtomicU64>,
    held: Arc<AtomicU64>,
    released: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

/// What a [`Relay`] keeps back once `after` bytes of the sender have passed:
/// the receiver's packets, or everything.
#[derive(Clone, Copy, Debug)]
struct Hold {
    after: u64,
    replies_only: bool,
}

impl Relay {
    fn spawn(receiver: SocketAddr, hold: Option<Hold>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind relay");
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .expect("relay read timeout");
        let addr = socket.local_addr().expect("relay local addr");
        let sent = Arc::new(AtomicU64::new(0));
        let held = Arc::new(AtomicU64::new(0));
        let released = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let (thread_sent, thread_held) = (Arc::clone(&sent), Arc::clone(&held));
        let (thread_released, thread_stop) = (Arc::clone(&released), Arc::clone(&stop));
        let handle = std::thread::spawn(move || {
            let mut sender = None;
            let mut buf = vec![0_u8; 65_536];
            while !thread_stop.load(Ordering::Relaxed) {
                let Ok((len, from)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                let is_reply = from == receiver;
                if !is_reply {
                    sender = Some(from);
                }
                if hold.is_some_and(|hold| {
                    !thread_released.load(Ordering::Relaxed)
                        && thread_sent.load(Ordering::Relaxed) >= hold.after
                        && (is_reply || !hold.replies_only)
                }) {
                    thread_held.fetch_add(1, Ordering::Relaxed);
                } else if !is_reply {
                    thread_sent.fetch_add(len as u64, Ordering::Relaxed);
                    let _ = socket.send_to(&buf[..len], receiver);
                } else if let Some(sender) = sender {
                    let _ = socket.send_to(&buf[..len], sender);
                }
            }
        });
        Self {
            addr,
            sent,
            held,
            released,
            stop,
            handle: Some(handle),
        }
    }

    /// Packets kept back so far.
    fn held(&self) -> u64 {
        self.held.load(Ordering::Relaxed)
    }

    fn release(&self) {
        self.released.store(true, Ordering::Relaxed);
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Only a test that hangs meets this limit.
const HANG: Duration = Duration::from_secs(60);

/// The two handles of the SDK that own a running send.
#[derive(Clone, Copy, Debug)]
enum Handle {
    Operation,
    Transfer,
}

/// Where a [`Relay`] holds a send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// No packet of the sender has arrived.
    Start,
    /// Part of the file has arrived, and nothing passes in either direction.
    Midway,
    /// The receiver has published the whole file. Its receipt does not arrive.
    Receipt,
}

impl Stage {
    const fn hold(self) -> Hold {
        match self {
            Self::Start => Hold {
                after: 0,
                replies_only: false,
            },
            Self::Midway => Hold {
                after: 256 * 1024,
                replies_only: false,
            },
            // More than the handshake and the manifest, less than the file.
            Self::Receipt => Hold {
                after: 64 * 1024,
                replies_only: true,
            },
        }
    }

    /// A sender counts a byte as queued once the receiver has granted the
    /// credit for it, at most 4 MiB ahead of what has arrived. So the file
    /// that is held midway can never be queued as a whole.
    fn file(self) -> Vec<u8> {
        let length = match self {
            Self::Midway => 5 * 1024 * 1024,
            Self::Start | Self::Receipt => 128 * 1024 + 17,
        };
        (0_u8..=250).cycle().take(length).collect()
    }
}

/// A transport send behind an [`ActiveTransfer`].
struct ObservedTransfer {
    transfer: ActiveTransfer,
    /// The newest update: the handle gives each one away once.
    seen: Option<(u64, u64)>,
    /// What the transport itself returned to the worker.
    returned: Arc<Mutex<Option<Result<SendReport, NativeTransferError>>>>,
}

/// A running send behind one of the handles.
enum Sending {
    Operation(Box<NativeSendOperation>),
    Transfer(Box<ObservedTransfer>),
}

impl Sending {
    fn open(
        handle: Handle,
        cx: &Cx,
        client: &NativeTransferClient,
        remote: SocketAddr,
        source: PathBuf,
    ) -> Self {
        let scope = cx.scope();
        match handle {
            Handle::Operation => Self::Operation(Box::new(
                client
                    .open_send_path(cx, &scope, remote, source)
                    .expect("admit the send"),
            )),
            Handle::Transfer => {
                let id = TransferId::new("held-send");
                let returned = Arc::new(Mutex::new(None));
                let (client, worker_id) = (client.clone(), id.clone());
                let worker_returned = Arc::clone(&returned);
                let transfer = ActiveTransfer::spawn_worker(
                    cx,
                    &scope,
                    id,
                    TransferOptions::default(),
                    move |child, reporter| async move {
                        let at = |phase, bytes_transferred, total_bytes| TransferProgress {
                            transfer_id: worker_id.clone(),
                            bytes_transferred,
                            total_bytes,
                            speed_bytes_per_sec: 0,
                            eta_ms: None,
                            phase,
                            active_paths: 1,
                            repair_symbols_active: false,
                        };
                        let sent = client
                            .send_path_with_progress(&child, remote, &source, |seen| {
                                let _ = reporter.report(at(
                                    TransferPhase::DataTransfer,
                                    seen.raw_bytes_queued,
                                    seen.total_raw_bytes,
                                ));
                            })
                            .await;
                        let outcome = match &sent {
                            Ok(report) => AtpOutcome::Ok(at(
                                TransferPhase::Completed,
                                report.bytes_sent,
                                report.bytes_sent,
                            )),
                            Err(NativeTransferError::Transport(QuicTransportError::Cancelled)) => {
                                AtpOutcome::Cancelled(
                                    child.cancel_reason().expect("only a request cancels"),
                                )
                            }
                            // Every other failure here is a peer that has fallen silent.
                            Err(_) => AtpOutcome::Err(AtpError::Transport(
                                TransportError::ConnectionTimeout,
                            )),
                        };
                        *worker_returned.lock().unwrap() = Some(sent);
                        outcome
                    },
                )
                .expect("admit the worker");
                Self::Transfer(Box::new(ObservedTransfer {
                    transfer,
                    seen: None,
                    returned,
                }))
            }
        }
    }

    /// The newest counter of queued bytes and the file's size. Afterwards the
    /// handle has no progress left to give.
    async fn progress(&mut self) -> Option<(u64, u64)> {
        match self {
            Self::Operation(operation) => operation
                .progress()
                .map(|seen| (seen.raw_bytes_queued, seen.total_raw_bytes)),
            Self::Transfer(observed) => {
                while let Some(Some(update)) =
                    poll_once(observed.transfer.next_progress_snapshot()).await
                {
                    let seen = update.progress;
                    observed.seen = Some((seen.bytes_transferred, seen.total_bytes));
                }
                observed.seen
            }
        }
    }

    /// Whether the handle calls the send over, when asked and when awaited.
    async fn is_over(&mut self) -> bool {
        match self {
            Self::Operation(operation) => {
                operation.terminal().is_some() || poll_once(operation.finish()).await.is_some()
            }
            Self::Transfer(observed) => {
                observed.transfer.is_complete().await
                    || poll_once(observed.transfer.wait_for_terminal())
                        .await
                        .is_some()
            }
        }
    }

    async fn cancel(&mut self) {
        match self {
            Self::Operation(operation) => {
                let reason = CancelReason::user("cancelled before its receipt");
                let terminal = operation.cancel_and_wait(reason.clone()).await;
                match &terminal.join {
                    Ok(()) => {}
                    Err(JoinError::Cancelled(actual)) => assert_eq!(actual, &reason),
                    Err(other) => panic!("a cancelled send ended with {other:?}"),
                }
            }
            Self::Transfer(observed) => {
                assert!(matches!(
                    observed.transfer.cancel().await,
                    AtpOutcome::Ok(())
                ));
            }
        }
    }

    /// Awaits the end and returns what the transport returned, its error as
    /// text. The handle itself must report the same kind of end.
    async fn end(&mut self, cx: &Cx) -> Result<SendReport, String> {
        let as_text = |returned: &Result<SendReport, NativeTransferError>| match returned {
            Ok(report) => Ok(report.clone()),
            Err(error) => Err(error.to_string()),
        };
        match self {
            Self::Operation(operation) => {
                let terminal = asupersync::time::timeout(cx.now(), HANG, operation.finish())
                    .await
                    .expect("the send never ended");
                let returned = terminal
                    .outcome
                    .as_ref()
                    .expect("the operation keeps what the transport returned");
                assert!(
                    returned.is_err() || terminal.join.is_ok(),
                    "a confirmed send with a failed join: {terminal:?}"
                );
                as_text(returned)
            }
            Self::Transfer(observed) => {
                let returned = Arc::clone(&observed.returned);
                let terminal = asupersync::time::timeout(
                    cx.now(),
                    HANG,
                    observed.transfer.wait_for_terminal(),
                )
                .await
                .expect("the send never ended");
                let returned = as_text(
                    returned
                        .lock()
                        .unwrap()
                        .as_ref()
                        .expect("a terminal transfer whose transport has not returned"),
                );
                match (&returned, &terminal.outcome) {
                    (Ok(report), AtpOutcome::Ok(progress)) => {
                        assert_eq!(progress.bytes_transferred, report.bytes_sent);
                    }
                    (Err(_), AtpOutcome::Err(_) | AtpOutcome::Cancelled(_)) => {}
                    other => panic!("the handle and its transport disagree: {other:?}"),
                }
                returned
            }
        }
    }

    /// The end stays visible, however often the handle is asked and although
    /// all progress has been taken. `ActiveTransfer` also names it once in a
    /// last update.
    async fn assert_end_is_kept(&mut self, cx: &Cx, ended: &Result<SendReport, String>) {
        for _ in 0..3 {
            self.progress().await;
            assert!(self.is_over().await);
            let again = self.end(cx).await;
            assert_eq!(format!("{again:?}"), format!("{ended:?}"));
        }
        if let Self::Transfer(observed) = self {
            let last = observed.transfer.next_progress().await;
            let expected = match ended {
                Ok(_) => TransferPhase::Completed,
                Err(error) if error == "transfer cancelled" => TransferPhase::Cancelled,
                Err(_) => TransferPhase::Failed,
            };
            assert_eq!(last.map(|last| last.phase), Some(expected));
            assert!(observed.transfer.next_progress().await.is_none());
            assert!(observed.transfer.is_complete().await);
        }
    }
}

/// A real send to a real receiver, through a [`Relay`] that holds it.
struct HeldSend {
    name: String,
    stage: Stage,
    file: Vec<u8>,
    destination: PathBuf,
    sender: NativeTransferClient,
    sending: Sending,
    receiver: NativeTransferClient,
    receive: NativeReceiveTask,
    relay: Relay,
    started: Instant,
}

impl HeldSend {
    /// Each side gives up once it has heard nothing from the other for `silence`.
    async fn open(cx: &Cx, handle: Handle, stage: Stage, silence: Duration) -> Self {
        let root = fixture("held-send");
        let file = stage.file();
        let source = root.join("payload.bin");
        std::fs::write(&source, &file).unwrap();
        let destination = root.join("received");
        let limited = |mut config: QuicConfig| {
            config.chunk_size = 64 * 1024;
            config.idle_timeout = silence;
            config
        };
        let handshake = Duration::from_secs(20);
        let sender = native_client(
            "held-send-sender",
            limited(sender_config("localhost", handshake)),
            1,
        );
        let receiver = native_client("held-send-receiver", limited(receiver_config(handshake)), 1);
        let bound = receiver
            .bind_receiver(
                cx,
                "127.0.0.1:0".parse().unwrap(),
                destination.clone(),
                QuicReceiveOptions::default(),
            )
            .await
            .expect("bind the receiver");
        let relay = Relay::spawn(bound.local_addr(), Some(stage.hold()));
        let receive = bound.spawn(cx, &cx.scope()).expect("admit the receiver");
        let sending = Sending::open(handle, cx, &sender, relay.addr, source);
        Self {
            name: format!("{handle:?}, {stage:?}"),
            stage,
            file,
            destination,
            sender,
            sending,
            receiver,
            receive,
            relay,
            started: Instant::now(),
        }
    }

    fn size(&self) -> u64 {
        u64::try_from(self.file.len()).unwrap()
    }

    fn is_published(&self) -> bool {
        std::fs::read(self.destination.join("payload.bin")).is_ok_and(|found| found == self.file)
    }

    /// Waits until the relay holds the send where its stage says.
    async fn reached(&mut self, cx: &Cx) {
        let size = self.size();
        let mut at_publication = None;
        loop {
            let name = &self.name;
            assert!(!self.sending.is_over().await, "{name}: over too early");
            let seen = self.sending.progress().await;
            let held = self.relay.held();
            assert!(
                self.started.elapsed() < HANG,
                "{name}: not reached, progress {seen:?}, {held} packets held"
            );
            let there = match self.stage {
                Stage::Start => held > 0,
                Stage::Midway => held > 0 && seen.is_some_and(|(queued, _)| queued > 0),
                // The relay has kept back what the receiver sent after it had published.
                Stage::Receipt => {
                    seen == Some((size, size))
                        && self.is_published()
                        && held > *at_publication.get_or_insert(held)
                }
            };
            if there {
                return;
            }
            asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
        }
    }

    /// While the relay holds the send its handle calls it running, however
    /// often it is asked, with all progress taken and even with a full counter.
    async fn assert_not_over(&mut self, cx: &Cx) {
        let size = self.size();
        for _ in 0..100 {
            let name = &self.name;
            assert!(
                !self.sending.is_over().await,
                "{name}: called over without a receipt"
            );
            let seen = self.sending.progress().await;
            let fits = match self.stage {
                Stage::Start => seen.is_none(),
                Stage::Midway => {
                    seen.is_some_and(|(queued, total)| queued < total && total == size)
                }
                Stage::Receipt => seen == Some((size, size)),
            };
            assert!(fits, "{name}: progress {seen:?} of {size}");
            asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
        }
        assert_eq!(self.sender.active_transfers(), 1);
        assert_eq!(self.receiver.active_transfers(), 1);
    }

    /// Awaits both sides, checks that neither has left anything behind, and
    /// prints one row.
    async fn finish(mut self, cx: &Cx) -> (Result<SendReport, String>, Result<(), String>) {
        let sent = self.sending.end(cx).await;
        let sender_ms = self.started.elapsed().as_millis();
        self.sending.assert_end_is_kept(cx, &sent).await;
        let received = asupersync::time::timeout(cx.now(), HANG, self.receive.join(cx))
            .await
            .expect("the receiver never ended");
        let received = match received {
            Ok(Ok(report)) => {
                assert!(report.committed);
                assert_eq!(report.bytes_received, self.size());
                assert_content(&report, &self.destination, "payload.bin", &self.file);
                if let Ok(sent) = &sent {
                    assert!(sent.receipt.committed && sent.receipt.sha_ok);
                    assert!(sent.receipt.merkle_ok);
                    assert_eq!(sent.transfer_id, report.transfer_id);
                    assert_eq!(sent.receipt.bytes_received, report.bytes_received);
                }
                Ok(())
            }
            Ok(Err(error)) => Err(error.to_string()),
            Err(error) => Err(error.to_string()),
        };
        let left: Vec<_> = std::fs::read_dir(&self.destination)
            .into_iter()
            .flatten()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        println!(
            "E2E_ROW {}",
            serde_json::json!({
                "schema_version": 1,
                "bead_id": "asupersync-bi2462.54",
                "scenario_id": "held-send",
                "step": self.name,
                "commit": std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned()),
                "duration_ms": u64::try_from(self.started.elapsed().as_millis()).ok(),
                "sender_ms": u64::try_from(sender_ms).ok(),
                "file_bytes": self.size(),
                "sender_bytes_passed_on": self.relay.sent.load(Ordering::Relaxed),
                "packets_held": self.relay.held(),
                "merkle_root": sent.as_ref().ok().map(|report| &report.merkle_root_hex),
                "sender": sent.as_ref().err().map_or("confirmed", String::as_str),
                "receiver": received.as_ref().err().map_or("published", String::as_str),
                "left_in_destination": &left,
            })
        );
        let expected: &[&str] = if received.is_ok() {
            &["payload.bin"]
        } else {
            &[]
        };
        assert_eq!(left, expected, "{}: staging was left behind", self.name);
        assert_eq!(self.sender.active_transfers(), 0);
        assert_eq!(self.receiver.active_transfers(), 0);
        (sent, received)
    }
}

/// Runs `case` with both handles at once, each in a runtime of its own.
fn on_both_handles(case: impl Fn(Handle) + Sync) {
    std::thread::scope(|threads| {
        for handle in [Handle::Operation, Handle::Transfer] {
            let case = &case;
            threads.spawn(move || case(handle));
        }
    });
}

/// Bead asupersync-bi2462.54. Progress is never a result: no handle calls a
/// send over while its first packet, the middle of its file, or the receipt
/// for a file that is already published is held back. Once the relay lets go,
/// the same send ends with the peer's receipt.
#[test]
fn native_sdk_a_held_send_is_not_over_until_the_peer_confirms_it() {
    on_both_handles(|handle| {
        for (workers, stage) in [(1, Stage::Start), (2, Stage::Midway), (1, Stage::Receipt)] {
            run_native(workers, async move {
                let cx = Cx::current().unwrap();
                let mut send = HeldSend::open(&cx, handle, stage, Duration::from_secs(20)).await;
                send.reached(&cx).await;
                send.assert_not_over(&cx).await;
                send.relay.release();
                let (sent, received) = send.finish(&cx).await;
                sent.expect("the receipt arrives after the release");
                received.expect("the receiver publishes");
            });
        }
    });
}

/// The older call, which takes the handle, waits for the same end: neither the
/// emptied queue of updates nor the full counter in the last one is enough.
#[test]
fn native_sdk_wait_for_completion_stays_pending_until_the_peer_confirms() {
    run_native(2, async {
        let cx = Cx::current().unwrap();
        let silence = Duration::from_secs(20);
        let mut send = HeldSend::open(&cx, Handle::Transfer, Stage::Receipt, silence).await;
        send.reached(&cx).await;
        let size = send.size();
        let HeldSend {
            sending: Sending::Transfer(observed),
            mut receive,
            relay,
            ..
        } = send
        else {
            unreachable!("opened as a transfer");
        };
        let mut completion = Box::pin(observed.transfer.wait_for_completion());
        for _ in 0..100 {
            let early = poll_once(&mut completion).await;
            assert!(early.is_none(), "completed without a receipt: {early:?}");
            asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
        }
        relay.release();
        let completed = asupersync::time::timeout(cx.now(), HANG, completion)
            .await
            .expect("the transfer never completed")
            .expect("a completed transfer has a last progress");
        assert_eq!(completed.phase, TransferPhase::Completed);
        assert_eq!(completed.bytes_transferred, size);
        let received = receive.join(&cx).await.unwrap();
        assert!(received.expect("the receiver publishes").committed);
    });
}

/// The receiver has published the file, but its receipt never arrives. The
/// sender says so once it has heard nothing for its time limit. It neither
/// reports a success nor waits for ever, and the published file stays.
#[test]
fn native_sdk_a_lost_receipt_is_an_error_although_the_file_is_published() {
    on_both_handles(|handle| {
        run_native(2, async move {
            let cx = Cx::current().unwrap();
            let silence = Duration::from_secs(5);
            let mut send = HeldSend::open(&cx, handle, Stage::Receipt, silence).await;
            send.reached(&cx).await;
            let (sent, received) = send.finish(&cx).await;
            let error = sent.expect_err("no receipt has arrived");
            assert!(
                error.starts_with(
                    "native QUIC error: transport timeout during receive stream-source proof \
                     after 5s (source_stream_proof_timeout:"
                ),
                "{handle:?}: {error}"
            );
            received.expect("the file is published");
        });
    });
}

/// The peer disappears with part of the file. The sender ends with a timeout,
/// and the receiver leaves no partial file.
#[test]
fn native_sdk_a_peer_that_disappears_midway_ends_the_send_with_a_timeout() {
    on_both_handles(|handle| {
        run_native(2, async move {
            let cx = Cx::current().unwrap();
            let silence = Duration::from_secs(5);
            let mut send = HeldSend::open(&cx, handle, Stage::Midway, silence).await;
            send.reached(&cx).await;
            send.receive
                .abort_with_reason(CancelReason::user("the peer disappears"));
            let (sent, received) = send.finish(&cx).await;
            let error = sent.expect_err("the peer has gone");
            assert!(
                error.starts_with("[ASUP-E804] transport timeout during ")
                    && error.ends_with(" after 5s"),
                "{handle:?}: {error}"
            );
            received.expect_err("the peer was stopped");
        });
    });
}

/// A cancel between the publication and the receipt is neither a success nor
/// a rollback: the sender ends as cancelled, and the published file stays.
#[test]
fn native_sdk_a_cancel_before_the_receipt_is_neither_a_success_nor_a_rollback() {
    on_both_handles(|handle| {
        run_native(1, async move {
            let cx = Cx::current().unwrap();
            let silence = Duration::from_secs(5);
            let mut send = HeldSend::open(&cx, handle, Stage::Receipt, silence).await;
            send.reached(&cx).await;
            send.sending.cancel().await;
            let (sent, received) = send.finish(&cx).await;
            let error = sent.expect_err("cancelled before its receipt");
            assert_eq!(error, "transfer cancelled", "{handle:?}");
            received.expect("the file is published");
        });
    });
}

/// How [`counted_transfer`] sends.
#[cfg(feature = "zstd")]
#[derive(Clone, Copy, Debug)]
enum Route {
    SendPath,
    SpawnSendPath,
    /// `send_buffer` with the source's bytes, spooled beside the source.
    Upload,
}

/// A transfer from a client made with `options`, through a [`Relay`]; returns
/// both reports and the sender's wire bytes.
#[cfg(feature = "zstd")]
async fn counted_transfer(
    source: PathBuf,
    destination: PathBuf,
    options: QuicSendOptions,
    route: Route,
) -> (SendReport, ReceiveReport, u64) {
    let cx = Cx::current().expect("native root context");
    let timeout = Duration::from_secs(20);
    let mut send_config = sender_config("localhost", timeout);
    send_config.chunk_size = 64 * 1024;
    let mut receive_config = receiver_config(timeout);
    receive_config.chunk_size = 64 * 1024;
    let sender = AtpSdk::new_in_process(SessionConfig {
        local_peer: PeerId::from_label("native-sdk-compressing-sender"),
        max_concurrent_transfers: 1,
        ..SessionConfig::default()
    })
    .native_transfers_with_send_options(send_config, options)
    .expect("explicit native client configuration");
    assert_eq!(sender.send_options(), options);
    let receiver_client = native_client("native-sdk-receiver", receive_config, 1);
    let receiver = receiver_client
        .bind_receiver(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            destination,
            QuicReceiveOptions::default(),
        )
        .await
        .expect("bind actual receiver before advertising its address");
    let proxy = Relay::spawn(receiver.local_addr(), None);
    let progress = Arc::new(Mutex::new(ObservedProgress::default()));
    let observed = Arc::clone(&progress);
    let observe = move |snapshot| observed.lock().unwrap().record(snapshot);
    let (sent, received) = match route {
        Route::SendPath => {
            zip(
                sender.send_path_with_progress(&cx, proxy.addr, &source, observe),
                receiver.receive(&cx),
            )
            .await
        }
        Route::SpawnSendPath => {
            let scope = cx.scope();
            let mut receive = receiver.spawn(&cx, &scope).expect("admit receiver child");
            let mut send = sender
                .spawn_send_path_with_progress(&cx, &scope, proxy.addr, source, observe)
                .expect("admit sender child");
            let (sent, received) = zip(send.join(&cx), receive.join(&cx)).await;
            (
                sent.expect("sender must reach canonical join"),
                received.expect("receiver must reach canonical join"),
            )
        }
        Route::Upload => {
            let data = std::fs::read(&source).unwrap();
            let spool = source.with_file_name("spool");
            std::fs::create_dir(&spool).unwrap();
            let name = source.file_name().unwrap().to_str().unwrap();
            let (upload, received) = zip(
                sender.send_buffer(
                    &cx,
                    proxy.addr,
                    NativeUploadOptions::new(spool, name),
                    &data,
                ),
                receiver.receive(&cx),
            )
            .await;
            assert!(upload.cleanup_error.is_none(), "{upload:?}");
            let sent = upload
                .outcome
                .unwrap_or_else(|error| panic!("upload: {error:?}"));
            (Ok(sent), received)
        }
    };
    let sent = sent.expect("actual sender must receive verified commit proof");
    let received = received.expect("actual receiver must publish verified files");
    assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
    assert!(received.committed);
    if !matches!(route, Route::Upload) {
        progress.lock().unwrap().assert_streamed(sent.bytes_sent);
    }
    (sent, received, proxy.sent.load(Ordering::Relaxed))
}

/// A client made with send options sends with them (br-asupersync-t1fblr.18).
/// Offering zstd, a compressible file crosses the wire in a fraction of its
/// size, through send_path, spawn_send_path and an upload. The default
/// client sends it raw. Every run commits the exact bytes, and both reports
/// count raw bytes.
#[cfg(feature = "zstd")]
#[test]
fn native_sdk_send_options_compress_the_source_stream() {
    let words = [
        "region ",
        "obligation ",
        "cancel ",
        "scope ",
        "budget ",
        "trace\n",
    ];
    let mut state = 7_u64;
    let mut text = Vec::with_capacity(256 * 1024);
    while text.len() < 256 * 1024 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        text.extend_from_slice(
            words[usize::try_from(state >> 61).unwrap() % words.len()].as_bytes(),
        );
    }
    text.truncate(256 * 1024);
    let len = u64::try_from(text.len()).unwrap();
    let zstd = QuicSendOptions::new().with_compression(CompressionMode::Zstd);
    let mut wire = Vec::new();
    for (label, options, route) in [
        ("zstd, send_path", zstd, Route::SendPath),
        ("zstd, spawn_send_path", zstd, Route::SpawnSendPath),
        ("zstd, upload", zstd, Route::Upload),
        ("default options", QuicSendOptions::new(), Route::SendPath),
    ] {
        let root = fixture("compress");
        let source = root.join("words.txt");
        std::fs::write(&source, &text).unwrap();
        let destination = root.join("received");
        let receive_root = destination.clone();
        let (sent, received, on_wire) =
            run_native(2, counted_transfer(source, receive_root, options, route));
        assert_eq!(sent.bytes_sent, len, "{label}: reports count raw bytes");
        assert_eq!(
            received.bytes_received, len,
            "{label}: reports count raw bytes"
        );
        assert_content(&received, &destination, "words.txt", &text);
        wire.push((label, on_wire));
    }
    // Every route that offered zstd, so a failure names all of them.
    let uncompressed: Vec<_> = wire[..3]
        .iter()
        .filter(|(_, on_wire)| *on_wire >= len / 3)
        .collect();
    assert!(
        uncompressed.is_empty(),
        "not compressed, as (route, wire bytes) for {len}: {uncompressed:?}"
    );
    let (label, on_wire) = wire[3];
    assert!(on_wire > len, "{label}: {on_wire} wire bytes for {len}");
}

#[path = "atp_native_sdk/uploads.rs"]
mod upload_cases;

#[path = "atp_native_sdk/writer.rs"]
mod writer_cases;
