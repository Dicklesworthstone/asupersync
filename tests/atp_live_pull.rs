//! Destination-initiated downloads over real native TCP and mutual TLS.
//! Public test-only identities are used; filesystem fixtures are retained.
#![cfg(all(
    feature = "tls",
    feature = "test-internals",
    not(target_arch = "wasm32")
))]

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use asupersync::net::atp::sdk::native_auth::live::commit::{
    LiveStreamCommitError, LiveStreamCommitSink,
};
use asupersync::net::atp::sdk::native_auth::live::pull::{
    LIVE_PULL_ALPN, LivePullClient, LivePullServer,
};
use asupersync::net::atp::sdk::native_auth::live::{
    LIVE_STREAM_ALPN, LiveStreamConfig, LiveStreamError, LiveStreamReceipt,
};
use asupersync::net::atp::sdk::{
    AtpSdk, NativeClientAuthorization, NativeClientCertificateId, NativeTlsIdentity, SessionConfig,
};
use asupersync::runtime::{JoinError, RuntimeBuilder, yield_now};
use asupersync::types::CancelReason;
use futures_lite::future::zip;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

fn fixtures() -> serde_json::Value {
    serde_json::from_str(include_str!("fixtures/atp_native_auth_identities.json")).unwrap()
}
fn cert(name: &str) -> CertificateDer<'static> {
    let fixtures = fixtures();
    let text = if name == "ca" {
        &fixtures["ca"]
    } else {
        &fixtures["identities"][name]["certificate"]
    };
    CertificateDer::pem_reader_iter(&mut io::BufReader::new(text.as_str().unwrap().as_bytes()))
        .next()
        .unwrap()
        .unwrap()
}
fn key(name: &str) -> PrivateKeyDer<'static> {
    let fixtures = fixtures();
    let text = fixtures["identities"][name]["key"].as_str().unwrap();
    PrivateKeyDer::pem_reader_iter(&mut io::BufReader::new(text.as_bytes()))
        .next()
        .unwrap()
        .unwrap()
}
fn identity(name: &str) -> NativeTlsIdentity {
    NativeTlsIdentity::new(vec![cert(name)], key(name)).unwrap()
}
fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(cert("ca")).unwrap();
    roots
}
fn authorization() -> NativeClientAuthorization {
    NativeClientAuthorization::new(
        roots(),
        [NativeClientCertificateId::from_certificate(&cert("allowed"))],
    )
    .unwrap()
}
fn sdk() -> AtpSdk {
    AtpSdk::new_in_process(SessionConfig {
        max_concurrent_transfers: 1,
        ..SessionConfig::default()
    })
}
fn config(epoch_bytes: usize, max_bytes: u64) -> LiveStreamConfig {
    let mut config = LiveStreamConfig::default();
    config.epoch_bytes = epoch_bytes;
    config.max_bytes = max_bytes;
    config.operation_timeout = Duration::from_secs(5);
    config
}
fn client_with(name: &'static str, client: &str, config: LiveStreamConfig) -> LivePullClient {
    sdk()
        .live_pull_client(
            config,
            ServerName::try_from(name).unwrap(),
            roots(),
            identity(client),
        )
        .unwrap()
}
fn client(config: LiveStreamConfig) -> LivePullClient {
    client_with("localhost", "allowed", config)
}
fn server(config: LiveStreamConfig) -> LivePullServer {
    sdk()
        .live_pull_server(config, identity("server"), authorization())
        .unwrap()
}
fn run<T: Send + 'static>(workers: usize, future: impl Future<Output = T> + Send + 'static) -> T {
    let builder = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .with_sharded_state(true)
    };
    let runtime = builder.blocking_threads(1, 2).build().unwrap();
    let future: Pin<Box<dyn Future<Output = T> + Send>> = Box::pin(future);
    let value = runtime.block_on(runtime.handle().spawn(future));
    let start = Instant::now();
    while !runtime.is_quiescent() {
        assert!(start.elapsed() < Duration::from_secs(5), "children must drain");
        runtime.block_on(yield_now());
    }
    assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
    assert!(
        runtime
            .task_inspector(Default::default())
            .list_tasks()
            .is_empty()
    );
    assert!(runtime.shutdown_timeout(Duration::from_secs(5)));
    value
}
async fn witnessed(cx: &Cx, test: impl Fn() -> bool) {
    asupersync::time::timeout(cx.now(), Duration::from_secs(5), async {
        while !test() {
            yield_now().await;
        }
    })
    .await
    .expect("required native causal witness was not reached");
}
fn wake(waiter: &Mutex<Option<Waker>>) {
    let waker = waiter.lock().unwrap().take();
    if let Some(waker) = waker {
        waker.wake();
    }
}

#[derive(Default)]
struct Delivery {
    bytes: Mutex<Vec<u8>>,
    reads: AtomicUsize,
    flush_waiting: AtomicBool,
    flush_released: AtomicBool,
    flush_waker: Mutex<Option<Waker>>,
    eof_waiting: AtomicBool,
    eof_released: AtomicBool,
    eof: AtomicBool,
    source_waker: Mutex<Option<Waker>>,
}
struct GatedSource {
    delivery: Arc<Delivery>,
    data: &'static [u8],
}
impl AsyncRead for GatedSource {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.delivery.reads.fetch_add(1, Ordering::SeqCst);
        if !self.data.is_empty() {
            let count = buffer.remaining().min(self.data.len());
            buffer.put_slice(&self.data[..count]);
            self.data = &self.data[count..];
            return Poll::Ready(Ok(()));
        }
        *self.delivery.source_waker.lock().unwrap() = Some(cx.waker().clone());
        self.delivery.eof_waiting.store(true, Ordering::SeqCst);
        if !self.delivery.eof_released.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        self.delivery.eof.store(true, Ordering::SeqCst);
        Poll::Ready(Ok(()))
    }
}
struct GatedSink(Arc<Delivery>);
impl AsyncWrite for GatedSink {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let count = bytes.len().min(2);
        self.0
            .bytes
            .lock()
            .unwrap()
            .extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        *self.0.flush_waker.lock().unwrap() = Some(cx.waker().clone());
        self.0.flush_waiting.store(true, Ordering::SeqCst);
        if self.0.flush_released.load(Ordering::SeqCst) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("pull must not shut down a caller-selected sink");
    }
}

#[test]
fn pull_delivers_before_eof_and_preserves_source_cancellation_after_a_flushed_prefix() {
    for workers in [1, 2] {
        for cancel_source in [false, true] {
            run(workers, async move {
                let cx = Cx::current().unwrap();
                let scope = cx.scope();
                let server = server(config(8, 100));
                let client = client(config(4, 100));
                let listener = server
                    .bind(&cx, "127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let address = listener.local_addr().unwrap();
                let delivery = Arc::new(Delivery::default());
                let mut serving = listener
                    .spawn_serve_reader(
                        &cx,
                        &scope,
                        GatedSource {
                            delivery: Arc::clone(&delivery),
                            data: b"data",
                        },
                    )
                    .unwrap();
                let mut downloading = client
                    .spawn_download_into(&cx, &scope, address, GatedSink(Arc::clone(&delivery)))
                    .unwrap();
                witnessed(&cx, || delivery.flush_waiting.load(Ordering::SeqCst)).await;
                assert_eq!(*delivery.bytes.lock().unwrap(), b"data");
                assert_eq!(delivery.reads.load(Ordering::SeqCst), 1);
                assert!(!delivery.eof_waiting.load(Ordering::SeqCst));
                assert!(!serving.is_finished() && !downloading.is_finished());
                delivery.flush_released.store(true, Ordering::SeqCst);
                wake(&delivery.flush_waker);
                witnessed(&cx, || delivery.eof_waiting.load(Ordering::SeqCst)).await;
                assert!(!delivery.eof.load(Ordering::SeqCst));
                assert_eq!((server.active_streams(), client.active_streams()), (1, 1));
                let reason = CancelReason::user("cancel parked pull source");
                if cancel_source {
                    serving.abort_with_reason(reason.clone());
                } else {
                    delivery.eof_released.store(true, Ordering::SeqCst);
                    wake(&delivery.source_waker);
                }
                let served = serving
                    .join(&cx)
                    .await
                    .expect("acknowledged source report survives");
                let received = downloading.join(&cx).await.unwrap();
                assert_eq!(served.prefix.as_ref().unwrap().bytes, 4);
                assert_eq!(received.prefix.as_ref().unwrap().bytes, 4);
                assert_eq!(received.sink_written_bytes, 4);
                if cancel_source {
                    assert!(matches!(
                        served.outcome,
                        Err(LiveStreamError::Cancelled(Some(actual))) if actual == reason
                    ));
                    assert!(received.outcome.is_err());
                    assert!(!delivery.eof.load(Ordering::SeqCst));
                } else {
                    let receipt = served.outcome.unwrap();
                    assert_eq!(receipt, received.outcome.unwrap());
                    assert_eq!(receipt.prefix.epochs, 1);
                    let hash: [u8; 32] = Sha256::digest(b"data").into();
                    assert_eq!(receipt.source_sha256, hash);
                }
                assert_eq!((server.active_streams(), client.active_streams()), (0, 0));
            });
        }
    }
}

struct CountedSource(Arc<AtomicUsize>);
impl AsyncRead for CountedSource {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let count = buffer.remaining().min(6);
        buffer.put_slice(&b"secret"[..count]);
        Poll::Ready(Ok(()))
    }
}

#[test]
fn pull_authentication_and_live_allowlist_updates_precede_source_and_sink_io() {
    for (name, certificate, revoke) in [
        ("localhost", "unlisted", false),
        ("wrong.example", "allowed", false),
        ("localhost", "allowed", true),
    ] {
        run(1, async move {
            let cx = Cx::current().unwrap();
            let policy = authorization();
            let server = sdk()
                .live_pull_server(config(4, 100), identity("server"), policy.clone())
                .unwrap();
            let client = client_with(name, certificate, config(4, 100));
            let listener = server
                .bind(&cx, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            if revoke {
                policy.replace_allowed([]).unwrap();
            }
            let reads = Arc::new(AtomicUsize::new(0));
            let mut sink = Vec::new();
            let (served, received) = zip(
                listener.serve_reader(&cx, CountedSource(Arc::clone(&reads))),
                client.download_into(&cx, address, &mut sink),
            )
            .await;
            assert!(served.outcome.is_err() && received.outcome.is_err());
            assert!(
                matches!(served.outcome, Err(LiveStreamError::Tls(_)))
                    || matches!(received.outcome, Err(LiveStreamError::Tls(_))),
                "refusal must reach TLS, not pass via a timeout"
            );
            assert_eq!(reads.load(Ordering::SeqCst), 0);
            assert!(sink.is_empty());
            assert!(served.prefix.is_none() && received.prefix.is_none());
            assert_eq!(received.sink_written_bytes, 0);
            assert_eq!((server.active_streams(), client.active_streams()), (0, 0));
        });
    }
}

#[test]
fn pull_requires_client_certificates_and_never_falls_back_to_push_or_missing_alpn() {
    for (certificate, alpn) in [
        (false, Some(LIVE_PULL_ALPN)),
        (true, Some(LIVE_STREAM_ALPN)),
        (true, None),
    ] {
        run(1, async move {
            let cx = Cx::current().unwrap();
            let server = server(config(4, 100));
            let listener = server
                .bind(&cx, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let reads = Arc::new(AtomicUsize::new(0));
            let peer = async {
                let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots());
                let mut tls = if certificate {
                    builder
                        .with_client_auth_cert(vec![cert("allowed")], key("allowed"))
                        .unwrap()
                } else {
                    builder.with_no_client_auth()
                };
                tls.alpn_protocols = alpn.into_iter().map(<[u8]>::to_vec).collect();
                tls.resumption = rustls::client::Resumption::disabled();
                let connector = asupersync::tls::TlsConnector::new(tls);
                let tcp = asupersync::net::TcpStream::connect(address).await.unwrap();
                if let Ok(mut tls) = connector.connect("localhost", tcp).await {
                    let mut bytes = [0; 64];
                    assert!(
                        matches!(tls.read(&mut bytes).await, Ok(0) | Err(_)),
                        "a refused connection must not receive an ATP hello or source bytes"
                    );
                }
            };
            let (_, report) = zip(
                peer,
                listener.serve_reader(&cx, CountedSource(Arc::clone(&reads))),
            )
            .await;
            assert!(matches!(
                report.outcome,
                Err(LiveStreamError::Tls(_))
                    | Err(LiveStreamError::Protocol("live ALPN was not negotiated"))
            ));
            assert!(report.prefix.is_none());
            assert_eq!(reads.load(Ordering::SeqCst), 0);
            assert_eq!(server.active_streams(), 0);
        });
    }
}

#[test]
fn pull_narrows_both_limits_and_requires_finalization_even_for_empty_input() {
    for (length, local_limit, remote_limit) in
        [(0, 0, 32), (8, 8, 32), (9, 8, 32), (5, 8, 4)]
    {
        run(1, async move {
            let cx = Cx::current().unwrap();
            let server = server(config(8, remote_limit));
            let client = client(config(4, local_limit));
            let listener = server
                .bind(&cx, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let input = vec![7; length];
            let mut sink = Vec::new();
            let (served, received) = zip(
                listener.serve_reader(&cx, input.as_slice()),
                client.download_into(&cx, address, &mut sink),
            )
            .await;
            let limit = local_limit.min(remote_limit);
            if length as u64 <= limit {
                let receipt = served.outcome.unwrap();
                assert_eq!(receipt, received.outcome.unwrap());
                assert_eq!(receipt.prefix.bytes, length as u64);
                assert_eq!(receipt.prefix.epochs, (length as u64).div_ceil(4));
                let hash: [u8; 32] = Sha256::digest(&input).into();
                assert_eq!(receipt.source_sha256, hash);
                assert_eq!(sink, input);
            } else {
                assert!(matches!(
                    served.outcome,
                    Err(LiveStreamError::TooLarge(actual)) if actual == limit
                ));
                assert!(received.outcome.is_err());
                assert_eq!(sink.len() as u64, limit);
                assert_eq!(received.sink_written_bytes, limit);
            }
            assert_eq!((server.active_streams(), client.active_streams()), (0, 0));
        });
    }
}

#[test]
fn pull_capacity_precedes_enqueue_and_cancel_before_first_poll_keeps_task_semantics() {
    run(1, async {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let client = client(config(4, 100));
        let remote = "127.0.0.1:9".parse().unwrap();
        let mut queued = client
            .spawn_download_into(&cx, &scope, remote, Vec::new())
            .unwrap();
        assert_eq!(client.active_streams(), 1);
        assert!(matches!(
            client
                .clone()
                .spawn_download_into(&cx, &scope, remote, Vec::new()),
            Err(LiveStreamError::Capacity)
        ));
        queued.abort_with_reason(CancelReason::user("cancel queued download"));
        assert!(matches!(
            queued.join(&cx).await,
            Err(JoinError::Cancelled(_))
        ));
        assert_eq!(client.active_streams(), 0);
        let denied = {
            let _restriction = Cx::push_restriction(asupersync::cx::cap::CapMask::none());
            Cx::current().unwrap()
        };
        let mut sink = Vec::new();
        let report = client.download_into(&denied, remote, &mut sink).await;
        assert!(matches!(
            report.outcome,
            Err(LiveStreamError::MissingCapability)
        ));
        assert!(sink.is_empty());
        let server = server(config(4, 100));
        assert!(matches!(
            server.bind(&denied, "127.0.0.1:0".parse().unwrap()).await,
            Err(LiveStreamError::MissingCapability)
        ));
        let listener = server
            .bind(&cx, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let bound = listener.local_addr().unwrap();
        assert!(matches!(
            server
                .clone()
                .bind(&cx, "127.0.0.1:0".parse().unwrap())
                .await,
            Err(LiveStreamError::Capacity)
        ));
        drop(listener);
        assert_eq!(server.active_streams(), 0);
        let _rebound = std::net::TcpListener::bind(bound).expect("source listener must close");
    });
}

#[derive(Default)]
struct CommitGate {
    entered: AtomicBool,
    released: AtomicBool,
    completed: AtomicUsize,
    polls: AtomicUsize,
    flushes: AtomicUsize,
    waiter: Mutex<Option<Waker>>,
    receipt: Mutex<Option<LiveStreamReceipt>>,
}
impl CommitGate {
    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        wake(&self.waiter);
    }
}
struct Transaction {
    gate: Arc<CommitGate>,
    bytes: Vec<u8>,
    fail: bool,
    done: bool,
}
impl AsyncWrite for Transaction {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        assert!(!self.gate.entered.load(Ordering::SeqCst));
        let count = bytes.len().min(2);
        self.bytes.extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.gate.flushes.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("commit is not implicit shutdown");
    }
}
impl LiveStreamCommitSink for Transaction {
    fn poll_commit(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        receipt: &LiveStreamReceipt,
    ) -> Poll<io::Result<()>> {
        assert!(!self.done, "terminal commit must not be retried");
        assert_eq!(receipt.prefix.bytes, self.bytes.len() as u64);
        let hash: [u8; 32] = Sha256::digest(&self.bytes).into();
        assert_eq!(receipt.source_sha256, hash);
        *self.gate.waiter.lock().unwrap() = Some(cx.waker().clone());
        {
            let mut bound = self.gate.receipt.lock().unwrap();
            if let Some(bound) = bound.as_ref() {
                assert_eq!(bound, receipt);
            } else {
                *bound = Some(receipt.clone());
            }
        }
        self.gate.polls.fetch_add(1, Ordering::SeqCst);
        self.gate.entered.store(true, Ordering::SeqCst);
        if !self.gate.released.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        self.done = true;
        self.gate.completed.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(if self.fail {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        } else {
            Ok(())
        })
    }
}
fn transaction(gate: &Arc<CommitGate>, fail: bool) -> Transaction {
    Transaction {
        gate: Arc::clone(gate),
        bytes: Vec::new(),
        fail,
        done: false,
    }
}

#[test]
fn pull_source_success_waits_for_destination_commit_and_exact_final_proof() {
    for workers in [1, 2] {
        for fail in [false, true] {
            run(workers, async move {
                let cx = Cx::current().unwrap();
                let scope = cx.scope();
                let server = server(config(4, 100));
                let client = client(config(4, 100));
                let listener = server
                    .bind(&cx, "127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let address = listener.local_addr().unwrap();
                let gate = Arc::new(CommitGate::default());
                let mut serving = listener
                    .spawn_serve_reader(&cx, &scope, b"data".as_slice())
                    .unwrap();
                let mut downloading = client
                    .spawn_download_committing(&cx, &scope, address, transaction(&gate, fail))
                    .unwrap();
                witnessed(&cx, || gate.entered.load(Ordering::SeqCst)).await;
                assert!(gate.flushes.load(Ordering::SeqCst) >= 2);
                assert!(!serving.is_finished() && !downloading.is_finished());
                assert_eq!((server.active_streams(), client.active_streams()), (1, 1));
                gate.release();
                let received = downloading.join(&cx).await.unwrap();
                let served = serving.join(&cx).await.unwrap();
                assert_eq!(received.sink_written_bytes, 4);
                assert_eq!(gate.completed.load(Ordering::SeqCst), 1);
                if fail {
                    match received.outcome.unwrap_err() {
                        LiveStreamError::Commit(error) => match *error {
                            LiveStreamCommitError::Unconfirmed {
                                receipt,
                                interruption,
                                source,
                            } => {
                                assert_eq!(receipt.prefix.bytes, 4);
                                assert!(interruption.is_none());
                                assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
                            }
                            other => panic!("incorrect commit evidence: {other:?}"),
                        },
                        other => panic!("commit failure was discarded: {other:?}"),
                    }
                    assert!(served.outcome.is_err());
                } else {
                    assert_eq!(received.outcome.unwrap(), served.outcome.unwrap());
                }
                assert_eq!((server.active_streams(), client.active_streams()), (0, 0));
            });
        }
    }
}

#[test]
fn pull_cancel_during_commit_drains_and_retains_the_application_and_transport_outcomes() {
    for workers in [1, 2] {
        for fail in [false, true] {
            run(workers, async move {
                let cx = Cx::current().unwrap();
                let scope = cx.scope();
                let server = server(config(4, 100));
                let client = client(config(4, 100));
                let listener = server
                    .bind(&cx, "127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let address = listener.local_addr().unwrap();
                let gate = Arc::new(CommitGate::default());
                let mut serving = listener
                    .spawn_serve_reader(&cx, &scope, b"data".as_slice())
                    .unwrap();
                let mut downloading = client
                    .spawn_download_committing(&cx, &scope, address, transaction(&gate, fail))
                    .unwrap();
                witnessed(&cx, || gate.entered.load(Ordering::SeqCst)).await;
                let polls = gate.polls.load(Ordering::SeqCst);
                let reason = CancelReason::user("cancel parked pull commit");
                downloading.abort_with_reason(reason.clone());
                witnessed(&cx, || gate.polls.load(Ordering::SeqCst) > polls).await;
                assert!(!downloading.is_finished());
                assert_eq!(client.active_streams(), 1);
                gate.release();
                let received = downloading
                    .join(&cx)
                    .await
                    .expect("acknowledged cancellation retains the real commit report");
                assert_eq!(received.sink_written_bytes, 4);
                let error = match received.outcome.unwrap_err() {
                    LiveStreamError::Commit(error) => error,
                    other => panic!("commit evidence lost: {other:?}"),
                };
                let cause = match *error {
                    LiveStreamCommitError::CommittedWithoutProof { receipt, source } if !fail => {
                        assert_eq!(receipt.prefix.bytes, 4);
                        source
                    }
                    LiveStreamCommitError::Unconfirmed {
                        receipt,
                        interruption,
                        source,
                    } if fail => {
                        assert_eq!(receipt.prefix.bytes, 4);
                        assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
                        interruption.expect("cancellation must survive a failed commit drain")
                    }
                    other => panic!("incorrect terminal classification: {other:?}"),
                };
                assert!(matches!(
                    *cause,
                    LiveStreamError::Cancelled(Some(actual)) if actual == reason
                ));
                assert_eq!(gate.completed.load(Ordering::SeqCst), 1);
                assert_eq!(client.active_streams(), 0);
                assert!(serving.join(&cx).await.unwrap().outcome.is_err());
                assert_eq!(server.active_streams(), 0);
            });
        }
    }
}

// An independent authenticated server deliberately violates the data protocol;
// production encode/decode helpers cannot agree with each other to pass this test.
struct RawWire {
    stream: asupersync::tls::TlsStream<asupersync::net::TcpStream>,
    codec: asupersync::net::atp::protocol::codec::AtpFrameCodec,
    bytes: asupersync::bytes::BytesMut,
}
impl RawWire {
    fn new(stream: asupersync::tls::TlsStream<asupersync::net::TcpStream>) -> Self {
        assert_eq!(stream.alpn_protocol(), Some(LIVE_PULL_ALPN));
        Self {
            stream,
            codec: asupersync::net::atp::protocol::codec::AtpFrameCodec::new(),
            bytes: asupersync::bytes::BytesMut::new(),
        }
    }
    async fn send(
        &mut self,
        kind: asupersync::net::atp::protocol::frames::FrameType,
        payload: Vec<u8>,
    ) {
        use asupersync::net::atp::protocol::frames::{Frame, ProtocolVersion};
        self.stream
            .write_all(
                &Frame::new(ProtocolVersion::V0, kind, payload)
                    .unwrap()
                    .to_wire_bytes()
                    .unwrap(),
            )
            .await
            .unwrap();
        self.stream.flush().await.unwrap();
    }
    async fn receive(&mut self) -> asupersync::net::atp::protocol::frames::Frame {
        use asupersync::codec::Decoder;
        loop {
            if let Some(frame) = self.codec.decode(&mut self.bytes).unwrap() {
                return frame;
            }
            let mut bytes = [0; 256];
            let count = self.stream.read(&mut bytes).await.unwrap();
            assert!(count > 0, "required peer frame is missing");
            self.bytes.extend_from_slice(&bytes[..count]);
        }
    }
}
fn raw_server_config() -> rustls::ServerConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots()),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert("server")], key("server"))
        .unwrap();
    config.alpn_protocols = vec![LIVE_PULL_ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    config
}

#[test]
fn pull_rejects_forged_epochs_raw_eof_and_final_commitments_before_publication() {
    use asupersync::net::atp::protocol::frames::FrameType;
    for case in ["digest", "final", "eof"] {
        run(1, async move {
            let cx = Cx::current().unwrap();
            let listener = asupersync::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let client = client(config(4, 100));
            let gate = Arc::new(CommitGate::default());
            gate.release();
            let mut sink = transaction(&gate, false);
            let peer = async {
                let acceptor = asupersync::tls::TlsAcceptor::new(raw_server_config());
                let (tcp, _) = listener.accept().await.unwrap();
                let mut wire = RawWire::new(acceptor.accept(tcp).await.unwrap());
                let mut hello = b"ATPLIVE1".to_vec();
                hello.extend_from_slice(&[7; 32]);
                hello.extend_from_slice(&4u32.to_be_bytes());
                hello.extend_from_slice(&100u64.to_be_bytes());
                wire.send(FrameType::Handshake, hello.clone()).await;
                let ack = wire.receive().await;
                assert_eq!(ack.frame_type(), FrameType::HandshakeAck);
                assert_eq!(ack.payload(), hello);
                if case == "eof" {
                    return;
                }
                let mut initial = Sha256::new();
                initial.update(b"asupersync.atp.live.hello.v1");
                initial.update(&hello);
                let mut epoch = vec![0; 16];
                epoch.extend_from_slice(&initial.finalize());
                epoch.extend_from_slice(&Sha256::digest(b"data"));
                epoch.extend_from_slice(b"data");
                if case == "digest" {
                    epoch[83] ^= 1;
                    wire.send(FrameType::ObjectData, epoch).await;
                    return;
                }
                wire.send(FrameType::ObjectData, epoch).await;
                let ack = wire.receive().await;
                assert_eq!(ack.frame_type(), FrameType::Control);
                let mut commitment = ack.payload().to_vec();
                commitment.extend_from_slice(&[0; 32]);
                wire.send(FrameType::ObjectComplete, commitment).await;
            };
            let (_, report) = zip(
                peer,
                client.download_committing(&cx, address, &mut sink),
            )
            .await;
            match case {
                "digest" => assert!(matches!(
                    report.outcome,
                    Err(LiveStreamError::Protocol("epoch digest mismatch"))
                )),
                "final" => assert!(matches!(
                    report.outcome,
                    Err(LiveStreamError::Protocol("wrong final stream commitment"))
                )),
                "eof" => assert!(matches!(
                    report.outcome,
                    Err(LiveStreamError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof
                )),
                _ => unreachable!(),
            }
            assert_eq!(
                report.sink_written_bytes,
                if case == "final" { 4 } else { 0 }
            );
            assert_eq!(
                sink.bytes.as_slice(),
                if case == "final" {
                    b"data".as_slice()
                } else {
                    b"".as_slice()
                }
            );
            assert!(!gate.entered.load(Ordering::SeqCst));
            assert_eq!(gate.completed.load(Ordering::SeqCst), 0);
            assert_eq!(client.active_streams(), 0);
        });
    }
}

#[cfg(unix)]
#[test]
fn pull_publishes_verified_files_and_refuses_to_replace_an_existing_destination() {
    use asupersync::net::atp::sdk::native_auth::live::commit::file::{
        LiveFileSink, LiveFileState,
    };
    use std::os::unix::fs::DirBuilderExt;
    use std::time::{SystemTime, UNIX_EPOCH};
    for workers in [1, 2] {
        run(workers, async move {
            let cx = Cx::current().unwrap();
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let directory = std::env::temp_dir().join(format!(
                "atp-live-pull-{}-{stamp}-{workers}",
                std::process::id(),
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
            let server = server(config(4, 100));
            let client = client(config(4, 100));
            for attempt in 0..2 {
                let listener = server
                    .bind(&cx, "127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let address = listener.local_addr().unwrap();
                let mut sink =
                    LiveFileSink::create(&cx, directory.clone(), "download.bin".into(), 100)
                        .await
                        .unwrap();
                let publication = sink.publication();
                assert_eq!(publication.status().state, LiveFileState::Staged);
                let data = if attempt == 0 {
                    b"verified".as_slice()
                } else {
                    b"replacement".as_slice()
                };
                let (served, received) = zip(
                    listener.serve_reader(&cx, data),
                    client.download_committing(&cx, address, &mut sink),
                )
                .await;
                if attempt == 0 {
                    assert_eq!(received.outcome.unwrap(), served.outcome.unwrap());
                    assert_eq!(publication.status().state, LiveFileState::Durable);
                } else {
                    match received.outcome.unwrap_err() {
                        LiveStreamError::Commit(error) => assert!(matches!(
                            *error,
                            LiveStreamCommitError::Unconfirmed { source, .. }
                            if source.kind() == io::ErrorKind::AlreadyExists
                        )),
                        other => panic!("destination must refuse replacement: {other:?}"),
                    }
                    assert!(served.outcome.is_err());
                    assert_eq!(
                        publication.status().error_kind,
                        Some(io::ErrorKind::AlreadyExists)
                    );
                }
                assert_eq!(
                    std::fs::read(publication.destination_path()).unwrap(),
                    b"verified"
                );
                assert_eq!(std::fs::read(publication.staging_path()).unwrap(), data);
                assert_eq!((server.active_streams(), client.active_streams()), (0, 0));
            }
        });
    }
}
