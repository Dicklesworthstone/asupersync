//! Native ATP client authorization through actual TLS handshakes and file delivery.
//!
//! Identity fixtures are public test-only keys. Tests retain their directories.
//! Negative tests require a TLS fatal-alert witness, not a configuration error
//! or an absent-peer timeout masquerading as an authentication refusal.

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
use asupersync::io::AsyncWriteExt;
use asupersync::net::atp::protocol::{
    CapabilityAction, CapabilityGrant, CapabilityGrantId, CapabilityScope, PeerId,
    SessionContextKind,
};
use asupersync::net::atp::sdk::native::NativeUploadOptions;
use asupersync::net::atp::sdk::native_auth::MAX_NATIVE_AUTHORIZED_CLIENTS;
use asupersync::net::atp::sdk::{
    AtpSdk, NativeAuthenticationError, NativeClientAuthorization, NativeClientCertificateId,
    NativeTlsIdentity, NativeTransferClient, NativeTransferError, SessionConfig, SessionOptions,
};
use asupersync::net::atp::transport_quic::native_link::QuicClientTls;
use asupersync::net::atp::transport_quic::{
    QuicConfig, QuicReceiveOptions, QuicTransportError, ReceiveReport, SendReport,
};
use asupersync::net::quic_native::handshake_driver::{ATP_QUIC_ALPN, client_config};
use asupersync::runtime::RuntimeBuilder;
use asupersync::types::CancelReason;
use futures_lite::future::zip;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

#[path = "support/test_dir.rs"]
mod test_dir;
use test_dir::TestDir;

#[derive(Deserialize)]
struct PemIdentity {
    certificate: String,
    key: String,
}

#[derive(Deserialize)]
struct Fixtures {
    ca: String,
    identities: BTreeMap<String, PemIdentity>,
}

fn fixtures() -> &'static Fixtures {
    static FIXTURES: OnceLock<Fixtures> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        serde_json::from_str(include_str!("fixtures/atp_native_auth_identities.json"))
            .expect("test-only fixture JSON")
    })
}

fn certificate(pem: &str) -> CertificateDer<'static> {
    CertificateDer::pem_reader_iter(&mut std::io::Cursor::new(pem.as_bytes()))
        .next()
        .expect("certificate present")
        .expect("valid fixture PEM")
}

fn leaf(name: &str) -> CertificateDer<'static> {
    certificate(&fixtures().identities[name].certificate)
}

fn key(name: &str) -> PrivateKeyDer<'static> {
    PrivateKeyDer::pem_reader_iter(&mut std::io::Cursor::new(
        fixtures().identities[name].key.as_bytes(),
    ))
    .next()
    .expect("key present")
    .expect("valid fixture key")
}

fn identity(name: &str) -> NativeTlsIdentity {
    NativeTlsIdentity::new(vec![leaf(name)], key(name)).unwrap()
}

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(certificate(&fixtures().ca)).unwrap();
    roots
}

fn selector(name: &str) -> NativeClientCertificateId {
    NativeClientCertificateId::from_certificate(&leaf(name))
}

fn authorization(names: &[&str]) -> NativeClientAuthorization {
    NativeClientAuthorization::new(roots(), names.iter().map(|name| selector(name))).unwrap()
}

fn sdk() -> AtpSdk {
    // Every sender uses the SAME claimed label. Labels cannot distinguish the
    // authorized certificate, an unlisted CA-valid certificate, or anonymity.
    AtpSdk::new_in_process(SessionConfig {
        local_peer: PeerId::from_label("identical-untrusted-peer-label"),
        max_concurrent_transfers: 1,
        ..SessionConfig::default()
    })
}

fn config() -> QuicConfig {
    QuicConfig {
        chunk_size: 4096,
        max_block_size: 32 * 1024,
        max_transfer_bytes: 1024 * 1024,
        handshake_timeout: Duration::from_secs(3),
        accept_timeout: Duration::from_secs(3),
        idle_timeout: Duration::from_secs(3),
        enable_delta: false,
        ..QuicConfig::default().use_transport_authenticated_symbols()
    }
}

fn sender(name: &str) -> NativeTransferClient {
    sdk()
        .native_sender_with_identity(
            config(),
            ServerName::try_from("localhost").unwrap(),
            roots(),
            identity(name),
        )
        .unwrap()
}

fn receiver(policy: NativeClientAuthorization) -> NativeTransferClient {
    sdk()
        .authorized_native_receiver(config(), identity("server"), policy)
        .unwrap()
}

fn anonymous_sender() -> NativeTransferClient {
    let mut config = config();
    config.client_tls = Some(QuicClientTls {
        server_name: ServerName::try_from("localhost").unwrap(),
        config: client_config(
            vec![certificate(&fixtures().ca)],
            vec![ATP_QUIC_ALPN.to_vec()],
        )
        .unwrap(),
    });
    sdk().native_transfers(config).unwrap()
}

fn fixture(label: &str) -> TestDir {
    let root = TestDir::new(&format!("asupersync-native-auth-{label}-"));
    std::fs::write(root.join("keep"), b"unrelated").unwrap();
    root
}

fn run<T: Send + 'static>(workers: usize, future: impl Future<Output = T> + Send + 'static) -> T {
    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .with_sharded_state(true)
    }
    .build()
    .unwrap();
    let future: Pin<Box<dyn Future<Output = T> + Send>> = Box::pin(future);
    let result = runtime.block_on(runtime.handle().spawn(future));
    // Quiescence must be checked outside the root task that block_on registers.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !runtime.is_quiescent() {
        assert!(
            Instant::now() < deadline,
            "native authentication workers did not drain"
        );
        runtime.block_on(async {
            asupersync::runtime::yield_now().await;
        });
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

type TransferResults = (
    Result<SendReport, NativeTransferError>,
    Result<ReceiveReport, NativeTransferError>,
);

async fn transfer(
    cx: &Cx,
    sender: &NativeTransferClient,
    receiver: &NativeTransferClient,
    source: &Path,
    destination: &Path,
) -> TransferResults {
    let bound = receiver
        .bind_receiver(
            cx,
            "127.0.0.1:0".parse().unwrap(),
            destination,
            QuicReceiveOptions::default(),
        )
        .await
        .unwrap();
    let remote = bound.local_addr();
    let scope = cx.scope();
    let mut receiving = bound.spawn(cx, &scope).unwrap();
    let mut sending = sender.spawn_send_path(cx, &scope, remote, source).unwrap();
    let (sent, received) = zip(sending.join(cx), receiving.join(cx)).await;
    assert_eq!(sender.active_transfers(), 0);
    assert_eq!(receiver.active_transfers(), 0);
    (
        sent.expect("sender canonical join"),
        received.expect("receiver canonical join"),
    )
}

fn assert_delivered(results: TransferResults, expected: &[u8]) {
    let (sent, received) = results;
    let sent = sent.expect("allowed client receives native commit receipt");
    let received = received.expect("allowed client publishes bytes");
    assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
    assert!(received.committed);
    assert_eq!(sent.transfer_id, received.transfer_id);
    assert_eq!(received.bytes_received, expected.len() as u64);
    assert_eq!(received.committed_paths.len(), 1);
    assert_eq!(
        std::fs::read(&received.committed_paths[0]).unwrap(),
        expected
    );
}

fn assert_tls_refused(results: TransferResults, destination: &Path) {
    let (sent, received) = results;
    assert!(
        sent.is_err(),
        "unauthorized sender must not obtain a receipt"
    );
    let error = received.expect_err("unauthorized receiver must fail the TLS handshake");
    assert!(
        format!("{error:?}").contains("read_hs_fatal_alert"),
        "must reach actual TLS rejection, not fail for an absent peer/configuration: {error:?}"
    );
    assert!(
        !destination.exists(),
        "unauthorized handshake must not enter filesystem publication"
    );
}

/// Held while a child process starts, and by a test that binds an address again.
///
/// Until it executes its program, a child holds a copy of every open socket, so
/// an address could stay taken after its owner here has closed it.
fn no_child_starts() -> MutexGuard<'static, ()> {
    static STARTING: Mutex<()> = Mutex::new(());
    STARTING.lock().unwrap_or_else(PoisonError::into_inner)
}

const SENDER_ROLE: &str = "ASUP_NATIVE_AUTH_SENDER_ROLE";
const SENDER_ROOT: &str = "ASUP_NATIVE_AUTH_SENDER_ROOT";
const SENDER_REMOTE: &str = "ASUP_NATIVE_AUTH_SENDER_REMOTE";

/// What the sending process says about its one attempt.
#[derive(Debug, Serialize, Deserialize)]
struct SenderReceipt {
    pid: u32,
    /// The transfer that the other side has confirmed.
    confirmed: Option<String>,
    error: Option<String>,
}

/// This test program again, as the sending process of one attempt.
struct SendingProcess(Child);

impl SendingProcess {
    fn start(test: &str, role: &str, root: &Path, remote: SocketAddr) -> Self {
        let _starting = no_child_starts();
        Self(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture"])
                .env(SENDER_ROLE, role)
                .env(SENDER_ROOT, root)
                .env(SENDER_REMOTE, remote.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        )
    }

    fn has_ended(&mut self) -> bool {
        let Some(status) = self.0.try_wait().unwrap() else {
            return false;
        };
        assert!(status.success(), "the sending process failed: {status}");
        true
    }
}

impl Drop for SendingProcess {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// The whole life of the sending process: one attempt, then its receipt.
fn send_as(role: String, root: PathBuf, remote: SocketAddr) {
    let work = root.clone();
    let receipt = run(2, async move {
        let cx = Cx::current().unwrap();
        if role == "talks to itself" {
            // Both ends of this negotiation are in this process.
            let peer = PeerId::from_label("receiver");
            let grant = CapabilityGrant::new(
                CapabilityGrantId::from_label("own"),
                peer,
                PeerId::from_label("identical-untrusted-peer-label"),
                [CapabilityAction::Read, CapabilityAction::Write],
                CapabilityScope::for_context(SessionContextKind::Direct),
            );
            let session = sdk()
                .open_session(&cx, SessionOptions::direct(peer).with_grants(vec![grant]))
                .await;
            assert!(session.is_ok(), "{session:?}");
            return SenderReceipt {
                pid: std::process::id(),
                confirmed: None,
                error: None,
            };
        }
        let mut config = config();
        config.idle_timeout = Duration::from_secs(10);
        config.handshake_timeout = match role.as_str() {
            "cut off" => Duration::from_secs(1),
            "cancelled" => Duration::from_secs(120),
            _ => Duration::from_secs(10),
        };
        let client = if role == "wrong protocol" {
            config.client_tls = Some(QuicClientTls {
                server_name: ServerName::try_from("localhost").unwrap(),
                config: client_config(
                    vec![certificate(&fixtures().ca)],
                    vec![b"another-protocol/1".to_vec()],
                )
                .unwrap(),
            });
            sdk().native_transfers(config).unwrap()
        } else {
            let (server, own) = match role.as_str() {
                "wrong server" => ("wrong.invalid", "allowed"),
                "unlisted" => ("localhost", "unlisted"),
                _ => ("localhost", "allowed"),
            };
            sdk()
                .native_sender_with_identity(
                    config,
                    ServerName::try_from(server).unwrap(),
                    roots(),
                    identity(own),
                )
                .unwrap()
        };
        let scope = cx.scope();
        let mut sending = client
            .spawn_send_path(&cx, &scope, remote, work.join("payload.bin"))
            .unwrap();
        if role == "cancelled" {
            let started = Instant::now();
            while !work.join("answer-withheld").exists() {
                assert!(
                    started.elapsed() < Duration::from_secs(60),
                    "the receiving process never answered"
                );
                asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
            }
            assert!(!sending.is_finished());
            sending.abort_with_reason(CancelReason::user("the sender gives up"));
        }
        let sent = sending.join(&cx).await.expect("the sender's own result");
        assert_eq!(client.active_transfers(), 0);
        let (confirmed, error) = match sent {
            Ok(report) => {
                let receipt = &report.receipt;
                assert!(receipt.committed && receipt.sha_ok && receipt.merkle_ok);
                (Some(report.transfer_id), None)
            }
            Err(error) => (None, Some(format!("{error:?}"))),
        };
        SenderReceipt {
            pid: std::process::id(),
            confirmed,
            error,
        }
    });
    std::fs::write(
        root.join("sender.json"),
        serde_json::to_vec(&receipt).unwrap(),
    )
    .unwrap();
}

/// The receiver is this process and the sender is another one. A transfer
/// counts only if both name it; a refusal, only if neither has committed
/// anything. The last role negotiates a session with itself and calls that
/// success: this side must see nothing of it.
#[test]
fn native_mtls_two_processes_agree_on_a_transfer_and_on_every_refusal() {
    const TEST: &str = "native_mtls_two_processes_agree_on_a_transfer_and_on_every_refusal";
    if let Ok(role) = std::env::var(SENDER_ROLE) {
        let root = PathBuf::from(std::env::var_os(SENDER_ROOT).unwrap());
        let remote = std::env::var(SENDER_REMOTE).unwrap().parse().unwrap();
        send_as(role, root, remote);
        return;
    }
    let bytes: Vec<u8> = (0u8..=255).cycle().take(128 * 1024 + 17).collect();
    for role in [
        "allowed",
        "unlisted",
        "wrong protocol",
        "wrong server",
        "cut off",
        "cancelled",
        "talks to itself",
    ] {
        let root = fixture("two-processes");
        std::fs::write(root.join("payload.bin"), &bytes).unwrap();
        let destination = root.join("received");
        let work = root.to_path_buf();
        let received = run(2, async move {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let mut config = config();
            // Long enough for the start of a process on a busy machine.
            config.accept_timeout = Duration::from_secs(120);
            config.idle_timeout = Duration::from_secs(30);
            let receive = sdk()
                .authorized_native_receiver(config, identity("server"), authorization(&["allowed"]))
                .unwrap();
            let bound = receive
                .bind_receiver(
                    &cx,
                    "127.0.0.1:0".parse().unwrap(),
                    work.join("received"),
                    QuicReceiveOptions::default(),
                )
                .await
                .unwrap();
            let address = bound.local_addr();
            // Passes the sender's packets on and keeps every answer.
            let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
            relay.set_nonblocking(true).unwrap();
            let remote = if matches!(role, "cut off" | "cancelled") {
                relay.local_addr().unwrap()
            } else {
                address
            };
            let mut receiving = bound.spawn(&cx, &scope).unwrap();
            let mut sender = SendingProcess::start(TEST, role, &work, remote);
            let started = Instant::now();
            let mut packet = vec![0_u8; 65_536];
            while !sender.has_ended() {
                assert!(
                    started.elapsed() < Duration::from_secs(90),
                    "{role}: the sending process does not end"
                );
                match relay.recv_from(&mut packet) {
                    Ok((_, from)) if from == address => {
                        std::fs::write(work.join("answer-withheld"), b"").unwrap();
                    }
                    Ok((length, _)) => {
                        relay.send_to(&packet[..length], address).unwrap();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
                    }
                    Err(error) => panic!("{role}: relay: {error}"),
                }
            }
            // These senders leave a receiver behind that still waits for them.
            if matches!(role, "cut off" | "cancelled" | "talks to itself") {
                assert!(!receiving.is_finished(), "{role}");
                receiving.abort_with_reason(CancelReason::user("nobody is coming"));
            }
            let received = receiving
                .join(&cx)
                .await
                .expect("the receiver's own result");
            assert_eq!(receive.active_transfers(), 0);
            received
        });
        let receipt = std::fs::read(root.join("sender.json")).unwrap();
        let receipt: SenderReceipt = serde_json::from_slice(&receipt).unwrap();
        assert_ne!(receipt.pid, std::process::id());
        if role == "allowed" {
            let received = received.expect("the receiving process publishes");
            assert!(received.committed);
            assert_eq!(receipt.confirmed, Some(received.transfer_id));
            assert_eq!(receipt.error, None);
            assert_eq!(received.committed_paths.len(), 1);
            assert_eq!(std::fs::read(&received.committed_paths[0]).unwrap(), bytes);
            continue;
        }
        assert_eq!(receipt.confirmed, None, "{role}");
        assert!(!destination.exists(), "{role}: something was published");
        let refused = received.expect_err("no transfer took place");
        let refusal = format!("{refused:?}");
        let error = receipt.error.unwrap_or_default();
        match role {
            "unlisted" | "wrong protocol" => {
                assert!(refusal.contains("read_hs_fatal_alert"), "{role}: {refusal}");
                assert!(!error.is_empty(), "{role}");
            }
            "wrong server" => {
                assert!(error.contains("server_certificate_invalid"), "{error}");
            }
            "cut off" => assert!(error.contains("quic client handshake"), "{error}"),
            "cancelled" => assert_eq!(error, "Transport(Cancelled)"),
            _ => assert_eq!(error, ""),
        }
        if matches!(role, "cut off" | "cancelled" | "talks to itself") {
            assert!(
                matches!(
                    refused,
                    NativeTransferError::Transport(QuicTransportError::Cancelled)
                ),
                "{role}: {refusal}"
            );
        }
        assert_eq!(
            root.join("answer-withheld").exists(),
            matches!(role, "cut off" | "cancelled"),
            "{role}"
        );
    }
}

#[test]
fn native_mtls_allowed_client_delivers_on_both_native_backends() {
    for workers in [1, 2] {
        let root = fixture("allowed");
        let work = root.to_path_buf();
        run(workers, async move {
            let cx = Cx::current().unwrap();
            let bytes: Vec<u8> = (0u8..=255).cycle().take(128 * 1024 + 17).collect();
            let source = work.join("payload.bin");
            std::fs::write(&source, &bytes).unwrap();
            let send = sender("allowed");
            let receive = receiver(authorization(&["allowed"]));
            assert_delivered(
                transfer(&cx, &send, &receive, &source, &work.join("received")).await,
                &bytes,
            );
        });
        assert_eq!(std::fs::read(root.join("keep")).unwrap(), b"unrelated");
    }
}

#[test]
fn native_mtls_anonymous_and_valid_unlisted_clients_cannot_publish() {
    run(2, async move {
        let cx = Cx::current().unwrap();
        let root = fixture("unauthorized");
        let source = root.join("payload.bin");
        std::fs::write(&source, b"must not publish").unwrap();
        let receive = receiver(authorization(&["allowed"]));
        for (index, send) in [anonymous_sender(), sender("unlisted")]
            .into_iter()
            .enumerate()
        {
            let destination = root.join(format!("denied-{index}"));
            assert_tls_refused(
                transfer(&cx, &send, &receive, &source, &destination).await,
                &destination,
            );
        }
        assert_eq!(std::fs::read(root.join("keep")).unwrap(), b"unrelated");
    });
}

#[test]
fn native_mtls_pins_do_not_bypass_issuer_expiry_or_client_purpose() {
    run(1, async move {
        let cx = Cx::current().unwrap();
        let root = fixture("webpki");
        let source = root.join("payload.bin");
        std::fs::write(&source, b"must be CA-valid AND allowed").unwrap();
        for name in ["foreign", "expired", "server"] {
            // The presented leaf IS allowed, but it must still pass WebPKI.
            // "server" is signed by the trusted CA but has only serverAuth EKU.
            let receive = receiver(authorization(&[name]));
            let destination = root.join(name);
            assert_tls_refused(
                transfer(&cx, &sender(name), &receive, &source, &destination).await,
                &destination,
            );
        }
    });
}

#[test]
fn native_mtls_allowlist_rotation_is_shared_and_cannot_resume_old_authority() {
    run(2, async move {
        let cx = Cx::current().unwrap();
        let root = fixture("rotate");
        let source = root.join("payload.bin");
        std::fs::write(&source, b"rotation").unwrap();
        let policy = authorization(&["allowed"]);
        let controller = policy.clone();
        let receive = receiver(policy);
        let send = sender("allowed");
        assert_delivered(
            transfer(&cx, &send, &receive, &source, &root.join("first")).await,
            b"rotation",
        );
        // Same already-built sender/receiver TLS configurations: no rebuilding
        // can hide a stale verifier or cached-session authorization bypass.
        controller.replace_allowed([]).unwrap();
        assert_eq!(controller.allowed_count(), 0);
        let denied = root.join("revoked");
        assert_tls_refused(
            transfer(&cx, &send, &receive, &source, &denied).await,
            &denied,
        );
        controller.replace_allowed([selector("allowed")]).unwrap();
        assert!(matches!(
            controller.replace_allowed(std::iter::repeat_n(
                selector("unlisted"),
                MAX_NATIVE_AUTHORIZED_CLIENTS + 1,
            )),
            Err(NativeAuthenticationError::TooManyClients)
        ));
        assert_eq!(
            controller.allowed_count(),
            1,
            "failed update must preserve old authority"
        );
        assert_delivered(
            transfer(&cx, &send, &receive, &source, &root.join("restored")).await,
            b"rotation",
        );
    });
}

#[test]
fn native_mtls_client_identity_does_not_disable_server_name_verification() {
    run(1, async move {
        let cx = Cx::current().unwrap();
        let root = fixture("server-name");
        let source = root.join("payload.bin");
        std::fs::write(&source, b"wrong server").unwrap();
        let send = sdk()
            .native_sender_with_identity(
                config(),
                ServerName::try_from("wrong.invalid").unwrap(),
                roots(),
                identity("allowed"),
            )
            .unwrap();
        let receive = receiver(authorization(&["allowed"]));
        let destination = root.join("received");
        let (sent, received) = transfer(&cx, &send, &receive, &source, &destination).await;
        let error = sent.expect_err("server name must remain authenticated");
        // The client's verifier refuses the name: a rejected certificate.
        assert!(
            format!("{error:?}").contains("server_certificate_invalid"),
            "{error:?}"
        );
        assert!(received.is_err());
        assert!(!destination.exists());
    });
}

#[test]
fn native_mtls_writer_uses_authorized_transport_and_retains_peer_receipt() {
    run(2, async move {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let root = fixture("writer");
        let send = sender("allowed");
        let receive = receiver(authorization(&["allowed"]));
        let bound = receive
            .bind_receiver(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                root.join("received"),
                QuicReceiveOptions::default(),
            )
            .await
            .unwrap();
        let mut writer = send
            .open_writer(
                &cx,
                &scope,
                bound.local_addr(),
                NativeUploadOptions::new(&*root, "object.bin"),
            )
            .unwrap();
        writer
            .write_all(b"authenticated producer input")
            .await
            .unwrap();
        writer.flush().await.unwrap();
        assert!(
            writer.terminal().is_none(),
            "spooling is not authenticated delivery"
        );
        let (shutdown, received) = zip(writer.shutdown(), bound.receive(&cx)).await;
        shutdown.unwrap();
        let received = received.unwrap();
        let report = writer.finish().await.as_ref().unwrap();
        assert!(report.cleanup_error.is_none());
        let sent = report.outcome.as_ref().unwrap();
        assert_eq!(sent.transfer_id, received.transfer_id);
        assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
        assert_eq!(
            std::fs::read(&received.committed_paths[0]).unwrap(),
            b"authenticated producer input"
        );
        assert_eq!(send.active_transfers(), 0);
        assert_eq!(receive.active_transfers(), 0);
    });
}

#[cfg(unix)]
#[test]
fn native_mtls_checkpoint_retry_reauthenticates_instead_of_trusting_local_journal() {
    use asupersync::net::atp::sdk::native::upload::recovery::{
        NativeCheckpointRetry, NativeCheckpointState,
    };
    let _no_child_starts = no_child_starts();
    run(2, async move {
        let cx = Cx::current().unwrap();
        let root = fixture("checkpoint");
        let policy = authorization(&["allowed"]);
        let receive = receiver(policy.clone());
        let bound = receive
            .bind_receiver(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                root.join("denied"),
                QuicReceiveOptions::default(),
            )
            .await
            .unwrap();
        let remote = bound.local_addr();
        let prepared = sender("allowed")
            .prepare_buffer(
                &cx,
                remote,
                NativeUploadOptions::new(&*root, "data.bin"),
                b"retained and authenticated",
            )
            .await
            .unwrap();
        assert!(prepared.cleanup_error.is_none());
        let directory = prepared.checkpoint.directory;
        // A checkpoint prepared by an authorized client is not transferable
        // authority: same label/endpoint/server name but a different certificate.
        let unlisted = sender("unlisted");
        let (attempt, received) = zip(
            unlisted.send_checkpoint(&cx, &directory, remote, NativeCheckpointRetry::Never),
            bound.receive(&cx),
        )
        .await;
        let attempt = attempt.unwrap();
        assert!(attempt.outcome.is_err());
        assert_eq!(attempt.checkpoint.state, NativeCheckpointState::Sending);
        let error = received.unwrap_err();
        assert!(
            format!("{error:?}").contains("read_hs_fatal_alert"),
            "{error:?}"
        );
        assert!(!root.join("denied").exists());
        let bound = receive
            .bind_receiver(
                &cx,
                remote,
                root.join("received"),
                QuicReceiveOptions::default(),
            )
            .await
            .unwrap();
        let allowed = sender("allowed");
        let (attempt, received) = zip(
            allowed.send_checkpoint(
                &cx,
                &directory,
                remote,
                NativeCheckpointRetry::AcknowledgeUncertain { attempt: 1 },
            ),
            bound.receive(&cx),
        )
        .await;
        let attempt = attempt.unwrap();
        let received = received.unwrap();
        assert_eq!(
            attempt.checkpoint.state,
            NativeCheckpointState::Acknowledged
        );
        assert_eq!(attempt.checkpoint.attempt, 2);
        assert!(attempt.persistence_error.is_none());
        assert_eq!(attempt.outcome.unwrap().transfer_id, received.transfer_id);
        assert_eq!(
            std::fs::read(&received.committed_paths[0]).unwrap(),
            b"retained and authenticated"
        );
    });
}

#[test]
fn native_mtls_configuration_is_role_restricted_and_rejects_bad_identity() {
    assert!(matches!(
        sdk().native_sender_with_identity(
            config(),
            ServerName::try_from("localhost").unwrap(),
            RootCertStore::empty(),
            identity("allowed")
        ),
        Err(NativeAuthenticationError::EmptyRoots)
    ));
    let mismatched = NativeTlsIdentity::new(vec![leaf("allowed")], key("unlisted")).unwrap();
    assert!(matches!(
        sdk().native_sender_with_identity(
            config(),
            ServerName::try_from("localhost").unwrap(),
            roots(),
            mismatched
        ),
        Err(NativeAuthenticationError::Tls(_))
    ));
    run(1, async move {
        let cx = Cx::current().unwrap();
        let root = fixture("roles");
        let send = sender("allowed");
        assert!(matches!(
            send.bind_receiver(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                root.to_path_buf(),
                QuicReceiveOptions::default()
            )
            .await,
            Err(NativeTransferError::MissingServerTls)
        ));
        let receive = receiver(authorization(&["allowed"]));
        assert!(matches!(
            receive
                .send_path(&cx, "127.0.0.1:9".parse().unwrap(), &root)
                .await,
            Err(NativeTransferError::MissingClientTls)
        ));
        assert_eq!(send.active_transfers(), 0);
        assert_eq!(receive.active_transfers(), 0);
    });
}
