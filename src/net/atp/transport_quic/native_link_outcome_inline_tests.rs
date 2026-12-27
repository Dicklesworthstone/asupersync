//! Retain real local publication when the terminal native QUIC Proof fails.
//!
//! Each case transfers actual bytes over TLS/UDP in native child tasks. The
//! per-link hook only observes the resulting receipt and injects an error at
//! its send boundary; it cannot manufacture a report or bypass publication.

use super::*;
use crate::atp::object::MetadataPolicy;
use crate::net::quic_native::handshake_driver::tests::{
    CA_CERT_PEM, LEAF_CERT_PEM, leaf_key, parse_one_cert,
};
use crate::net::quic_native::handshake_driver::{client_config, server_config};
use crate::runtime::{JoinError, RuntimeBuilder};
use crate::types::CancelReason;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

const CHUNK: usize = 4096;
const PROOF_ERROR: &str = "native outcome test: Proof unavailable after publication";
const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransferMode {
    FullStream,
    FullFountain,
    ChangedChunks,
    AlreadyInSync,
}

impl TransferMode {
    fn delta(self) -> bool {
        matches!(self, Self::ChangedChunks | Self::AlreadyInSync)
    }

    fn transferred_bytes(self) -> u64 {
        match self {
            Self::FullStream | Self::FullFountain => (3 * CHUNK) as u64,
            Self::ChangedChunks => CHUNK as u64,
            Self::AlreadyInSync => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProofFault {
    None,
    BrokenPipe,
    Cancel,
}

#[derive(Clone, Copy)]
struct Case {
    mode: TransferMode,
    proof_fault: ProofFault,
    cleanup_fault: bool,
    sender_close_fault: bool,
    corrupt_manifest: bool,
    legacy: bool,
}

impl Case {
    fn new(mode: TransferMode, proof_fault: ProofFault) -> Self {
        Self {
            mode,
            proof_fault,
            cleanup_fault: false,
            sender_close_fault: false,
            corrupt_manifest: false,
            legacy: false,
        }
    }
}

struct Fixture {
    source: PathBuf,
    destination: PathBuf,
    bytes: Vec<u8>,
}

impl Fixture {
    fn new(mode: TransferMode) -> Self {
        Self::of(mode, CHUNK)
    }

    /// A file of three equal parts. For changed chunks the receiver has it
    /// already, except for the middle part.
    fn of(mode: TransferMode, part: usize) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let parent = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let root = parent.join(format!(
            "asupersync-quic-outcome-{}-{stamp}-{sequence}",
            std::process::id()
        ));
        // Fixtures remain available for diagnosis; this test owns no deleting
        // temporary-directory guard.
        std::fs::create_dir(&root).unwrap();
        let source = root.join("payload.bin");
        let destination = root.join("received");
        std::fs::create_dir(&destination).unwrap();
        let baseline: Vec<u8> = (0..3 * part)
            .map(|index| ((index * 31 + index / part * 47) % 251) as u8)
            .collect();
        let mut bytes = baseline.clone();
        if mode == TransferMode::ChangedChunks {
            for byte in &mut bytes[part..2 * part] {
                *byte ^= 0x5a;
            }
        }
        std::fs::write(&source, &bytes).unwrap();
        if mode.delta() {
            std::fs::write(destination.join("payload.bin"), &baseline).unwrap();
        }
        Self {
            source,
            destination,
            bytes,
        }
    }

    fn assert_published(&self, report: &ReceiveReport, mode: TransferMode) {
        let path = self.destination.join("payload.bin");
        assert!(report.committed);
        assert_eq!(report.files, 1);
        assert_eq!(report.bytes_received, mode.transferred_bytes());
        assert_eq!(report.committed_paths, vec![path.clone()]);
        assert_eq!(std::fs::read(path).unwrap(), self.bytes);
        if mode == TransferMode::FullFountain {
            assert!(report.symbols_accepted > 0, "exercise the DATAGRAM path");
        } else {
            assert_eq!(report.symbols_accepted, 0);
        }
    }
}

#[derive(Default)]
struct ProofWitness {
    calls: usize,
    sender_close_attempts: usize,
    receipt: Option<ReceiveReceipt>,
    cleanup_obstruction: Option<PathBuf>,
}

enum Received {
    Outcome(Result<QuicReceiveOutcome, QuicTransportError>),
    Legacy(Result<ReceiveReport, QuicTransportError>),
}

struct Observation {
    received: Received,
    sent: Result<Result<SendReport, QuicTransportError>, JoinError>,
    proof: ProofWitness,
}

fn configs(mode: TransferMode) -> (QuicConfig, QuicConfig) {
    let mut sender = if mode == TransferMode::FullFountain {
        QuicConfig::default().with_symbol_auth(SecurityContext::for_testing(0xA7_0C_E1))
    } else {
        QuicConfig::default().use_transport_authenticated_symbols()
    };
    if mode.delta() {
        sender = sender.with_delta_control_auth(SecurityContext::for_testing(0xD3_17_A0));
    }
    sender.enable_delta = mode.delta();
    sender.chunk_size = CHUNK;
    sender.metadata_policy = MetadataPolicy::portable();
    sender.round0_loss_target = 0.001;
    sender.idle_timeout = TIMEOUT;
    sender.handshake_timeout = TIMEOUT;
    sender.accept_timeout = TIMEOUT;
    let mut receiver = sender.clone();
    sender.client_tls = Some(QuicClientTls {
        server_name: ServerName::try_from("localhost").unwrap(),
        config: client_config(
            vec![parse_one_cert(CA_CERT_PEM)],
            vec![ATP_QUIC_ALPN.to_vec()],
        )
        .unwrap(),
    });
    receiver.server_tls = Some(QuicServerTls {
        config: server_config(
            vec![parse_one_cert(LEAF_CERT_PEM)],
            leaf_key(),
            vec![ATP_QUIC_ALPN.to_vec()],
        )
        .unwrap(),
    });
    (sender, receiver)
}

fn native<T: Send + 'static>(future: impl Future<Output = T> + Send + 'static) -> T {
    let runtime = RuntimeBuilder::multi_thread()
        .worker_threads(2)
        .with_sharded_state(true)
        .build()
        .expect("native QUIC outcome runtime");
    let future: Pin<Box<dyn Future<Output = T> + Send>> = Box::pin(future);
    let result = runtime.block_on(runtime.handle().spawn(future));
    let started = Instant::now();
    while !runtime.is_quiescent() {
        assert!(started.elapsed() < TIMEOUT, "native children must retire");
        runtime.block_on(crate::runtime::yield_now());
    }
    assert!(
        runtime
            .task_inspector(Default::default())
            .list_tasks()
            .is_empty()
    );
    assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
    assert!(runtime.shutdown_timeout(TIMEOUT));
    result
}

fn staging_paths(destination: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(destination)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".atp-quic-staging-")
        })
        .collect()
}

#[allow(clippy::too_many_lines)]
fn transfer(case: Case) -> (Fixture, Observation) {
    let fixture = Fixture::new(case.mode);
    let source = fixture.source.clone();
    let destination = fixture.destination.clone();
    let expected = fixture.bytes.clone();
    let observed = native(async move {
        let cx = Cx::current().expect("native root authority");
        let scope = cx.scope();
        let (sender_config, receiver_config) = configs(case.mode);
        let mut prepared = super::super::prepare_source_manifest(&cx, &source, &sender_config)
            .await
            .unwrap();
        if case.corrupt_manifest {
            // Leave the actual source and its sender-side integrity record
            // intact. Only the peer's expected hash is wrong, so its real
            // receive and publication checks must detect the mismatch.
            let digest = &mut prepared.manifest.entries[0].sha256_hex;
            let replacement = if digest.starts_with('0') { "1" } else { "0" };
            digest.replace_range(..1, replacement);
        }
        let endpoint = bind_server_endpoint(&cx, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let address = endpoint.local_addr();
        let witness = Arc::new(Mutex::new(ProofWitness::default()));
        let receiver_witness = Arc::clone(&witness);
        let mut receiver = cx
            .spawn_in(&scope, move |child| async move {
                let (mut link, early) = accept(
                    &child,
                    endpoint,
                    receiver_config.server_tls.as_ref().unwrap(),
                    &receiver_config,
                )
                .await
                .expect("real receiver TLS handshake");
                link.queue_received_packets(early);
                let proof_destination = destination.clone();
                link.outcome_proof_hook = Some(Box::new(move |proof_cx, receipt| {
                    let final_path = proof_destination.join("payload.bin");
                    let mut witness = receiver_witness.lock().unwrap();
                    witness.calls += 1;
                    assert_eq!(witness.calls, 1, "one terminal receipt construction");
                    if case.corrupt_manifest {
                        assert!(!receipt.committed && !receipt.sha_ok);
                        assert!(!final_path.exists());
                    } else {
                        assert!(receipt.committed && receipt.sha_ok && receipt.merkle_ok);
                        assert_eq!(std::fs::read(&final_path).unwrap(), expected);
                        assert_eq!(receipt.bytes_received, case.mode.transferred_bytes());
                        assert_eq!(receipt.files, 1);
                        assert_eq!(
                            receipt.committed_paths,
                            vec![final_path.to_string_lossy().into_owned()]
                        );
                    }
                    witness.receipt = Some(receipt.clone());
                    if case.cleanup_fault {
                        let staging = staging_paths(&proof_destination);
                        assert_eq!(staging.len(), 1, "only this receiver owns staging");
                        assert!(std::fs::read_dir(&staging[0]).unwrap().next().is_none());
                        let retained = proof_destination.parent().unwrap().join("held-staging");
                        std::fs::rename(&staging[0], &retained).unwrap();
                        std::fs::write(&staging[0], b"retained cleanup obstruction").unwrap();
                        witness.cleanup_obstruction = Some(staging[0].clone());
                        assert!(retained.is_dir());
                    }
                    match case.proof_fault {
                        ProofFault::None => Ok(()),
                        ProofFault::BrokenPipe => Err(QuicTransportError::Io(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            PROOF_ERROR,
                        ))),
                        ProofFault::Cancel => {
                            proof_cx.cancel_with_reason(CancelReason::user(
                                "cancel native receiver after verified publication",
                            ));
                            Err(QuicTransportError::Cancelled)
                        }
                    }
                }));
                let options = QuicReceiveOptions::new().with_delta_chunks(case.mode.delta());
                if case.legacy {
                    Received::Legacy(
                        run_receiver_session(
                            &child,
                            &mut link,
                            &destination,
                            &receiver_config,
                            "outcome-receiver",
                            &options,
                        )
                        .await,
                    )
                } else {
                    Received::Outcome(
                        run_receiver_session_with_outcome(
                            &child,
                            &mut link,
                            &destination,
                            &receiver_config,
                            "outcome-receiver",
                            &options,
                        )
                        .await,
                    )
                }
            })
            .unwrap();
        let sender_witness = Arc::clone(&witness);
        let mut sender = cx
            .spawn_in(&scope, move |child| async move {
                let options =
                    super::super::QuicSendOptions::new().with_delta_chunks(case.mode.delta());
                if case.sender_close_fault {
                    let config = prepared.effective_config(&sender_config);
                    let mut link =
                        connect(&child, address, config.client_tls.as_ref().unwrap(), &config)
                            .await?;
                    link.outcome_proof_hook = Some(Box::new(move |_, receipt| {
                        assert!(receipt.committed && receipt.sha_ok && receipt.merkle_ok);
                        sender_witness.lock().unwrap().sender_close_attempts += 1;
                        Err(QuicTransportError::Io(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "native sender terminal Close unavailable",
                        )))
                    }));
                    return erase_send(run_sender_session(
                        &child,
                        &mut link,
                        &prepared,
                        None,
                        &config,
                        "outcome-sender",
                        options,
                        None,
                    ))
                    .await;
                }
                send_prepared_over_udp(
                    &child,
                    address,
                    &prepared,
                    &sender_config,
                    "outcome-sender",
                    options,
                    None,
                )
                .await
                .map(|(report, _limiter)| report)
            })
            .unwrap();
        let early_sent = if case.sender_close_fault {
            let sent = crate::time::timeout(cx.now(), TIMEOUT, sender.join(&cx))
                .await
                .expect("sender completes after observing the real peer Proof");
            // Close was never queued. End the peer's bounded Proof recovery
            // after the sender's report is independently owned.
            receiver.abort_with_reason(CancelReason::user("drain missing Close peer"));
            Some(sent)
        } else {
            None
        };
        let received = crate::time::timeout(
            cx.now(),
            TIMEOUT + Duration::from_secs(15),
            receiver.join(&cx),
        )
        .await;
        if case.proof_fault != ProofFault::None || received.is_err() {
            // A missing UDP Proof has no EOF. Retire the waiting sender after
            // observing the receiver's terminal join, without a 30s idle wait.
            // This abort is harness cleanup, not a claim about peer receipt.
            sender.abort_with_reason(CancelReason::user("drain omitted Proof peer"));
        }
        let sent = match early_sent {
            Some(sent) => sent,
            None => crate::time::timeout(cx.now(), TIMEOUT, sender.join(&cx))
                .await
                .expect("sender must retire"),
        };
        let received = received
            .expect("receiver must finish within its protocol deadlines")
            .expect("a retained publication must survive canonical native task join");
        let proof = Arc::try_unwrap(witness)
            .ok()
            .expect("receiver must release its per-session Proof observer")
            .into_inner()
            .unwrap();
        Observation {
            received,
            sent,
            proof,
        }
    });
    if let Some(obstruction) = &observed.proof.cleanup_obstruction {
        assert!(obstruction.is_file());
        assert_eq!(
            staging_paths(&fixture.destination),
            vec![obstruction.clone()]
        );
    } else {
        assert!(staging_paths(&fixture.destination).is_empty());
    }
    (fixture, observed)
}

fn outcome(received: Received) -> QuicReceiveOutcome {
    match received {
        Received::Outcome(result) => result.expect("verified local publication retained"),
        Received::Legacy(_) => panic!("expected the outcome API"),
    }
}

fn assert_broken_pipe(error: &QuicTransportError) {
    match error {
        QuicTransportError::Io(error) => {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
            assert_eq!(error.to_string(), PROOF_ERROR);
        }
        error => panic!("original Proof failure was replaced: {error:?}"),
    }
}

#[test]
fn real_publication_survives_proof_failure_in_every_native_receive_path() {
    for mode in [
        TransferMode::FullStream,
        TransferMode::FullFountain,
        TransferMode::ChangedChunks,
        TransferMode::AlreadyInSync,
    ] {
        let (fixture, observed) = transfer(Case::new(mode, ProofFault::BrokenPipe));
        let retained = outcome(observed.received);
        fixture.assert_published(&retained.report, mode);
        assert_broken_pipe(retained.receipt_error.as_ref().unwrap());
        assert!(retained.cleanup_error.is_none());
        assert_eq!(observed.proof.calls, 1);
        assert!(!matches!(observed.sent, Ok(Ok(_))));
        assert_broken_pipe(&retained.into_result().unwrap_err());
    }
}

#[test]
fn legacy_receive_keeps_exact_proof_error_after_actual_publication() {
    let mut case = Case::new(TransferMode::FullStream, ProofFault::BrokenPipe);
    case.legacy = true;
    let (fixture, observed) = transfer(case);
    let Received::Legacy(result) = observed.received else {
        panic!("expected legacy receive API");
    };
    assert_broken_pipe(&result.unwrap_err());
    let receipt = observed.proof.receipt.unwrap();
    assert!(receipt.committed && receipt.sha_ok && receipt.merkle_ok);
    assert_eq!(
        std::fs::read(fixture.destination.join("payload.bin")).unwrap(),
        fixture.bytes
    );
}

#[test]
fn cancelled_proof_retains_publication_through_native_join_and_cleanup() {
    let (fixture, observed) = transfer(Case::new(TransferMode::FullStream, ProofFault::Cancel));
    let retained = outcome(observed.received);
    fixture.assert_published(&retained.report, TransferMode::FullStream);
    assert!(matches!(
        retained.receipt_error,
        Some(QuicTransportError::Cancelled)
    ));
    assert!(retained.cleanup_error.is_none());
    assert_eq!(observed.proof.calls, 1);
    assert!(!matches!(observed.sent, Ok(Ok(_))));
}

#[test]
fn successful_native_receipt_retains_report_without_terminal_errors() {
    let (fixture, observed) = transfer(Case::new(TransferMode::FullStream, ProofFault::None));
    let retained = outcome(observed.received);
    fixture.assert_published(&retained.report, TransferMode::FullStream);
    assert!(retained.receipt_error.is_none());
    assert!(retained.cleanup_error.is_none());
    let sent = observed.sent.unwrap().unwrap();
    assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
    assert_eq!(sent.transfer_id, retained.report.transfer_id);
    assert_eq!(sent.receipt.bytes_received, retained.report.bytes_received);
    assert_eq!(
        sent.receipt.committed_paths,
        observed.proof.receipt.unwrap().committed_paths
    );
    fixture.assert_published(&retained.into_result().unwrap(), TransferMode::FullStream);
}

#[test]
fn native_sender_retains_validated_proof_when_terminal_close_fails() {
    for mode in [
        TransferMode::FullStream,
        TransferMode::FullFountain,
        TransferMode::AlreadyInSync,
        TransferMode::ChangedChunks,
    ] {
        let mut case = Case::new(mode, ProofFault::None);
        case.sender_close_fault = true;
        let (fixture, observed) = transfer(case);
        let retained = outcome(observed.received);
        fixture.assert_published(&retained.report, mode);
        assert_eq!(observed.proof.sender_close_attempts, 1);
        let sent = observed
            .sent
            .unwrap()
            .expect("sender retains the peer's verified decision");
        assert_eq!(sent.transfer_id, retained.report.transfer_id);
        assert_eq!(sent.receipt.bytes_received, mode.transferred_bytes());
        assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
        assert!(sent.receipt.reason.is_none());
    }
}

#[test]
fn receiver_integrity_failure_before_publication_does_not_create_an_outcome() {
    let mut case = Case::new(TransferMode::FullStream, ProofFault::None);
    case.corrupt_manifest = true;
    let (fixture, observed) = transfer(case);
    let Received::Outcome(result) = observed.received else {
        panic!("expected outcome receive API");
    };
    assert!(matches!(
        result,
        Err(QuicTransportError::Integrity(reason)) if reason == "per-entry SHA-256 mismatch"
    ));
    let receipt = observed.proof.receipt.unwrap();
    assert!(!receipt.committed && !receipt.sha_ok);
    assert!(receipt.committed_paths.is_empty());
    assert!(!fixture.destination.join("payload.bin").exists());
    assert!(matches!(
        observed.sent,
        Ok(Err(QuicTransportError::Integrity(_)))
    ));
}

#[cfg(unix)]
#[test]
fn real_staging_cleanup_failure_keeps_publication_and_proof_error_precedence() {
    for proof_fault in [ProofFault::None, ProofFault::BrokenPipe] {
        let mut case = Case::new(TransferMode::FullStream, proof_fault);
        case.cleanup_fault = true;
        let (fixture, observed) = transfer(case);
        let retained = outcome(observed.received);
        fixture.assert_published(&retained.report, TransferMode::FullStream);
        assert!(matches!(
            retained.cleanup_error.as_ref(),
            Some(QuicTransportError::Io(error))
                if error.kind() == std::io::ErrorKind::NotADirectory
        ));
        if proof_fault == ProofFault::None {
            assert!(retained.receipt_error.is_none());
            assert!(observed.sent.unwrap().unwrap().receipt.committed);
            assert!(matches!(
                retained.into_result(),
                Err(QuicTransportError::Io(error))
                    if error.kind() == std::io::ErrorKind::NotADirectory
            ));
        } else {
            assert_broken_pipe(retained.receipt_error.as_ref().unwrap());
            assert_broken_pipe(&retained.into_result().unwrap_err());
        }
    }
}

/// Three MiB of changed chunks: more than any window for them.
const CHANGED: usize = 3 * 1024 * 1024;
/// How long nothing more may arrive before the sender counts as stopped.
const QUIET: Duration = Duration::from_millis(500);
/// The largest piece that the sender queues at once, so the most that it can
/// leave unused of a window.
const PIECE: u64 = 16 * 1024;

/// Lets a receiver ask for changed chunks, acknowledge everything that arrives
/// and read none of it until the sender has stopped. What is there then is
/// what the receiver had to keep in memory.
pub(super) struct UnreadProbe {
    /// The window that the receiver grants instead of its own.
    window: Option<u64>,
    seen: Arc<Mutex<Option<Unread>>>,
}

/// Bytes on the control stream behind the last one that the receiver has read.
#[derive(Clone, Copy, Debug)]
struct Unread {
    granted: u64,
    arrived: u64,
}

impl QuicLink {
    pub(super) fn probed_window(&self, own: u64) -> u64 {
        self.unread_probe
            .as_ref()
            .and_then(|probe| probe.window)
            .unwrap_or(own)
    }

    pub(super) async fn leave_unread(
        &mut self,
        cx: &Cx,
        stream: StreamId,
    ) -> Result<(), QuicTransportError> {
        let Some(probe) = self.unread_probe.take() else {
            return Ok(());
        };
        let started = Instant::now();
        let mut last_arrival = started;
        let mut unread = Unread {
            granted: 0,
            arrived: 0,
        };
        loop {
            // A pause of a busy machine must not pass for a window that is
            // used up.
            let quiet = if unread.arrived + PIECE < unread.granted {
                10 * QUIET
            } else {
                QUIET
            };
            if unread.arrived > 0 && last_arrival.elapsed() >= quiet {
                break;
            }
            assert!(started.elapsed() < TIMEOUT, "still not quiet: {unread:?}");
            self.pump_inbound_for(cx, Duration::from_millis(20)).await?;
            self.flush(cx).await?;
            let streams = self.conn.streams();
            let state = streams.stream(stream).expect("open control stream");
            let (_, limit) = streams
                .bounded_recv_window_advertisements()
                .into_iter()
                .find(|(id, _)| *id == stream)
                .expect("the control stream has a window");
            unread.granted = limit - state.read_offset;
            let arrived = state.recv_credit.used() - state.read_offset;
            if arrived > unread.arrived {
                unread.arrived = arrived;
                last_arrival = Instant::now();
            }
        }
        *probe.seen.lock().unwrap() = Some(unread);
        Ok(())
    }
}

/// Runs a transfer over a sender link of its own. Returns the receiver's
/// report and the send limit that the control stream ends with.
fn transfer_with_probe(
    fixture: &Fixture,
    offer_chunks: bool,
    probe: Option<UnreadProbe>,
) -> (ReceiveReport, u64) {
    let source = fixture.source.clone();
    let destination = fixture.destination.clone();
    native(async move {
        let cx = Cx::current().expect("native root authority");
        let scope = cx.scope();
        let (mut sender_config, mut receiver_config) = configs(TransferMode::ChangedChunks);
        sender_config.chunk_size = 64 * 1024;
        receiver_config.chunk_size = 64 * 1024;
        let prepared = super::super::prepare_source_manifest(&cx, &source, &sender_config)
            .await
            .unwrap();
        let endpoint = bind_server_endpoint(&cx, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let address = endpoint.local_addr();
        let mut receiver = cx
            .spawn_in(&scope, move |child| async move {
                let (mut link, early) = accept(
                    &child,
                    endpoint,
                    receiver_config.server_tls.as_ref().unwrap(),
                    &receiver_config,
                )
                .await?;
                link.queue_received_packets(early);
                link.unread_probe = probe;
                run_receiver_session(
                    &child,
                    &mut link,
                    &destination,
                    &receiver_config,
                    "window-receiver",
                    &QuicReceiveOptions::new().with_delta_chunks(true),
                )
                .await
            })
            .unwrap();
        let mut sender = cx
            .spawn_in(&scope, move |child| async move {
                let config = prepared.effective_config(&sender_config);
                let mut link = connect(
                    &child,
                    address,
                    config.client_tls.as_ref().unwrap(),
                    &config,
                )
                .await?;
                erase_send(run_sender_session(
                    &child,
                    &mut link,
                    &prepared,
                    None,
                    &config,
                    "window-sender",
                    super::super::QuicSendOptions::new().with_delta_chunks(offer_chunks),
                    None,
                ))
                .await?;
                // The sender opens its control stream before any other.
                Ok::<_, QuicTransportError>(link.conn.stream_send_limit(StreamId(0)).unwrap())
            })
            .unwrap();
        let received = crate::time::timeout(cx.now(), TIMEOUT, receiver.join(&cx))
            .await
            .expect("the receiver ends in time")
            .expect("the receiver's task ends")
            .expect("the receiver commits");
        let limit = crate::time::timeout(cx.now(), TIMEOUT, sender.join(&cx))
            .await
            .expect("the sender ends in time")
            .expect("the sender's task ends")
            .expect("the sender has its receipt");
        (received, limit)
    })
}

fn changed_chunks_left_unread(window: Option<u64>) -> Unread {
    let fixture = Fixture::of(TransferMode::ChangedChunks, CHANGED);
    let seen = Arc::new(Mutex::new(None));
    let probe = UnreadProbe {
        window,
        seen: Arc::clone(&seen),
    };
    let (report, _) = transfer_with_probe(&fixture, true, Some(probe));
    assert!(report.committed);
    assert_eq!(report.bytes_received, CHANGED as u64);
    assert_eq!(
        std::fs::read(fixture.destination.join("payload.bin")).unwrap(),
        fixture.bytes
    );
    let unread = seen.lock().unwrap().take();
    unread.expect("the receiver was asked for changed chunks")
}

/// Up to v0.7.0 a receiver names 2 MiB in its HelloAck, grants 256 KiB to the
/// changed chunks and accepts more. The sender has to keep to what is granted.
#[test]
fn changed_chunks_stay_within_the_window_of_an_older_receiver() {
    let unread = changed_chunks_left_unread(Some(256 * 1024));
    assert_eq!(unread.granted, 256 * 1024);
    assert!(
        (unread.granted - PIECE..=unread.granted).contains(&unread.arrived),
        "{unread:?}"
    );
}

#[test]
fn changed_chunks_use_the_whole_window_of_a_receiver_that_grants_more() {
    let unread = changed_chunks_left_unread(None);
    assert_eq!(unread.granted, 2 * 1024 * 1024);
    assert!(
        (unread.granted - PIECE..=unread.granted).contains(&unread.arrived),
        "{unread:?}"
    );
}

/// The offer of changed chunks costs the control stream nothing when the
/// receiver wants the whole object, or nothing at all.
#[test]
fn an_offer_that_is_not_taken_leaves_the_control_stream_its_credit() {
    for mode in [TransferMode::FullStream, TransferMode::AlreadyInSync] {
        let limits = [true, false].map(|offer_chunks| {
            let fixture = Fixture::new(mode);
            let (report, limit) = transfer_with_probe(&fixture, offer_chunks, None);
            assert!(report.committed);
            assert_eq!(report.bytes_received, mode.transferred_bytes());
            limit
        });
        assert_eq!(limits[0], limits[1], "{mode:?}");
    }
}
