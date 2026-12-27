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
                .map(|(report, _limiter, _mirrored)| report)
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

/// Transfers between programs that both leave it to the transport what to send again.
mod automatic_delta {
    use super::mirror_on_request::ended;
    use super::*;
    use crate::net::atp::transport_quic::{self as quic, QuicSendOptions};

    const SIZE: usize = 4 * 1024 * 1024;

    fn content(size: usize, mut state: u64) -> Vec<u8> {
        let next = |_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 56) as u8
        };
        (0..size).map(next).collect()
    }

    struct Pair {
        root: tempfile::TempDir,
        key: bool,
        send: QuicSendOptions,
        receive: QuicReceiveOptions,
    }

    impl Pair {
        fn new(key: bool) -> Self {
            let root = tempfile::tempdir().unwrap();
            for name in ["source/tree", "received"] {
                std::fs::create_dir_all(root.path().join(name)).unwrap();
            }
            Self {
                root,
                key,
                send: QuicSendOptions::new().with_auto_delta(true),
                receive: QuicReceiveOptions::new().with_auto_delta(true),
            }
        }

        fn write(&self, file: &str, bytes: &[u8]) {
            std::fs::write(self.root.path().join("source").join(file), bytes).unwrap();
        }

        /// Sends `name`, and returns how many bytes of content arrived for it.
        fn transfer(&self, name: &str) -> u64 {
            let root = self.root.path().canonicalize().unwrap();
            let (source, destination) = (root.join("source").join(name), root.join("received"));
            let (mut sender, mut receiver) = configs(TransferMode::ChangedChunks);
            if !self.key {
                sender.delta_control_auth_context = None;
                receiver.delta_control_auth_context = None;
            }
            let (send, receive) = (self.send, self.receive);
            native(async move {
                let cx = Cx::current().expect("native root authority");
                let scope = cx.scope();
                let endpoint = bind_server_endpoint(&cx, "127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let address = endpoint.local_addr();
                let receiving = cx
                    .spawn_in(&scope, move |child| async move {
                        erase_send(receive_on_endpoint_with_options(
                            &child,
                            endpoint,
                            &destination,
                            &receiver,
                            "auto-receiver",
                            receive,
                        ))
                        .await
                    })
                    .unwrap();
                let sending = cx
                    .spawn_in(&scope, move |child| async move {
                        erase_send(quic::send_path_with_options(
                            &child,
                            address,
                            &source,
                            sender,
                            "auto-sender",
                            send,
                        ))
                        .await
                    })
                    .unwrap();
                let sent = ended(&cx, "sender", sending).await.unwrap();
                let received = ended(&cx, "receiver", receiving).await.unwrap();
                assert!(sent.receipt.committed && received.committed);
                assert_eq!(sent.bytes_sent, received.bytes_received);
                received.bytes_received
            })
        }

        /// Replaces the source file, sends it, and returns the share of it that arrived in percent.
        fn percent_of(&self, bytes: &[u8]) -> u64 {
            self.write("file.bin", bytes);
            let arrived = self.transfer("file.bin");
            let received = std::fs::read(self.root.path().join("received/file.bin")).unwrap();
            assert!(received == bytes, "the received file differs");
            arrived * 100 / bytes.len() as u64
        }
    }

    #[test]
    fn a_file_is_sent_whole_once_and_after_that_only_where_it_changed() {
        let pair = Pair::new(true);
        let mut file = content(SIZE, 1);
        assert_eq!(pair.percent_of(&file), 100);
        assert_eq!(pair.transfer("file.bin"), 0);

        let changed = SIZE / 2..SIZE / 2 + SIZE / 100;
        file[changed].copy_from_slice(&content(SIZE / 100, 2));
        assert!(pair.percent_of(&file) < 10);

        let mut longer = content(1000, 3);
        longer.extend_from_slice(&file);
        assert!(pair.percent_of(&longer) < 10);

        // For most of a file the ordinary transfer is the faster one.
        longer[..SIZE * 3 / 4].copy_from_slice(&content(SIZE * 3 / 4, 4));
        assert_eq!(pair.percent_of(&longer), 100);
    }

    #[test]
    fn a_directory_is_sent_whole_once_and_after_that_only_its_changed_files() {
        let pair = Pair::new(true);
        for number in 0..8 {
            let name = format!("tree/{number}.bin");
            pair.write(&name, &content(64 * 1024 + number, number as u64 + 10));
        }
        let total: usize = (0..8).map(|number| 64 * 1024 + number).sum();
        assert_eq!(pair.transfer("tree"), total as u64);
        assert_eq!(pair.transfer("tree"), 0);
        pair.write("tree/3.bin", &content(70_000, 30));
        assert_eq!(pair.transfer("tree"), 70_000);
        let received = std::fs::read(pair.root.path().join("received/tree/3.bin")).unwrap();
        assert!(received == content(70_000, 30));
    }

    #[test]
    fn a_peer_that_does_not_reuse_anything_gets_the_whole_file() {
        let cases = [
            (false, true, true),
            (true, true, false),
            (true, false, true),
        ];
        for (key, sender, receiver) in cases {
            let mut pair = Pair::new(key);
            let mut file = content(SIZE / 8, 5);
            assert_eq!(pair.percent_of(&file), 100);
            pair.send = pair.send.with_auto_delta(sender);
            pair.receive = pair.receive.with_auto_delta(receiver);
            file[7] ^= 1;
            assert_eq!(pair.percent_of(&file), 100, "{key} {sender} {receiver}");
        }
    }

    #[test]
    fn a_plan_that_cannot_be_made_leads_to_the_ordinary_transfer() {
        let cx = Cx::for_testing();
        let unreadable = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let plan = worthwhile_plan(&cx, Err(QuicTransportError::Io(unreadable)), 10);
        assert!(matches!(plan, Ok(None)));
        let plan = worthwhile_plan(&cx, Err(QuicTransportError::Cancelled), 10);
        assert!(matches!(plan, Err(QuicTransportError::Cancelled)));
    }
}

/// Mirrors on request of the sender, over each way in which a tree reaches the receiver.
mod mirror_on_request {
    use super::*;
    use crate::net::atp::transport_common::mirror::MIRROR_REQUEST_EXTENSION;
    use crate::net::atp::transport_common::{MirrorEntryKind, MirrorSent};
    use crate::net::atp::transport_quic::{
        self as quic, PackedMember, QuicHelloAck, QuicSendOptions, QuicSendOutcome,
    };
    use crate::runtime::TaskHandle;
    use std::time::SystemTime;

    type Sent = Result<MirrorSent<QuicSendOutcome>, QuicTransportError>;
    type Received = Result<QuicReceiveOutcome, QuicTransportError>;

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Way {
        /// The files travel on a stream of the connection. No side has a key.
        Stream,
        /// The files travel in signed datagrams.
        Datagrams,
        /// Files that the receiver has are not sent again.
        Reuse,
    }

    fn configs_of(way: Way) -> (QuicConfig, QuicConfig) {
        let (mut sender, mut receiver) = configs(match way {
            Way::Stream => TransferMode::FullStream,
            Way::Datagrams => TransferMode::FullFountain,
            Way::Reuse => TransferMode::ChangedChunks,
        });
        for config in [&mut sender, &mut receiver] {
            config.metadata_policy = MetadataPolicy {
                preserve_timestamps: true,
                ..MetadataPolicy::default()
            };
        }
        (sender, receiver)
    }

    fn options_of(way: Way) -> QuicReceiveOptions {
        QuicReceiveOptions::new().with_tree_delta(way == Way::Reuse)
    }

    /// Bounds a wait for one side well below its idle timeout, so that no side is left waiting
    /// for a peer that has given up.
    pub(super) async fn ended<T>(cx: &Cx, side: &str, mut task: TaskHandle<T>) -> T {
        let joined = crate::time::timeout(cx.now(), TIMEOUT / 2, task.join(cx)).await;
        let joined = joined.unwrap_or_else(|_| panic!("the {side} still waits"));
        joined.unwrap_or_else(|error| panic!("the {side} did not return: {error:?}"))
    }

    /// A source `site` with two files. The receiver has a `site` with one of them, another file
    /// and an empty directory, and a file next to it.
    struct Trees {
        _scratch: tempfile::TempDir,
        source: PathBuf,
        received: PathBuf,
    }

    impl Trees {
        fn new() -> Self {
            let scratch = tempfile::tempdir().unwrap();
            let root = scratch.path().canonicalize().unwrap();
            let trees = Self {
                source: root.join("source/site"),
                received: root.join("received"),
                _scratch: scratch,
            };
            for file in [
                "source/site/index.html",
                "source/site/img/new.png",
                "received/site/index.html",
                "received/site/img/old.png",
                "received/other.txt",
            ] {
                let path = root.join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, path.file_name().unwrap().to_str().unwrap()).unwrap();
            }
            std::fs::create_dir(trees.received.join("site/drafts")).unwrap();
            if cfg!(unix) {
                let long_ago = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
                let directory = std::fs::File::open(trees.source.join("img")).unwrap();
                directory.set_modified(long_ago).unwrap();
            }
            trees
        }

        fn has(&self, file: &str) -> bool {
            self.received.join(file).exists()
        }

        /// The files of the receiver that are not in the source, and are not to be touched
        /// without a granted deletion.
        fn is_untouched(&self) -> bool {
            self.has("site/img/old.png") && self.has("site/drafts")
        }

        fn mirror(
            &self,
            (sender, receiver): (QuicConfig, QuicConfig),
            options: QuicReceiveOptions,
            request: MirrorRequest,
        ) -> (Sent, Received) {
            let (source, destination) = (self.source.clone(), self.received.clone());
            native(async move {
                let cx = Cx::current().expect("native root authority");
                let scope = cx.scope();
                let endpoint = bind_server_endpoint(&cx, "127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let address = endpoint.local_addr();
                let receiving = cx
                    .spawn_in(&scope, move |child| async move {
                        erase_send(receive_on_endpoint_with_options_and_outcome(
                            &child,
                            endpoint,
                            &destination,
                            &receiver,
                            "mirror-receiver",
                            options,
                        ))
                        .await
                    })
                    .unwrap();
                let sending = cx
                    .spawn_in(&scope, move |child| async move {
                        erase_send(quic::send_path_mirrored(
                            &child,
                            address,
                            &source,
                            sender,
                            "mirror-sender",
                            QuicSendOptions::new().with_tree_delta(options.tree_delta()),
                            request,
                        ))
                        .await
                    })
                    .unwrap();
                let sent = ended(&cx, "sender", sending).await;
                (sent, ended(&cx, "receiver", receiving).await)
            })
        }
    }

    #[test]
    fn the_preview_lists_what_the_deletion_removes_whichever_way_the_files_take() {
        for way in [Way::Stream, Way::Datagrams, Way::Reuse] {
            let trees = Trees::new();
            let allowed = options_of(way).with_mirror_allowed(50);
            let mirror = |request| trees.mirror(configs_of(way), allowed, request);

            let (sent, received) = mirror(MirrorRequest::preview());
            assert!(sent.is_ok(), "{way:?}: {sent:?}, {received:?}");
            let preview = sent.unwrap().mirror;
            let received = received.unwrap();
            assert_eq!(received.mirror.as_ref(), Some(&preview));
            assert_eq!(
                received.report.symbols_accepted > 0,
                way == Way::Datagrams,
                "{way:?}"
            );
            assert!(preview.dry_run && preview.refused.is_none());
            assert_eq!((preview.planned, preview.dest_entries), (2, 5));
            let listed = preview.listed.iter();
            let listed = listed.map(|entry| (entry.path.as_str(), entry.kind));
            assert_eq!(
                listed.collect::<Vec<_>>(),
                [
                    ("img/old.png", MirrorEntryKind::File),
                    ("drafts", MirrorEntryKind::Dir)
                ]
            );
            // The files are transferred, and nothing is deleted.
            assert!(trees.has("site/img/new.png") && trees.is_untouched());

            let (sent, received) = mirror(MirrorRequest::delete());
            assert!(sent.is_ok(), "{way:?}: {sent:?}, {received:?}");
            let real = sent.unwrap();
            let received = received.unwrap();
            assert!(real.report.report.receipt.committed);
            assert_eq!(
                received.report.bytes_received == 0,
                way == Way::Reuse,
                "{way:?}"
            );
            assert_eq!(received.mirror.as_ref(), Some(&real.mirror));
            assert_eq!(real.mirror.listed, preview.listed);
            assert_eq!((real.mirror.deleted, real.mirror.refused), (2, None));
            assert!(!trees.has("site/img/old.png") && !trees.has("site/drafts"));
            assert!(trees.has("site/index.html") && trees.has("site/img/new.png"));
            assert!(trees.has("other.txt"), "it is not below the sent directory");
            if cfg!(unix) {
                // The deletion comes before the times of the directories, or it would change them.
                let modified = |path: PathBuf| std::fs::metadata(path).unwrap().modified().unwrap();
                assert_eq!(
                    modified(trees.received.join("site/img")),
                    modified(trees.source.join("img")),
                    "{way:?}"
                );
            }
        }
    }

    #[test]
    fn a_receiver_that_did_not_agree_gets_no_file_and_deletes_none() {
        for way in [Way::Stream, Way::Datagrams, Way::Reuse] {
            let trees = Trees::new();
            let request = MirrorRequest::delete();
            let (sent, received) = trees.mirror(configs_of(way), options_of(way), request);
            for result in [sent.map(|_| ()), received.map(|_| ())] {
                match result {
                    Err(QuicTransportError::HandshakeRejected(reason)) => {
                        assert!(reason.contains("--allow-mirror"), "{way:?}: {reason}");
                    }
                    other => panic!("{way:?}: a refusal in the handshake, not {other:?}"),
                }
            }
            assert!(trees.is_untouched() && !trees.has("site/img/new.png"));
        }
    }

    #[test]
    fn a_sender_without_the_key_of_the_receiver_cannot_mirror() {
        let key = |seed| SecurityContext::for_testing(seed);
        for signs in [false, true] {
            let trees = Trees::new();
            // The files of this way are not signed themselves.
            let (mut sender, receiver) = configs_of(Way::Stream);
            let receiver = receiver.with_delta_control_auth(key(284));
            if signs {
                sender = sender.with_delta_control_auth(key(285));
            }
            let allowed = options_of(Way::Stream).with_mirror_allowed(100);
            let request = MirrorRequest::delete();
            let (sent, received) = trees.mirror((sender, receiver), allowed, request);
            let sent = sent.expect_err("a refusal");
            let received = received.expect_err("a refusal");
            if signs {
                let unproven = "did not prove its key";
                assert!(sent.to_string().contains(unproven), "{sent}");
                assert!(received.to_string().contains(unproven), "{received}");
            } else {
                assert!(
                    matches!(&sent, QuicTransportError::HandshakeRejected(reason)
                        if reason.contains("only for a sender that has its key")),
                    "{sent}"
                );
                assert!(
                    matches!(&received, QuicTransportError::Unexpected { got, .. }
                        if *got == FrameType::Close),
                    "{received}"
                );
            }
            assert!(trees.is_untouched() && !trees.has("site/img/new.png"));
        }
    }

    #[test]
    fn without_a_key_the_limit_of_the_receiver_still_holds() {
        let trees = Trees::new();
        let strict = options_of(Way::Stream).with_mirror_allowed(39);
        let request = MirrorRequest::delete().with_max_delete_percent(100);
        let (sent, received) = trees.mirror(configs_of(Way::Stream), strict, request);
        let summary = sent.expect("the files arrive nevertheless").mirror;
        assert_eq!(
            summary.refused.as_deref(),
            Some("2 of 5 entries are not in the source, more than the limit of 39 %")
        );
        assert_eq!(received.unwrap().mirror, Some(summary));
        assert!(trees.is_untouched() && trees.has("site/img/new.png"));
    }

    #[test]
    fn a_receiver_without_a_handshake_of_its_own_cannot_allow_mirrors() {
        let allowed = QuicReceiveOptions::new().with_mirror_allowed(200);
        assert_eq!(allowed.mirror_limit(), Some(100));
        assert!(allowed.validate().is_ok());
        assert!(matches!(
            allowed.validate_detached(),
            Err(QuicTransportError::Config(reason)) if reason.contains("mirroring")
        ));
        assert_eq!(QuicReceiveOptions::new().mirror_limit(), None);
    }

    #[test]
    fn an_older_receiver_gets_nothing_but_the_handshake() {
        let trees = Trees::new();
        let source = trees.source.clone();
        let (sent, hello, next) = native(async move {
            let cx = Cx::current().expect("native root authority");
            let scope = cx.scope();
            let (sender, receiver) = configs_of(Way::Stream);
            let endpoint = bind_server_endpoint(&cx, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = endpoint.local_addr();
            // Receivers up to 0.7.0 accept, and say nothing about an extension they do not know.
            let older = cx
                .spawn_in(&scope, move |child| async move {
                    let tls = receiver.server_tls.as_ref().unwrap();
                    let (mut link, early) = accept(&child, endpoint, tls, &receiver).await?;
                    link.queue_received_packets(early);
                    let stream = quic::first_client_bidi_stream();
                    let mut control = NativeQuicFrameTransport::for_stream(stream);
                    let hello = link
                        .next_control_frame(&child, &mut control, "older receiver: hello")
                        .await?;
                    let ack = QuicHelloAck {
                        accepted: true,
                        peer_id: "older".to_string(),
                        source_stream: false,
                        source_stream_recv_window: None,
                        reason: None,
                        delta_transfer_nonce: None,
                        delta_receiver_nonce: None,
                        delta_destination_root: None,
                    };
                    let ack = quic::json_frame(FrameType::HandshakeAck, &ack)?;
                    control.send(&child, &mut link.conn, &ack)?;
                    link.flush(&child).await?;
                    let next = link
                        .next_control_frame(&child, &mut control, "older receiver: manifest")
                        .await?;
                    Ok::<_, QuicTransportError>((hello, next))
                })
                .unwrap();
            let sending = cx
                .spawn_in(&scope, move |child| async move {
                    erase_send(quic::send_path_mirrored(
                        &child,
                        address,
                        &source,
                        sender,
                        "mirror-sender",
                        QuicSendOptions::new(),
                        MirrorRequest::delete(),
                    ))
                    .await
                })
                .unwrap();
            let sent = ended(&cx, "sender", sending).await;
            let (hello, next) = ended(&cx, "older receiver", older).await.unwrap();
            (sent, hello, next)
        });
        match sent {
            Err(QuicTransportError::HandshakeRejected(reason)) => {
                assert!(reason.contains("does not know mirroring"), "{reason}");
            }
            other => panic!("a refusal by the sender, not {other:?}"),
        }
        let extensions = &hello.header.extensions;
        assert!(extensions.contains_key(&MIRROR_REQUEST_EXTENSION));
        assert_eq!(next.frame_type(), FrameType::Close);
    }

    #[test]
    fn packed_files_and_empty_directories_belong_to_the_source() {
        let trees = Trees::new();
        std::fs::create_dir_all(trees.source.join("drafts/empty")).unwrap();
        let source = trees.source.clone();
        let mut manifest = native(async move {
            let cx = Cx::current().expect("native root authority");
            let (config, _) = configs_of(Way::Stream);
            let prepared = quic::prepare_source_manifest(&cx, &source, &config).await;
            prepared.unwrap().manifest
        });
        let paths =
            |manifest: &TransferManifest| mirror_source_paths(manifest).into_iter().collect();
        let files = ["drafts/empty", "img/new.png", "index.html"];
        let found: Vec<String> = paths(&manifest);
        for file in files {
            assert!(found.iter().any(|path| path == file), "{file}: {found:?}");
        }
        assert!(!found.iter().any(|path| path.contains("pack")), "{found:?}");

        manifest.directory_metadata = None;
        manifest.entries.truncate(1);
        manifest.entries[0].rel_path = ".atp-pack-0".to_string();
        let member = |rel_path: &str| PackedMember {
            rel_path: rel_path.to_string(),
            offset: 0,
            len: 1,
            sha256_hex: String::new(),
            metadata: None,
        };
        manifest.entries[0].members = vec![member("a.txt"), member("sub/b.txt")];
        let found: Vec<String> = paths(&manifest);
        assert_eq!(found, ["a.txt", "sub/b.txt"]);
    }
}
