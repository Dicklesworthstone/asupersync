//! Actual RQ peers and publication with faults only at terminal Proof I/O.
//!
//! Bead: asupersync-bi2462.55. The fixture runs the maintained sender/receiver,
//! canonical framing, authentication, hashing and filesystem publication. The
//! receiver's final write witnesses the installed bytes before injecting a
//! failure; no successful report or receipt is substituted. Scratch fixtures
//! remain available at the path logged by each scenario.
//!
//! RCH test filter: `net::atp::transport_rq::receive_outcome_tests`.

use super::*;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll};

#[derive(Clone, Copy, Debug)]
enum TransferMode {
    Udp,
    ControlSource,
    AlreadyInSync,
    DeltaChunks,
}

#[derive(Clone, Copy, Debug)]
enum ReceiptFault {
    None,
    BrokenPipe,
    CancelAndFail,
    MissingClose,
    #[cfg(unix)]
    RefuseDirectorySync,
}

#[derive(Clone, Copy, Debug)]
enum ReceiveEntry {
    Outcome,
    Legacy,
    PublicOnce,
    PublicConnection,
    PublicServe,
    StrictNoop,
}

#[derive(Clone, Default, Debug)]
struct WireWitness {
    control_source: Option<bool>,
    request: Option<DeltaWireMode>,
    receipt: Option<ReceiveReceipt>,
    cleanup_obstruction: Option<PathBuf>,
}

struct ReceiptFaultStream {
    stream: TcpStream,
    cx: Cx,
    destination: PathBuf,
    expected: Vec<u8>,
    fault: ReceiptFault,
    obstruct_cleanup: bool,
    witness: Arc<Mutex<WireWitness>>,
    remaining: usize,
    proof: bool,
}

impl crate::io::AsyncRead for ReceiptFaultStream {
    fn poll_read(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.proof && matches!(this.fault, ReceiptFault::MissingClose) {
            // The sender ends with Close after the real Proof. Only that final
            // read sees EOF; handshake and completion were real TCP.
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_read(task, buf)
    }
}

impl crate::io::AsyncWrite for ReceiptFaultStream {
    fn poll_write(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            let mut bytes = BytesMut::from(buf);
            let frame = AtpFrameCodec::new()
                .decode(&mut bytes)
                .expect("decode the receiver's real frame")
                .expect("FrameTransport writes one complete frame first");
            assert!(bytes.is_empty());
            this.remaining = buf.len();
            this.proof = frame.frame_type() == FrameType::Proof;
            if frame.frame_type() == FrameType::HandshakeAck {
                let ack: HelloAck = parse_json(&frame).unwrap();
                this.witness.lock().unwrap().control_source = Some(ack.control_source_stream);
            }
            if frame.frame_type() == FrameType::ObjectRequest
                && let Ok(request) = parse_json::<RqDeltaObjectRequestEnvelope>(&frame)
            {
                this.witness.lock().unwrap().request = Some(request.request.mode);
                #[cfg(unix)]
                if matches!(this.fault, ReceiptFault::RefuseDirectorySync) {
                    use std::os::unix::fs::PermissionsExt;
                    assert_eq!(request.request.mode, DeltaWireMode::AlreadyInSync);
                    // Search permits reading and hashing the matching file,
                    // while opening this directory for fsync now fails.
                    std::fs::set_permissions(
                        this.destination.parent().unwrap(),
                        std::fs::Permissions::from_mode(0o111),
                    )
                    .unwrap();
                }
            }
            if this.proof {
                let receipt = parse_json::<ReceiveReceipt>(&frame).unwrap_or_else(|_| {
                    parse_json::<RqDeltaProofEnvelope>(&frame)
                        .expect("signed already-in-sync Proof")
                        .receipt
                });
                assert!(receipt.committed && receipt.sha_ok && receipt.merkle_ok);
                assert_eq!(std::fs::read(&this.destination).unwrap(), this.expected);
                this.witness.lock().unwrap().receipt = Some(receipt);
                if this.obstruct_cleanup {
                    let destination_root = this.destination.parent().unwrap();
                    let staging = std::fs::read_dir(destination_root)
                        .unwrap()
                        .map(|entry| entry.unwrap().path())
                        .find(|path| {
                            path.file_name()
                                .unwrap()
                                .to_string_lossy()
                                .starts_with(".atp-rq-staging-")
                        })
                        .expect("completed publication still owns its staging guard");
                    let retained = destination_root.parent().unwrap().join("retained-staging");
                    std::fs::rename(&staging, retained).unwrap();
                    // remove_dir_all must report a non-directory. No permission
                    // assumptions or process-global fault switches are needed.
                    std::fs::write(&staging, b"terminal cleanup obstruction").unwrap();
                    this.witness.lock().unwrap().cleanup_obstruction = Some(staging);
                }
                if matches!(this.fault, ReceiptFault::CancelAndFail) {
                    this.cx.cancel_with(
                        crate::types::CancelKind::User,
                        Some("cancel after verified RQ publication"),
                    );
                }
            }
        }
        if this.proof {
            match this.fault {
                ReceiptFault::BrokenPipe => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "RQ Proof write failed after publication",
                    )));
                }
                ReceiptFault::CancelAndFail => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "RQ terminal write interrupted after publication",
                    )));
                }
                #[cfg(unix)]
                ReceiptFault::RefuseDirectorySync => panic!("Proof preceded directory durability"),
                ReceiptFault::None | ReceiptFault::MissingClose => {}
            }
        }
        match Pin::new(&mut this.stream).poll_write(task, buf) {
            Poll::Ready(Ok(written)) => {
                this.remaining -= written;
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(task)
    }

    fn poll_shutdown(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(task)
    }
}

fn retained_root() -> PathBuf {
    let parent = std::env::temp_dir().canonicalize().unwrap();
    loop {
        let root = parent.join(format!(
            "atp-rq-receive-outcome-{}-{}",
            std::process::id(),
            RQ_STAGING_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&root) {
            Ok(()) => return root,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create retained RQ fixture: {error}"),
        }
    }
}

fn assert_no_staging(destination_root: &Path) {
    assert!(std::fs::read_dir(destination_root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".atp-rq-staging-")
    }));
}

struct TransferRun {
    joined: Result<Result<RqReceiveOutcome, RqError>, crate::runtime::JoinError>,
    sent: Result<SendReport, RqError>,
    witness: WireWitness,
    destination: PathBuf,
    expected: Vec<u8>,
}

fn transfer(
    mode: TransferMode,
    fault: ReceiptFault,
    entry: ReceiveEntry,
    obstruct_cleanup: bool,
) -> TransferRun {
    let root = retained_root();
    eprintln!(
        "bead_id=asupersync-bi2462.55 scenario_id=rq_retained_publication \
         mode={mode:?} fault={fault:?} entry={entry:?} cleanup_fault={obstruct_cleanup} \
         expected_outcome=pass retained={}",
        root.display()
    );
    let source = root.join("payload.bin");
    let destination_root = root.join("inbox");
    std::fs::create_dir(&destination_root).unwrap();
    let destination = destination_root.join("payload.bin");
    let size = if matches!(mode, TransferMode::DeltaChunks) {
        3 * RQ_DELTA_CHUNK_SIZE
    } else {
        16 * 1024
    };
    let baseline = (0..size)
        .map(|index| ((index as u32).wrapping_mul(1_664_525).rotate_left(7) >> 8) as u8)
        .collect::<Vec<_>>();
    let mut expected = baseline.clone();
    if matches!(mode, TransferMode::DeltaChunks) {
        expected[RQ_DELTA_CHUNK_SIZE..2 * RQ_DELTA_CHUNK_SIZE].fill(0xa5);
        std::fs::write(&destination, &baseline).unwrap();
    } else if matches!(mode, TransferMode::AlreadyInSync) {
        std::fs::write(&destination, &expected).unwrap();
    }
    std::fs::write(&source, &expected).unwrap();
    let config = RqConfig {
        symbol_size: 1024,
        max_block_size: if matches!(mode, TransferMode::DeltaChunks) {
            4 * 1024 * 1024
        } else {
            64 * 1024
        },
        repair_overhead: 1.0,
        round0_loss_target: if matches!(mode, TransferMode::Udp) { 0.02 } else { 0.0 },
        udp_fanout: 1,
        max_transfer_bytes: 8 * 1024 * 1024,
        metadata_policy: MetadataPolicy::portable(),
        accept_timeout: Duration::from_secs(10),
        max_feedback_rounds: 4,
        round_tail_drain: Duration::from_millis(5),
        source_retransmit_rounds: 4,
        enable_delta: matches!(mode, TransferMode::AlreadyInSync | TransferMode::DeltaChunks),
        delta_control_timeout: Duration::from_secs(10),
        ..RqConfig::default()
    }
    .with_symbol_auth(SecurityContext::for_testing(138));
    let strict_noop = matches!(entry, ReceiveEntry::StrictNoop);
    let options = RqReceiveOptions::new()
        .with_authenticated_control(strict_noop)
        .with_delta_chunks(matches!(mode, TransferMode::DeltaChunks));
    let sender_config = config.clone();
    let (address_tx, address_rx) = mpsc::channel();
    let sender = std::thread::spawn(move || {
        let address = address_rx.recv_timeout(Duration::from_secs(15)).unwrap();
        let runtime = crate::runtime::RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .enable_platform_reactor(true)
            .build()
            .unwrap();
        runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().unwrap();
            crate::time::timeout(cx.now(), Duration::from_secs(30), async {
                if strict_noop {
                    send_path_with_authenticated_control(&cx, address, &source, sender_config, "sender")
                        .await
                } else if matches!(mode, TransferMode::DeltaChunks) {
                    send_path_with_delta_chunks(&cx, address, &source, sender_config, "sender").await
                } else {
                    send_path(&cx, address, &source, sender_config, "sender").await
                }
            })
            .await
            .expect("sender reaches a real terminal result")
        }))
    });
    let witness = Arc::new(Mutex::new(WireWitness::default()));
    let receiver_witness = Arc::clone(&witness);
    let receiver_destination = destination.clone();
    let receiver_expected = expected.clone();
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .worker_threads(2)
        .enable_platform_reactor(true)
        .build()
        .unwrap();
    let joined = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        address_tx.send(listener.local_addr().unwrap()).unwrap();
        let mut receive = cx
            .spawn(move |child| async move {
                if matches!(entry, ReceiveEntry::PublicOnce) {
                    return receive_once_with_options_and_outcome(
                        &child, &listener, "127.0.0.1", &destination_root,
                        config, "receiver", options,
                    )
                    .await;
                }
                if matches!(entry, ReceiveEntry::PublicServe) {
                    let mut received = None;
                    serve_with_options_and_outcome(
                        &child, listener, "127.0.0.1".into(), destination_root,
                        config, "receiver".into(), options,
                        |result| {
                            assert!(received.is_none(), "one transfer, one callback");
                            received = Some(result);
                            child.cancel_with(crate::types::CancelKind::User, Some("one-shot fixture"));
                            let _ = child.checkpoint();
                        },
                    )
                    .await?;
                    return received.expect("serve callback observes the real receive");
                }
                let (stream, peer) = crate::time::timeout(
                    child.now(), config.accept_timeout, listener.accept(),
                )
                .await
                .expect("sender connects within the fixture deadline")?;
                if matches!(entry, ReceiveEntry::PublicConnection) {
                    return receive_connection_with_options_and_outcome(
                        &child, stream, peer, "127.0.0.1", &destination_root,
                        config, "receiver", options,
                    )
                    .await;
                }
                let transport = FrameTransport::new(ReceiptFaultStream {
                    stream,
                    cx: child.clone(),
                    destination: receiver_destination,
                    expected: receiver_expected,
                    fault,
                    obstruct_cleanup,
                    witness: receiver_witness,
                    remaining: 0,
                    proof: false,
                });
                let result = receive_on_transport_with_options(
                    &child, transport, peer, "127.0.0.1", &destination_root,
                    config, "receiver", options,
                )
                .await;
                if matches!(entry, ReceiveEntry::Legacy) {
                    result.and_then(RqReceiveOutcome::into_result).map(|report| RqReceiveOutcome {
                        report,
                        receipt_error: None,
                        cleanup_error: None,
                        mirror: None,
                    })
                } else {
                    acknowledge_receive_outcome(&child, result)
                }
            })
            .unwrap();
        crate::time::timeout(cx.now(), Duration::from_secs(30), receive.join(&cx))
            .await
            .expect("receiver joins within the fixture deadline")
    }));
    let sent = sender.join().expect("sender thread");
    let witness = witness.lock().unwrap().clone();
    TransferRun { joined, sent, witness, destination, expected }
}

fn assert_committed_report(run: &TransferRun, outcome: &RqReceiveOutcome, expected_bytes: u64) {
    assert!(outcome.report.committed);
    assert_eq!(outcome.report.files, 1);
    assert_eq!(outcome.report.bytes_received, expected_bytes);
    assert!(!outcome.report.transfer_id.is_empty());
    assert_eq!(outcome.report.committed_paths, vec![run.destination.clone()]);
    assert_eq!(std::fs::read(&run.destination).unwrap(), run.expected);
    eprintln!(
        "transfer_id={} committed={} bytes_received={} symbols_accepted={} feedback_rounds={} \
         receipt_error={:?} cleanup_error={:?}",
        outcome.report.transfer_id, outcome.report.committed, outcome.report.bytes_received,
        outcome.report.symbols_accepted, outcome.report.feedback_rounds,
        outcome.receipt_error, outcome.cleanup_error,
    );
}

fn assert_receipt_failure(mode: TransferMode) {
    let mut run = transfer(mode, ReceiptFault::BrokenPipe, ReceiveEntry::Outcome, false);
    let outcome = std::mem::replace(&mut run.joined, Ok(Err(RqError::Cancelled)))
        .expect("receive task joins")
        .expect("local publication completes");
    let bytes = match mode {
        TransferMode::AlreadyInSync => 0,
        TransferMode::DeltaChunks => RQ_DELTA_CHUNK_SIZE as u64,
        TransferMode::Udp | TransferMode::ControlSource => run.expected.len() as u64,
    };
    assert_committed_report(&run, &outcome, bytes);
    match mode {
        TransferMode::Udp => {
            assert_eq!(run.witness.control_source, Some(false));
            assert!(outcome.report.symbols_accepted > 0);
        }
        TransferMode::ControlSource => {
            assert_eq!(run.witness.control_source, Some(true));
            assert_eq!(outcome.report.symbols_accepted, 0);
        }
        TransferMode::AlreadyInSync | TransferMode::DeltaChunks => {
            let expected_mode = if matches!(mode, TransferMode::AlreadyInSync) {
                DeltaWireMode::AlreadyInSync
            } else {
                DeltaWireMode::DeltaChunks
            };
            assert_eq!(run.witness.request, Some(expected_mode));
            assert!(run.witness.receipt.as_ref().unwrap().committed_paths.is_empty());
        }
    }
    assert_eq!(run.witness.receipt.as_ref().unwrap().bytes_received, bytes);
    assert!(run.sent.is_err(), "sender must not invent the missing Proof");
    assert!(outcome.cleanup_error.is_none());
    assert_no_staging(run.destination.parent().unwrap());
    assert!(matches!(
        outcome.into_result(),
        Err(RqError::Io(error)) if error.kind() == io::ErrorKind::BrokenPipe
            && error.to_string() == "RQ Proof write failed after publication"
    ));
}

#[test]
fn udp_outcome_retains_real_publication_when_proof_write_fails() {
    assert_receipt_failure(TransferMode::Udp);
}

#[test]
fn control_source_outcome_retains_real_publication_when_proof_write_fails() {
    assert_receipt_failure(TransferMode::ControlSource);
}

#[test]
fn signed_noop_outcome_retains_revalidated_destination_when_proof_write_fails() {
    assert_receipt_failure(TransferMode::AlreadyInSync);
}

#[test]
fn changed_chunk_outcome_retains_reconstructed_publication_when_proof_write_fails() {
    assert_receipt_failure(TransferMode::DeltaChunks);
}

#[test]
fn strict_noop_confirms_reused_bytes_without_payload() {
    let mut run = transfer(
        TransferMode::AlreadyInSync,
        ReceiptFault::None,
        ReceiveEntry::StrictNoop,
        false,
    );
    let outcome = std::mem::replace(&mut run.joined, Ok(Err(RqError::Cancelled)))
        .unwrap()
        .unwrap();
    assert_committed_report(&run, &outcome, 0);
    assert_eq!(run.witness.request, Some(DeltaWireMode::AlreadyInSync));
    assert!(run.sent.unwrap().receipt.committed);
    assert!(outcome.receipt_error.is_none());
}

#[cfg(unix)]
#[test]
fn strict_noop_withholds_proof_when_destination_parent_cannot_be_synced() {
    use std::os::unix::fs::PermissionsExt;

    let probe = tempfile::tempdir().unwrap();
    std::fs::set_permissions(probe.path(), std::fs::Permissions::from_mode(0o111)).unwrap();
    let can_open = std::fs::File::open(probe.path()).is_ok();
    std::fs::set_permissions(probe.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    if can_open {
        // A privileged runner bypasses the permission used to inject this fault.
        return;
    }
    let run = transfer(
        TransferMode::AlreadyInSync,
        ReceiptFault::RefuseDirectorySync,
        ReceiveEntry::StrictNoop,
        false,
    );
    std::fs::set_permissions(
        run.destination.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    assert_eq!(run.witness.request, Some(DeltaWireMode::AlreadyInSync));
    assert!(run.witness.receipt.is_none());
    assert!(run.sent.is_err());
    let Err(error) = run.joined.expect("receiver joined") else {
        panic!("directory sync failure produced a local commitment");
    };
    assert!(error.to_string().contains("sync committed directory"), "{error}");
    assert_eq!(std::fs::read(run.destination).unwrap(), run.expected);
}

/// The Proof ends the transfer. A Close that never arrives leaves no error on
/// either side (9c3ec8e29).
#[test]
fn signed_noop_outcome_is_complete_when_the_final_close_is_missing() {
    let mut run = transfer(
        TransferMode::AlreadyInSync, ReceiptFault::MissingClose, ReceiveEntry::Outcome, false,
    );
    let outcome = std::mem::replace(&mut run.joined, Ok(Err(RqError::Cancelled))).unwrap().unwrap();
    assert_committed_report(&run, &outcome, 0);
    assert!(run.witness.receipt.is_some(), "the Proof was written");
    assert!(
        outcome.receipt_error.is_none(),
        "{:?}",
        outcome.receipt_error
    );
    assert!(run.sent.as_ref().unwrap().receipt.committed);
    assert!(outcome.cleanup_error.is_none());
    assert_no_staging(run.destination.parent().unwrap());
}

#[test]
fn outcome_retains_cleanup_error_separately_from_publication_and_proof() {
    let mut run = transfer(
        TransferMode::ControlSource, ReceiptFault::None, ReceiveEntry::Outcome, true,
    );
    let outcome = std::mem::replace(&mut run.joined, Ok(Err(RqError::Cancelled))).unwrap().unwrap();
    assert_committed_report(&run, &outcome, run.expected.len() as u64);
    assert!(run.sent.as_ref().unwrap().receipt.committed);
    assert!(outcome.receipt_error.is_none());
    assert!(matches!(outcome.cleanup_error.as_ref(), Some(RqError::Io(_))));
    assert!(run.witness.cleanup_obstruction.unwrap().is_file());
    assert!(matches!(outcome.into_result(), Err(RqError::Io(_))));
}

#[test]
fn outcome_retains_both_errors_and_legacy_conversion_prefers_proof_failure() {
    let mut run = transfer(
        TransferMode::DeltaChunks, ReceiptFault::BrokenPipe, ReceiveEntry::Outcome, true,
    );
    let outcome = std::mem::replace(&mut run.joined, Ok(Err(RqError::Cancelled))).unwrap().unwrap();
    assert_committed_report(&run, &outcome, RQ_DELTA_CHUNK_SIZE as u64);
    assert!(outcome.receipt_error.is_some() && outcome.cleanup_error.is_some());
    assert!(run.sent.is_err());
    assert!(matches!(
        outcome.into_result(),
        Err(RqError::Io(error)) if error.kind() == io::ErrorKind::BrokenPipe
    ));
}

#[test]
fn ordinary_join_retains_publication_after_late_cancel_and_terminal_io_failure() {
    let mut run = transfer(
        TransferMode::ControlSource, ReceiptFault::CancelAndFail, ReceiveEntry::Outcome, false,
    );
    let outcome = std::mem::replace(&mut run.joined, Ok(Err(RqError::Cancelled)))
        .expect("ordinary TaskHandle join retains the acknowledged completed outcome")
        .expect("publication already completed");
    assert_committed_report(&run, &outcome, run.expected.len() as u64);
    assert!(matches!(
        outcome.receipt_error.as_ref(),
        Some(RqError::Io(error)) if error.kind() == io::ErrorKind::Interrupted
    ));
    assert!(run.sent.is_err());
    assert_no_staging(run.destination.parent().unwrap());
}

#[test]
fn legacy_result_conversion_returns_the_original_terminal_error() {
    let run = transfer(
        TransferMode::ControlSource, ReceiptFault::BrokenPipe, ReceiveEntry::Legacy, false,
    );
    assert!(matches!(
        run.joined,
        Ok(Err(RqError::Io(error))) if error.kind() == io::ErrorKind::BrokenPipe
            && error.to_string() == "RQ Proof write failed after publication"
    ));
    assert!(run.sent.is_err());
    assert_eq!(std::fs::read(&run.destination).unwrap(), run.expected);
    assert_no_staging(run.destination.parent().unwrap());
}

#[test]
fn public_outcome_entry_points_deliver_real_matching_receipts() {
    for entry in [ReceiveEntry::PublicOnce, ReceiveEntry::PublicConnection, ReceiveEntry::PublicServe] {
        let mut run = transfer(TransferMode::ControlSource, ReceiptFault::None, entry, false);
        let outcome = std::mem::replace(&mut run.joined, Ok(Err(RqError::Cancelled))).unwrap().unwrap();
        assert_committed_report(&run, &outcome, run.expected.len() as u64);
        let sent = run.sent.unwrap();
        assert_eq!(outcome.report.transfer_id, sent.transfer_id);
        assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
        assert!(outcome.receipt_error.is_none() && outcome.cleanup_error.is_none());
        assert_no_staging(run.destination.parent().unwrap());
    }
}

#[test]
fn failed_integrity_and_incomplete_transfers_never_produce_committed_outcomes() {
    use std::io::Write as _;

    for send_completion in [true, false] {
        let root = retained_root();
        let destination = root.join("inbox");
        std::fs::create_dir(&destination).unwrap();
        let receive_destination = destination.clone();
        let expected = b"expected";
        let digest = EntryDigest {
            rel_path: "payload.bin".into(),
            size: expected.len() as u64,
            content_id: crate::atp::object::ObjectId::content(ContentId::from_bytes(expected)),
            content_sha256: Sha256::digest(expected).into(),
        };
        let root_hash = flat_merkle_root_from_digests(std::slice::from_ref(&digest));
        let transfer_id = transfer_id_hex(&root_hash, digest.size, 1);
        let manifest = TransferManifest {
            transfer_id: transfer_id.clone(),
            root_name: "payload.bin".into(),
            is_directory: false,
            total_bytes: digest.size,
            merkle_root_hex: root_hash.clone(),
            entries: vec![ManifestEntry {
                index: 0,
                rel_path: "payload.bin".into(),
                size: digest.size,
                sha256_hex: hex_encode(&digest.content_sha256),
                members: Vec::new(),
                fragment: None,
            }],
            // Without this commitment protocol 4 refuses the manifest before
            // it looks at a single payload byte.
            metadata: Some(RqMetadataManifest {
                version: RQ_METADATA_MANIFEST_VERSION,
                commitment_hex: rq_metadata_commitment(&[(
                    "payload.bin",
                    &EntryMetadata::default(),
                )]),
                entries: Vec::new(),
                directories: None,
            }),
            delta_manifest: None,
        };
        let hello = Hello {
            protocol: ATP_RQ_PROTOCOL,
            role: "sender".into(),
            peer_id: "raw-negative-peer".into(),
            symbol_size: 1024,
            max_block_size: 64 * 1024,
            symbol_auth: false,
            total_bytes: digest.size,
            prefer_control_source_stream: true,
            delta_transfer_nonce: None,
            delta_client_auth_tag: None,
        };
        let mut frames = vec![
            json_frame(FrameType::Handshake, &hello).unwrap(),
            json_frame(FrameType::ObjectManifest, &manifest).unwrap(),
        ];
        if send_completion {
            frames.push(
                control_source_data_frame_with_auth(&transfer_id, 0, 0, b"tampered", None)
                    .unwrap(),
            );
            frames.push(json_frame(FrameType::ObjectComplete, &RqRoundComplete {
                entry_digests: vec![ObjectCompleteEntryDigest {
                    index: 0,
                    size: digest.size,
                    sha256_hex: hex_encode(&digest.content_sha256),
                }],
                merkle_root_hex: Some(root_hash),
                ..RqRoundComplete::default()
            }).unwrap());
        }
        eprintln!(
            "bead_id=asupersync-bi2462.55 scenario_id=rq_no_false_commit \
             send_completion={send_completion} retained={}", root.display(),
        );
        let (address_tx, address_rx) = mpsc::channel();
        let receiver = std::thread::spawn(move || {
            let runtime = crate::runtime::RuntimeBuilder::multi_thread()
                .worker_threads(2)
                .enable_platform_reactor(true)
                .build()
                .unwrap();
            runtime.block_on(runtime.handle().spawn(async move {
                let cx = Cx::current().unwrap();
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                address_tx.send(listener.local_addr().unwrap()).unwrap();
                let config = RqConfig {
                    repair_overhead: 1.0,
                    accept_timeout: Duration::from_secs(10),
                    ..RqConfig::default()
                }.allow_unauthenticated_for_trusted_transport();
                crate::time::timeout(cx.now(), Duration::from_secs(20),
                    receive_once_with_outcome(
                        &cx, &listener, "127.0.0.1", &receive_destination, config, "receiver",
                    ),
                )
                .await
                .expect("negative receive reaches a terminal error")
            }))
        });
        let address = address_rx.recv_timeout(Duration::from_secs(15)).unwrap();
        let mut raw = std::net::TcpStream::connect(address).unwrap();
        for frame in frames {
            raw.write_all(&frame.to_wire_bytes().unwrap()).unwrap();
        }
        raw.shutdown(std::net::Shutdown::Write).unwrap();
        let result = receiver.join().unwrap();
        if send_completion {
            assert!(matches!(result, Err(RqError::Integrity(_))), "{result:?}");
        } else {
            assert!(matches!(
                result,
                Err(RqError::Io(ref error)) if error.kind() == io::ErrorKind::UnexpectedEof
            ), "{result:?}");
        }
        assert!(!destination.join("payload.bin").exists());
        assert_no_staging(&destination);
    }
}

struct UnexpectedReceiptIo;

impl crate::io::AsyncRead for UnexpectedReceiptIo {
    fn poll_read(
        self: Pin<&mut Self>, _task: &mut Context<'_>, _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        panic!("an oversized Proof must fail before stream I/O")
    }
}

impl crate::io::AsyncWrite for UnexpectedReceiptIo {
    fn poll_write(
        self: Pin<&mut Self>, _task: &mut Context<'_>, _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        panic!("an oversized Proof must fail before stream I/O")
    }

    fn poll_flush(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("an oversized Proof must fail before stream I/O")
    }

    fn poll_shutdown(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("an oversized Proof must fail before stream I/O")
    }
}

#[test]
fn proof_construction_failure_preserves_only_an_already_committed_report() {
    for committed in [true, false] {
        let cx = Cx::for_testing();
        let mut transport = FrameTransport::new(UnexpectedReceiptIo);
        let receipt = ReceiveReceipt {
            committed,
            bytes_received: 8,
            files: 1,
            sha_ok: committed,
            merkle_ok: committed,
            symbols_accepted: 0,
            feedback_rounds: 0,
            reason: None,
            committed_paths: vec!["x".repeat(MAX_FRAME_SIZE as usize + 1)],
        };
        let report = ReceiveReport {
            transfer_id: "oversized-proof".into(),
            bytes_received: 8,
            files: 1,
            committed,
            symbols_accepted: 0,
            feedback_rounds: 0,
            committed_paths: Vec::new(),
            peer: "127.0.0.1:1234".parse().unwrap(),
        };
        let result = futures_lite::future::block_on(finish_receive_with_outcome(
            &cx, &mut transport, receipt, report, "oversized-proof",
        ));
        if committed {
            let outcome = result.expect("the completed local report survives construction failure");
            assert_eq!(outcome.report.transfer_id, "oversized-proof");
            assert!(outcome.report.committed);
            assert!(matches!(outcome.receipt_error, Some(RqError::Frame(_))));
            assert!(outcome.cleanup_error.is_none());
        } else {
            assert!(matches!(result, Err(RqError::Frame(_))), "{result:?}");
        }
    }
}
