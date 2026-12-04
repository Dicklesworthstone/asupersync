//! Real ATP/TCP publication with deterministic faults at the final Proof write.
//!
//! Bead: asupersync-bi2462.63. As with the existing AbortAtReceipt fixture,
//! only the terminal I/O boundary is faulted. Both ATP engines, the canonical
//! codec, delta negotiation, hashing and filesystem publication are real.
//! The frame witness avoids mistaking an existing delta baseline for a new
//! commit. Fixtures are retained without cleanup.

use super::*;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll};

#[derive(Clone, Copy, Debug)]
enum ReceiptFault {
    None,
    BrokenPipe,
    Park,
    CancelAndPark,
}

#[derive(Clone, Copy, Debug)]
enum ReceiveEntry {
    Outcome,
    Legacy,
    PublicOnce,
}

#[derive(Clone, Default)]
struct WireWitness {
    request: Option<DeltaObjectRequest>,
    receipt: Option<ReceiveReceipt>,
}

/// Pass through all real TCP traffic, then fault the actual Proof frame before
/// any of its bytes reach the socket. Earlier ObjectRequest frames establish
/// which receive path was exercised. Partial socket writes remain pass-through.
struct ReceiptFaultStream {
    stream: TcpStream,
    cx: Cx,
    destination: PathBuf,
    expected: Vec<u8>,
    fault: ReceiptFault,
    witness: Arc<Mutex<WireWitness>>,
    remaining: usize,
    proof: bool,
}

impl crate::io::AsyncRead for ReceiptFaultStream {
    fn poll_read(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
        buf: &mut crate::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(task, buf)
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
                .expect("decode the receiver's actual frame")
                .expect("FrameTransport starts each write with a whole frame");
            assert!(bytes.is_empty());
            this.remaining = buf.len();
            this.proof = frame.frame_type() == FrameType::Proof;
            if frame.frame_type() == FrameType::ObjectRequest {
                this.witness.lock().unwrap().request = Some(parse_json(&frame).unwrap());
            }
            if this.proof {
                let receipt: ReceiveReceipt = parse_json(&frame).unwrap();
                if receipt.committed {
                    assert!(receipt.sha_ok && receipt.merkle_ok);
                    assert_eq!(std::fs::read(&this.destination).unwrap(), this.expected);
                    assert_no_staging(this.destination.parent().unwrap());
                } else {
                    assert!(!this.destination.exists());
                }
                this.witness.lock().unwrap().receipt = Some(receipt);
                if matches!(this.fault, ReceiptFault::CancelAndPark) {
                    this.cx.cancel_with(
                        crate::types::CancelKind::User,
                        Some("receipt cancelled after verified publication"),
                    );
                }
            }
        }
        if this.proof {
            match this.fault {
                ReceiptFault::BrokenPipe => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "receipt fault after verified publication",
                    )));
                }
                ReceiptFault::Park | ReceiptFault::CancelAndPark => return Poll::Pending,
                ReceiptFault::None => {}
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

fn assert_no_staging(destination: &Path) {
    assert!(std::fs::read_dir(destination).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".atp-staging-")
    }));
}

fn retained_root() -> PathBuf {
    let parent = std::env::temp_dir().canonicalize().unwrap();
    loop {
        let root = parent.join(format!(
            "atp-tcp-receive-outcome-{}-{}",
            std::process::id(),
            STAGING_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&root) {
            Ok(()) => return root,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create retained outcome fixture: {error}"),
        }
    }
}

struct TransferRun {
    joined: Result<Result<ReceiveOutcome, TransportError>, crate::runtime::JoinError>,
    sent: Result<SendReport, TransportError>,
    witness: WireWitness,
    destination: PathBuf,
    expected: Vec<u8>,
}

fn transfer(
    mode: DeltaWireMode,
    fault: ReceiptFault,
    entry: ReceiveEntry,
    corrupt_data: bool,
) -> TransferRun {
    let root = retained_root();
    eprintln!(
        "receipt outcome mode={mode:?} fault={fault:?} entry={entry:?} retained={}",
        root.display()
    );
    let source = root.join("payload.bin");
    let destination_root = root.join("inbox");
    std::fs::create_dir(&destination_root).unwrap();
    let destination = destination_root.join("payload.bin");
    let mut baseline = vec![1_u8; 3 * 4096];
    baseline[4096..8192].fill(2);
    baseline[8192..].fill(3);
    let mut expected = baseline.clone();
    expected[4096..8192].fill(4);
    std::fs::write(&source, &expected).unwrap();
    match mode {
        DeltaWireMode::DeltaChunks => std::fs::write(&destination, &baseline).unwrap(),
        DeltaWireMode::AlreadyInSync => std::fs::write(&destination, &expected).unwrap(),
        DeltaWireMode::FullObject => {}
    }
    let config = TransferConfig {
        chunk_size: 4096,
        metadata_policy: MetadataPolicy::portable(),
        enable_delta: !matches!(mode, DeltaWireMode::FullObject),
        accept_timeout: Duration::from_secs(10),
        idle_timeout: if matches!(fault, ReceiptFault::Park) {
            Duration::from_secs(3)
        } else {
            Duration::from_secs(10)
        },
        ..TransferConfig::default()
    };
    let sender_config = TransferConfig {
        idle_timeout: Duration::from_secs(10),
        ..config.clone()
    };
    let (address_tx, address_rx) = mpsc::channel();
    let sender = std::thread::spawn(move || {
        let address = address_rx.recv_timeout(Duration::from_secs(15)).unwrap();
        let runtime = crate::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().unwrap();
            send_path(&cx, address, &source, sender_config, "outcome-sender").await
        }))
    });
    let witness = Arc::new(Mutex::new(WireWitness::default()));
    let receiver_witness = Arc::clone(&witness);
    let receiver_destination = destination.clone();
    let receiver_expected = expected.clone();
    let runtime = crate::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    let joined = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        address_tx.send(listener.local_addr().unwrap()).unwrap();
        let mut receive = cx
            .spawn(move |child| async move {
                if matches!(entry, ReceiveEntry::PublicOnce) {
                    return receive_once_with_outcome(
                        &child,
                        &listener,
                        &destination_root,
                        config,
                        "outcome-receiver",
                    )
                    .await;
                }
                let (stream, peer) = with_transport_timeout(
                    &child,
                    config.accept_timeout,
                    "accept outcome test sender",
                    listener.accept(),
                )
                .await?;
                let faulted = ReceiptFaultStream {
                    stream,
                    cx: child.clone(),
                    destination: receiver_destination,
                    expected: receiver_expected,
                    fault,
                    witness: receiver_witness,
                    remaining: 0,
                    proof: false,
                };
                let tamper: Option<Tamper> = if corrupt_data {
                    Some(Box::new(|frame| {
                        let mut payload = frame.payload().to_vec();
                        *payload.last_mut().expect("nonempty ObjectData") ^= 0x80;
                        Frame::new(ProtocolVersion::CURRENT, FrameType::ObjectData, payload)
                            .unwrap()
                    }))
                } else {
                    None
                };
                let transport = FrameTransport::new(TamperingStream {
                    stream: faulted,
                    codec: AtpFrameCodec::new(),
                    incoming: BytesMut::new(),
                    outgoing: Vec::new(),
                    served: 0,
                    target: FrameType::ObjectData,
                    tamper,
                });
                if matches!(entry, ReceiveEntry::Legacy) {
                    receive_on_transport(
                        &child,
                        transport,
                        peer,
                        &destination_root,
                        config,
                        "legacy-receiver",
                    )
                    .await
                    .map(|report| ReceiveOutcome {
                        report,
                        receipt_error: None,
                    })
                } else {
                    receive_on_transport_with_outcome(
                        &child,
                        transport,
                        peer,
                        &destination_root,
                        config,
                        "outcome-receiver",
                    )
                    .await
                }
            })
            .unwrap();
        receive.join(&cx).await
    }));
    let sent = sender.join().expect("real sender thread");
    let witness = witness.lock().unwrap().clone();
    TransferRun {
        joined,
        sent,
        witness,
        destination,
        expected,
    }
}

fn assert_receipt_write_failure(mode: DeltaWireMode) {
    let run = transfer(mode, ReceiptFault::BrokenPipe, ReceiveEntry::Outcome, false);
    let outcome = run
        .joined
        .expect("receive task joined")
        .expect("local commit");
    assert!(outcome.report.committed);
    assert_eq!(outcome.report.files, 1);
    assert!(!outcome.report.transfer_id.is_empty());
    assert_eq!(run.witness.request.unwrap().mode, mode);
    let expected_bytes = match mode {
        DeltaWireMode::FullObject => 3 * 4096,
        DeltaWireMode::DeltaChunks => 4096,
        DeltaWireMode::AlreadyInSync => 0,
    };
    assert_eq!(outcome.report.bytes_received, expected_bytes);
    if matches!(mode, DeltaWireMode::AlreadyInSync) {
        assert!(outcome.report.committed_paths.is_empty());
    } else {
        assert_eq!(
            outcome.report.committed_paths,
            vec![run.destination.clone()]
        );
    }
    let receipt = run.witness.receipt.expect("actual Proof reached the fault");
    assert!(receipt.committed && receipt.sha_ok && receipt.merkle_ok);
    assert_eq!(receipt.bytes_received, expected_bytes);
    assert!(run.sent.is_err(), "the sender must not invent a receipt");
    assert_eq!(std::fs::read(&run.destination).unwrap(), run.expected);
    assert_no_staging(run.destination.parent().unwrap());
    assert!(matches!(
        outcome.receipt_error.as_ref(),
        Some(TransportError::Io(error)) if error.kind() == io::ErrorKind::BrokenPipe
    ));
    assert!(matches!(
        outcome.into_result(),
        Err(TransportError::Io(error))
            if error.kind() == io::ErrorKind::BrokenPipe
                && error.to_string() == "receipt fault after verified publication"
    ));
}

#[test]
fn full_object_outcome_retains_committed_files_when_proof_write_fails() {
    assert_receipt_write_failure(DeltaWireMode::FullObject);
}

#[test]
fn delta_outcome_retains_committed_files_when_proof_write_fails() {
    assert_receipt_write_failure(DeltaWireMode::DeltaChunks);
}

#[test]
fn already_in_sync_outcome_retains_verification_when_proof_write_fails() {
    assert_receipt_write_failure(DeltaWireMode::AlreadyInSync);
}

#[test]
fn outcome_retains_receipt_timeout_after_verified_publication() {
    let run = transfer(
        DeltaWireMode::FullObject,
        ReceiptFault::Park,
        ReceiveEntry::Outcome,
        false,
    );
    let outcome = run.joined.unwrap().unwrap();
    assert!(outcome.report.committed);
    assert!(matches!(
        outcome.receipt_error,
        Some(TransportError::Timeout {
            operation: "send proof",
            ..
        })
    ));
    assert!(run.sent.is_err());
    assert_eq!(std::fs::read(&run.destination).unwrap(), run.expected);
    assert_no_staging(run.destination.parent().unwrap());
}

#[test]
fn outcome_acknowledges_cancel_only_after_retaining_the_unread_committed_receipt() {
    let run = transfer(
        DeltaWireMode::FullObject,
        ReceiptFault::CancelAndPark,
        ReceiveEntry::Outcome,
        false,
    );
    let outcome = run
        .joined
        .expect("the ordinary join must retain the acknowledged terminal outcome")
        .expect("publication completed before cancellation");
    assert!(outcome.report.committed);
    assert!(matches!(
        outcome.receipt_error,
        Some(TransportError::Cancelled)
    ));
    assert!(run.sent.is_err());
    assert_eq!(std::fs::read(&run.destination).unwrap(), run.expected);
    assert_no_staging(run.destination.parent().unwrap());
}

#[test]
fn legacy_receive_still_returns_the_original_receipt_write_error() {
    let run = transfer(
        DeltaWireMode::FullObject,
        ReceiptFault::BrokenPipe,
        ReceiveEntry::Legacy,
        false,
    );
    assert!(matches!(
        run.joined,
        Ok(Err(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::BrokenPipe
                && error.to_string() == "receipt fault after verified publication"
    ));
    assert!(run.sent.is_err());
    assert_eq!(std::fs::read(&run.destination).unwrap(), run.expected);
}

#[test]
fn public_once_outcome_delivers_a_real_receipt_for_a_successful_transfer() {
    let run = transfer(
        DeltaWireMode::FullObject,
        ReceiptFault::None,
        ReceiveEntry::PublicOnce,
        false,
    );
    let outcome = run.joined.unwrap().unwrap();
    let sent = run.sent.expect("the sender received the actual Proof");
    assert!(outcome.receipt_error.is_none());
    assert!(outcome.report.committed);
    assert_eq!(outcome.report.transfer_id, sent.transfer_id);
    assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
    assert_eq!(std::fs::read(&run.destination).unwrap(), run.expected);
    assert_no_staging(run.destination.parent().unwrap());
}

#[test]
fn failed_verification_returns_no_committed_outcome_and_publishes_nothing() {
    let run = transfer(
        DeltaWireMode::FullObject,
        ReceiptFault::None,
        ReceiveEntry::Outcome,
        true,
    );
    assert!(matches!(run.joined, Ok(Err(TransportError::Integrity(_)))));
    assert!(run.sent.is_err());
    assert!(!run.witness.receipt.unwrap().committed);
    assert!(!run.destination.exists());
    assert_no_staging(run.destination.parent().unwrap());
}
