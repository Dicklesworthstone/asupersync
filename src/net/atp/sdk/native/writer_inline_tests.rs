use super::super::NativeUploadCleanupError;
use super::*;
use crate::net::atp::sdk::{AtpSdk, SessionConfig};
use crate::net::atp::transport_quic::{QuicConfig, ReceiveReceipt, SendReport};
use crate::runtime::RuntimeBuilder;
use crate::sync::Notify;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;
use std::time::{Duration, Instant};

struct WakeCount(AtomicUsize);
impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
fn counter() -> (Arc<WakeCount>, Waker) {
    let count = Arc::new(WakeCount(AtomicUsize::new(0)));
    (Arc::clone(&count), Waker::from(count))
}
fn read(reader: &mut InputReader, ctx: &mut Context<'_>, size: usize) -> Poll<io::Result<Vec<u8>>> {
    let mut storage = vec![0; size];
    let mut buf = ReadBuf::new(&mut storage);
    Pin::new(reader)
        .poll_read(ctx, &mut buf)
        .map(|result| result.map(|()| buf.filled().to_vec()))
}
fn ready<T: std::fmt::Debug>(poll: Poll<io::Result<T>>) -> T {
    match poll {
        Poll::Ready(Ok(value)) => value,
        other => panic!("expected success: {other:?}"),
    }
}

#[test]
fn full_input_parks_without_self_wakes_and_resumes_after_consumption() {
    let input = Input::new(3);
    let mut reader = InputReader(Arc::clone(&input));
    let (count, waker) = counter();
    let mut ctx = Context::from_waker(&waker);
    assert_eq!(ready(input.poll_write(&mut ctx, b"abcdef")), 3);
    for _ in 0..20 {
        assert!(input.poll_write(&mut ctx, b"def").is_pending());
    }
    assert_eq!(count.0.load(Ordering::SeqCst), 0);
    assert_eq!(
        input.state.lock().accepted,
        3,
        "pending writes accept nothing"
    );
    assert_eq!(ready(read(&mut reader, &mut ctx, 2)), b"ab");
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert_eq!(ready(input.poll_write(&mut ctx, b"def")), 2);
    assert_eq!(ready(read(&mut reader, &mut ctx, 3)), b"cde");
    assert_eq!(input.state.lock().high_water, 3);
}

#[test]
fn empty_input_waits_for_data_and_explicit_eof_drains_the_final_tail() {
    let input = Input::new(7);
    let mut reader = InputReader(Arc::clone(&input));
    let (count, waker) = counter();
    let mut ctx = Context::from_waker(&waker);
    assert!(read(&mut reader, &mut ctx, 3).is_pending());
    assert_eq!(count.0.load(Ordering::SeqCst), 0);
    assert_eq!(ready(input.poll_write(&mut ctx, b"abcdefg")), 7);
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    notify(input.stop(false));
    assert_eq!(ready(read(&mut reader, &mut ctx, 3)), b"abc");
    assert_eq!(ready(read(&mut reader, &mut ctx, 3)), b"def");
    assert_eq!(ready(read(&mut reader, &mut ctx, 3)), b"g");
    assert!(ready(read(&mut reader, &mut ctx, 3)).is_empty());
    assert!(matches!(
        input.poll_write(&mut ctx, b"x"),
        Poll::Ready(Err(_))
    ));
}

#[test]
fn flush_requires_spool_acknowledgement_not_just_an_empty_pipe() {
    let input = Input::new(3);
    let mut reader = InputReader(Arc::clone(&input));
    let (count, waker) = counter();
    let mut ctx = Context::from_waker(&waker);
    ready(input.poll_write(&mut ctx, b"abc"));
    assert_eq!(ready(read(&mut reader, &mut ctx, 3)), b"abc");
    assert!(input.state.lock().bytes.is_empty());
    assert!(input.poll_flush(&mut ctx).is_pending());
    input.on_spooled(2);
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert!(input.poll_flush(&mut ctx).is_pending());
    input.on_spooled(3);
    ready(input.poll_flush(&mut ctx));
    assert_eq!(input.state.lock().spooled, 3);
}

#[test]
fn abort_is_not_eof_and_reader_loss_wakes_a_full_producer() {
    let input = Input::new(1);
    let mut reader = InputReader(Arc::clone(&input));
    let (count, waker) = counter();
    let mut ctx = Context::from_waker(&waker);
    ready(input.poll_write(&mut ctx, b"x"));
    assert!(input.poll_write(&mut ctx, b"y").is_pending());
    drop(reader);
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert!(matches!(
        input.poll_write(&mut ctx, b"y"),
        Poll::Ready(Err(_))
    ));

    let input = Input::new(1);
    reader = InputReader(Arc::clone(&input));
    assert!(read(&mut reader, &mut ctx, 1).is_pending());
    notify(input.stop(true));
    assert!(matches!(read(&mut reader, &mut ctx, 1),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted));
    assert!(matches!(input.poll_flush(&mut ctx), Poll::Ready(Err(_))));
}

#[test]
fn queue_wraparound_preserves_every_byte_under_all_small_capacities() {
    for capacity in 1..17 {
        let input = Input::new(capacity);
        let mut reader = InputReader(Arc::clone(&input));
        let mut ctx = Context::from_waker(Waker::noop());
        let expected: Vec<u8> = (0u8..=255).cycle().take(4097).collect();
        let mut accepted = 0;
        let mut observed = Vec::new();
        while observed.len() < expected.len() {
            if accepted < expected.len() {
                match input.poll_write(&mut ctx, &expected[accepted..]) {
                    Poll::Ready(Ok(n)) => accepted += n,
                    Poll::Pending => {}
                    other @ Poll::Ready(_) => panic!("unexpected write: {other:?}"),
                }
            }
            if accepted == expected.len() {
                notify(input.stop(false));
            }
            observed.extend(ready(read(&mut reader, &mut ctx, 3)));
            input.on_spooled(observed.len() as u64);
            assert!(input.state.lock().bytes.len() <= capacity);
        }
        ready(input.poll_flush(&mut ctx));
        assert_eq!(observed, expected);
        assert!(ready(read(&mut reader, &mut ctx, 1)).is_empty());
        assert!(input.state.lock().high_water <= capacity);
    }
}

// br-asupersync-bi2462.53/.54: these exercise the real native spawn/join
// classification used by open_writer, with a controlled completed-upload
// result. They prove retention and ownership, not a new network transfer;
// the public UDP/TLS writer journeys remain in tests/atp_native_sdk/writer.rs.
fn run_writer_runtime(workers: usize, future: impl Future<Output = ()> + Send + 'static) {
    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .with_sharded_state(true)
    }
    .build()
    .expect("native writer runtime");
    let future: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(future);
    runtime.block_on(runtime.handle().spawn(future));
    let started = Instant::now();
    while !runtime.is_quiescent() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "writer worker must drain"
        );
        runtime.block_on(crate::runtime::yield_now());
    }
    assert!(
        runtime
            .task_inspector(Default::default())
            .list_tasks()
            .is_empty()
    );
    assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
    assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
}

fn writer_client() -> NativeTransferClient {
    AtpSdk::new_in_process(SessionConfig {
        max_concurrent_transfers: 1,
        ..SessionConfig::default()
    })
    .native_transfers(QuicConfig::default().use_transport_authenticated_symbols())
    .expect("native admission domain")
}

fn completed_upload(cleanup_failed: bool) -> NativeUploadReport {
    NativeUploadReport {
        outcome: Ok(SendReport {
            transfer_id: "retained-upload-id".to_string(),
            bytes_sent: 17,
            files: 1,
            symbols_sent: 4,
            feedback_rounds: 1,
            merkle_root_hex: "retained-merkle-root".to_string(),
            receipt: ReceiveReceipt {
                committed: true,
                bytes_received: 17,
                files: 1,
                sha_ok: true,
                merkle_ok: true,
                symbols_accepted: 3,
                feedback_rounds: 1,
                decode_count: 1,
                decode_micros: 7,
                reason: None,
                committed_paths: vec!["committed/payload.bin".to_string()],
            },
            peer: "127.0.0.1:1234".parse().unwrap(),
        }),
        spooled_bytes: 17,
        source_sha256: Some([0xa5; 32]),
        cleanup_error: cleanup_failed.then(|| NativeUploadCleanupError {
            directory: PathBuf::from("retained-spool"),
            error: io::Error::new(io::ErrorKind::PermissionDenied, "spool cleanup refused"),
        }),
    }
}

fn assert_upload_report(report: &NativeUploadReport, cleanup_failed: bool) {
    let expected = completed_upload(cleanup_failed);
    let actual = report
        .outcome
        .as_ref()
        .expect("known peer receipt retained");
    let expected_send = expected.outcome.as_ref().unwrap();
    assert_eq!(actual.transfer_id, expected_send.transfer_id);
    assert_eq!(actual.bytes_sent, expected_send.bytes_sent);
    assert_eq!(actual.files, expected_send.files);
    assert_eq!(actual.symbols_sent, expected_send.symbols_sent);
    assert_eq!(actual.feedback_rounds, expected_send.feedback_rounds);
    assert_eq!(actual.merkle_root_hex, expected_send.merkle_root_hex);
    assert_eq!(actual.receipt, expected_send.receipt);
    assert_eq!(actual.peer, expected_send.peer);
    assert_eq!(report.spooled_bytes, expected.spooled_bytes);
    assert_eq!(report.source_sha256, expected.source_sha256);
    if cleanup_failed {
        let cleanup = report
            .cleanup_error
            .as_ref()
            .expect("cleanup failure retained");
        assert_eq!(cleanup.directory, PathBuf::from("retained-spool"));
        assert_eq!(cleanup.error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(cleanup.error.to_string(), "spool cleanup refused");
    } else {
        assert!(report.cleanup_error.is_none());
    }
}

#[test]
fn native_writer_retains_report_when_cancellation_wins_after_cleanup() {
    use crate::io::AsyncWriteExt;

    for workers in [1, 2] {
        run_writer_runtime(workers, async move {
            let cx = Cx::current().expect("native writer owner");
            let scope = cx.scope();
            let client = writer_client();
            let admission = client.admit().unwrap();
            let parked = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let worker_parked = Arc::clone(&parked);
            let worker_release = Arc::clone(&release);
            let mut writer = NativeUploadWriter::spawn_worker(
                &cx,
                &scope,
                Input::new(1),
                move |_child| async move {
                    // The known peer result and cleanup diagnostic exist before
                    // the owner cancels. Hold the final cleanup completion here,
                    // without acknowledging cancellation, as blocking I/O does.
                    let report = completed_upload(true);
                    let mut waiting = Box::pin(worker_release.notified());
                    poll_fn(|poll_cx| {
                        assert!(waiting.as_mut().poll(poll_cx).is_pending());
                        worker_parked.notify_one();
                        Poll::Ready(())
                    })
                    .await;
                    waiting.await;
                    drop(admission);
                    report
                },
            )
            .unwrap();
            crate::time::timeout(cx.now(), Duration::from_secs(10), parked.notified())
                .await
                .expect("worker reached the cleanup completion boundary");
            assert_eq!(client.active_transfers(), 1);
            assert!(writer.terminal().is_none());
            assert!(writer.retained_report().is_none());
            let reason = CancelReason::user("cancel after peer receipt and cleanup result");
            {
                let mut cancel = Box::pin(writer.cancel_and_wait(reason.clone()));
                assert!(
                    cancel
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
                release.notify_one();
                let terminal = crate::time::timeout(cx.now(), Duration::from_secs(10), cancel)
                    .await
                    .expect("cancelled worker must retire");
                assert!(matches!(terminal, Err(JoinError::Cancelled(actual)) if actual == &reason));
            }
            assert_eq!(client.active_transfers(), 0);
            for _ in 0..3 {
                assert!(
                    matches!(writer.terminal(), Some(Err(JoinError::Cancelled(actual))) if actual == &reason)
                );
                assert!(
                    matches!(writer.finish().await, Err(JoinError::Cancelled(actual)) if actual == &reason)
                );
                assert_upload_report(writer.retained_report().expect("late report"), true);
            }
            assert_eq!(
                writer.shutdown().await.unwrap_err().kind(),
                io::ErrorKind::Interrupted,
                "retention must not replace the canonical cancelled join with success"
            );
            assert_upload_report(writer.retained_report().unwrap(), true);
        });
    }
}

#[test]
fn native_writer_retained_report_preserves_the_successful_terminal_api() {
    use crate::io::AsyncWriteExt;

    for workers in [1, 2] {
        run_writer_runtime(workers, async move {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let client = writer_client();
            let admission = client.admit().unwrap();
            let mut writer = NativeUploadWriter::spawn_worker(
                &cx,
                &scope,
                Input::new(1),
                move |_child| async move {
                    drop(admission);
                    completed_upload(false)
                },
            )
            .unwrap();
            for _ in 0..3 {
                let terminal: &Result<NativeUploadReport, JoinError> = writer.finish().await;
                assert_upload_report(terminal.as_ref().expect("original successful join"), false);
                assert_upload_report(writer.retained_report().unwrap(), false);
                assert!(writer.terminal().unwrap().is_ok());
            }
            writer
                .shutdown()
                .await
                .expect("successful shutdown remains successful");
            assert_eq!(client.active_transfers(), 0);
        });
    }
}

#[test]
fn native_writer_has_no_report_when_worker_panics_before_upload_returns() {
    for workers in [1, 2] {
        run_writer_runtime(workers, async move {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let client = writer_client();
            let admission = client.admit().unwrap();
            let mut writer = NativeUploadWriter::spawn_worker(
                &cx,
                &scope,
                Input::new(1),
                move |_child| async move {
                    let _admission = admission;
                    poll_fn(|_| -> Poll<NativeUploadReport> {
                        panic!("upload failed before returning its report")
                    })
                    .await
                },
            )
            .unwrap();
            for _ in 0..3 {
                match writer.finish().await {
                    Err(JoinError::Panicked(payload)) => {
                        assert_eq!(
                            payload.message(),
                            "upload failed before returning its report"
                        );
                    }
                    other => panic!("worker panic attribution was lost: {other:?}"),
                }
                assert!(writer.retained_report().is_none());
                assert!(matches!(
                    writer.terminal(),
                    Some(Err(JoinError::Panicked(_)))
                ));
            }
            assert_eq!(client.active_transfers(), 0);
        });
    }
}
