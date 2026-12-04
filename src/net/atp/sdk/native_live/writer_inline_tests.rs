use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;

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
fn ready<T: std::fmt::Debug>(poll: Poll<io::Result<T>>) -> T {
    match poll {
        Poll::Ready(Ok(value)) => value,
        other => panic!("expected success: {other:?}"),
    }
}
fn read(
    reader: &mut InputReader,
    ctx: &mut Context<'_>,
    count: usize,
) -> Poll<io::Result<Vec<u8>>> {
    let mut bytes = vec![0; count];
    let mut buffer = ReadBuf::new(&mut bytes);
    Pin::new(reader)
        .poll_read(ctx, &mut buffer)
        .map(|result| result.map(|()| buffer.filled().to_vec()))
}

#[test]
fn flush_requires_peer_acknowledgement_even_after_the_source_queue_is_empty() {
    let input = Input::new(4);
    let mut reader = InputReader(Arc::clone(&input));
    let (wake, waker) = counter();
    let mut ctx = Context::from_waker(&waker);
    assert_eq!(ready(input.poll_write(&mut ctx, b"data")), 4);
    assert_eq!(ready(read(&mut reader, &mut ctx, 4)), b"data");
    assert!(input.state.lock().bytes.is_empty());
    for _ in 0..20 {
        assert!(input.poll_flush(&mut ctx).is_pending());
    }
    assert_eq!(wake.0.load(Ordering::SeqCst), 0);
    input.acknowledged(3);
    assert_eq!(wake.0.load(Ordering::SeqCst), 1);
    assert!(input.poll_flush(&mut ctx).is_pending());
    input.acknowledged(4);
    assert_eq!(wake.0.load(Ordering::SeqCst), 2);
    ready(input.poll_flush(&mut ctx));
}

#[test]
fn bounded_writes_return_only_the_accepted_prefix_and_wake_after_reads() {
    let input = Input::new(3);
    let mut reader = InputReader(Arc::clone(&input));
    let (wake, waker) = counter();
    let mut ctx = Context::from_waker(&waker);
    assert_eq!(ready(input.poll_write(&mut ctx, b"abcdef")), 3);
    assert!(input.poll_write(&mut ctx, b"def").is_pending());
    assert_eq!(input.state.lock().accepted, 3);
    assert_eq!(ready(read(&mut reader, &mut ctx, 2)), b"ab");
    assert_eq!(wake.0.load(Ordering::SeqCst), 1);
    assert_eq!(ready(input.poll_write(&mut ctx, b"def")), 2);
    assert_eq!(ready(read(&mut reader, &mut ctx, 3)), b"cde");
    assert_eq!(input.state.lock().high_water, 3);
    assert_eq!(input.state.lock().accepted, 5);
    assert_eq!(input.state.lock().acknowledged, 0);
}

#[test]
fn empty_input_parks_until_explicit_eof_and_eof_preserves_queued_bytes() {
    let input = Input::new(4);
    let mut reader = InputReader(Arc::clone(&input));
    let (wake, waker) = counter();
    let mut ctx = Context::from_waker(&waker);
    assert!(read(&mut reader, &mut ctx, 4).is_pending());
    assert_eq!(wake.0.load(Ordering::SeqCst), 0);
    assert_eq!(ready(input.poll_write(&mut ctx, b"data")), 4);
    notify(input.stop(false));
    assert_eq!(ready(read(&mut reader, &mut ctx, 4)), b"data");
    assert!(ready(read(&mut reader, &mut ctx, 4)).is_empty());
    assert!(input.poll_flush(&mut ctx).is_pending());
    input.acknowledged(4);
    ready(input.poll_flush(&mut ctx));
    assert!(matches!(
        input.poll_write(&mut ctx, b"x"),
        Poll::Ready(Err(_))
    ));
}

#[test]
fn aborted_input_wakes_a_pending_read_and_never_becomes_successful_eof() {
    let input = Input::new(4);
    let mut reader = InputReader(Arc::clone(&input));
    let (wake, waker) = counter();
    let mut ctx = Context::from_waker(&waker);
    assert!(read(&mut reader, &mut ctx, 4).is_pending());
    notify(input.stop(true));
    assert_eq!(wake.0.load(Ordering::SeqCst), 1);
    assert!(matches!(
        read(&mut reader, &mut ctx, 4),
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted
    ));
    assert!(matches!(input.poll_flush(&mut ctx), Poll::Ready(Err(_))));
}

#[test]
fn retired_source_wakes_a_flush_but_leaves_terminal_classification_to_the_join() {
    let input = Input::new(4);
    let mut reader = InputReader(Arc::clone(&input));
    let (wake, waker) = counter();
    let mut ctx = Context::from_waker(&waker);
    assert_eq!(ready(input.poll_write(&mut ctx, b"data")), 4);
    assert_eq!(ready(read(&mut reader, &mut ctx, 4)), b"data");
    input.acknowledged(4);
    assert_eq!(ready(input.poll_write(&mut ctx, b"next")), 4);
    assert!(input.poll_flush(&mut ctx).is_pending());
    drop(reader);
    assert_eq!(wake.0.load(Ordering::SeqCst), 1);
    assert!(input.poll_flush(&mut ctx).is_pending());
    assert!(input.poll_write(&mut ctx, b"late").is_pending());
    let state = input.state.lock();
    assert!(state.bytes.is_empty());
    assert_eq!((state.accepted, state.acknowledged), (8, 4));
}

// br-asupersync-bi2462.57: exercise the real native spawn/join boundary used
// by open_writer with controlled protocol results. These are receipt-retention
// and ownership tests; actual TCP/TLS journeys remain in atp_live_stream.rs.
fn run_writer_runtime(workers: usize, future: impl Future<Output = ()> + Send + 'static) {
    use crate::runtime::RuntimeBuilder;
    use std::time::{Duration, Instant};

    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .with_sharded_state(true)
    }
    .build()
    .expect("native live writer runtime");
    let future: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(future);
    runtime.block_on(runtime.handle().spawn(future));
    let started = Instant::now();
    while !runtime.is_quiescent() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "live writer worker must drain"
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

fn completed_report(success: bool) -> LiveStreamReport {
    let prefix = super::super::LiveStreamPrefix {
        stream_nonce: [0x5a; 32],
        epochs: 3,
        bytes: 17,
        chain: [0xa5; 32],
    };
    LiveStreamReport {
        outcome: if success {
            Ok(super::super::LiveStreamReceipt {
                prefix: prefix.clone(),
                source_sha256: [0x3c; 32],
            })
        } else {
            Err(LiveStreamError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed before final Proof",
            )))
        },
        prefix: Some(prefix),
        sink_written_bytes: 0,
    }
}

fn assert_retained_report(report: &LiveStreamReport, success: bool) {
    let expected = completed_report(success);
    assert_eq!(report.prefix, expected.prefix);
    assert_eq!(report.sink_written_bytes, 0);
    if success {
        assert_eq!(
            report.outcome.as_ref().expect("verified peer Proof retained"),
            expected.outcome.as_ref().unwrap()
        );
    } else {
        match report.outcome.as_ref().unwrap_err() {
            LiveStreamError::Io(error) => {
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
                assert_eq!(error.to_string(), "peer closed before final Proof");
            }
            other => panic!("original protocol failure was lost: {other:?}"),
        }
    }
}

#[test]
fn live_writer_retains_protocol_report_when_late_cancellation_wins_the_join() {
    use crate::io::AsyncWriteExt;
    use crate::sync::Notify;
    use std::time::Duration;

    for workers in [1, 2] {
        for success in [false, true] {
            run_writer_runtime(workers, async move {
                let cx = Cx::current().expect("live writer owner");
                let scope = cx.scope();
                let admission = Arc::new(super::super::Admission {
                    active: AtomicUsize::new(0),
                    capacity: 1,
                });
                let permit = admission.reserve().unwrap();
                let parked = Arc::new(Notify::new());
                let release = Arc::new(Notify::new());
                let worker_parked = Arc::clone(&parked);
                let worker_release = Arc::clone(&release);
                let mut writer = LiveStreamWriter::spawn_worker(
                    &cx,
                    &scope,
                    Input::new(1),
                    move |_child| async move {
                        // Hold a completed protocol result at a genuinely parked
                        // native boundary without acknowledging cancellation.
                        // A final wire poll can return just as abort is published.
                        let report = completed_report(success);
                        let mut waiting = Box::pin(worker_release.notified());
                        poll_fn(|ctx| {
                            assert!(waiting.as_mut().poll(ctx).is_pending());
                            worker_parked.notify_one();
                            Poll::Ready(())
                        })
                        .await;
                        waiting.await;
                        drop(permit);
                        report
                    },
                )
                .unwrap();
                crate::time::timeout(cx.now(), Duration::from_secs(10), parked.notified())
                    .await
                    .expect("worker reached protocol result boundary");
                assert_eq!(admission.active.load(Ordering::Relaxed), 1);
                assert!(writer.terminal().is_none());
                assert!(writer.retained_report().is_none());
                let reason = CancelReason::user("cancel after live protocol result");
                {
                    let mut cancelled = Box::pin(writer.cancel_and_wait(reason.clone()));
                    assert!(
                        cancelled
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                    release.notify_one();
                    let terminal =
                        crate::time::timeout(cx.now(), Duration::from_secs(10), cancelled)
                            .await
                            .expect("cancelled live sender retires");
                    assert!(
                        matches!(terminal, Err(JoinError::Cancelled(actual)) if actual == &reason)
                    );
                }
                assert_eq!(admission.active.load(Ordering::Relaxed), 0);
                for _ in 0..3 {
                    assert!(
                        matches!(writer.finish().await, Err(JoinError::Cancelled(actual)) if actual == &reason)
                    );
                    assert_retained_report(writer.retained_report().unwrap(), success);
                }
                assert_eq!(
                    writer.shutdown().await.unwrap_err().kind(),
                    io::ErrorKind::Interrupted,
                    "retention must preserve the canonical cancelled join"
                );
                assert_retained_report(writer.retained_report().unwrap(), success);
            });
        }
    }
}

#[test]
fn live_writer_retained_report_preserves_successful_terminal_results() {
    use crate::io::AsyncWriteExt;

    for workers in [1, 2] {
        run_writer_runtime(workers, async {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let mut writer = LiveStreamWriter::spawn_worker(
                &cx,
                &scope,
                Input::new(1),
                |_child| async { completed_report(true) },
            )
            .unwrap();
            for _ in 0..3 {
                let terminal: &Result<LiveStreamReport, JoinError> = writer.finish().await;
                assert_retained_report(terminal.as_ref().unwrap(), true);
                assert_retained_report(writer.retained_report().unwrap(), true);
                assert!(writer.terminal().unwrap().is_ok());
            }
            writer.shutdown().await.expect("successful final Proof");
        });
    }
}

#[test]
fn live_writer_does_not_invent_a_report_when_the_worker_panics() {
    for workers in [1, 2] {
        run_writer_runtime(workers, async {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let mut writer = LiveStreamWriter::spawn_worker(
                &cx,
                &scope,
                Input::new(1),
                |_child| async {
                    poll_fn(|_| -> Poll<LiveStreamReport> {
                        panic!("live sender panicked before returning its report")
                    })
                    .await
                },
            )
            .unwrap();
            for _ in 0..3 {
                match writer.finish().await {
                    Err(JoinError::Panicked(payload)) => assert_eq!(
                        payload.message(),
                        "live sender panicked before returning its report"
                    ),
                    other => panic!("sender panic attribution was lost: {other:?}"),
                }
                assert!(writer.retained_report().is_none());
            }
        });
    }
}
