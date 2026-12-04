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
fn read(output: &Output, ctx: &mut Context<'_>, count: usize) -> Poll<Vec<u8>> {
    let mut bytes = vec![0; count];
    let mut buffer = ReadBuf::new(&mut bytes);
    output
        .poll_read(ctx, &mut buffer)
        .map(|()| buffer.filled().to_vec())
}

#[test]
fn empty_pipe_parks_without_spinning_and_only_latest_reader_is_woken() {
    let output = Output::new(3);
    let (stale, stale_waker) = counter();
    let (latest, latest_waker) = counter();
    let mut stale_ctx = Context::from_waker(&stale_waker);
    let mut latest_ctx = Context::from_waker(&latest_waker);
    assert!(read(&output, &mut stale_ctx, 2).is_pending());
    for _ in 0..20 {
        assert!(read(&output, &mut latest_ctx, 2).is_pending());
    }
    assert_eq!(latest.0.load(Ordering::SeqCst), 0);
    assert_eq!(ready(output.poll_write(&mut stale_ctx, b"abcde")), 3);
    assert_eq!(stale.0.load(Ordering::SeqCst), 0);
    assert_eq!(latest.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        read(&output, &mut latest_ctx, 2),
        Poll::Ready(b"ab".to_vec())
    );
    assert_eq!(
        read(&output, &mut latest_ctx, 2),
        Poll::Ready(b"c".to_vec())
    );
    assert!(read(&output, &mut latest_ctx, 2).is_pending());
    let state = output.state.lock();
    assert_eq!(
        (state.accepted, state.consumed, state.high_water),
        (3, 3, 3)
    );
}

#[test]
fn epoch_flush_requires_full_consumption_and_never_acknowledges_buffering() {
    let output = Output::new(4);
    let (count, waker) = counter();
    let mut ctx = Context::from_waker(&waker);
    assert_eq!(ready(output.poll_write(&mut ctx, b"abcd")), 4);
    assert!(output.poll_write(&mut ctx, b"next").is_pending());
    assert!(output.poll_flush(&mut ctx).is_pending());
    assert_eq!(count.0.load(Ordering::SeqCst), 0);
    assert_eq!(read(&output, &mut ctx, 3), Poll::Ready(b"abc".to_vec()));
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert!(output.poll_flush(&mut ctx).is_pending());
    assert_eq!(read(&output, &mut ctx, 3), Poll::Ready(b"d".to_vec()));
    assert_eq!(count.0.load(Ordering::SeqCst), 2);
    ready(output.poll_flush(&mut ctx));
}

#[test]
fn producer_drop_keeps_verified_bytes_but_cannot_create_eof() {
    let output = Output::new(4);
    let sink = OutputSink(Arc::clone(&output));
    let (count, waker) = counter();
    let mut ctx = Context::from_waker(&waker);
    assert!(read(&output, &mut ctx, 4).is_pending());
    drop(sink);
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert!(read(&output, &mut ctx, 4).is_pending());

    let sink = OutputSink(Arc::clone(&output));
    assert_eq!(ready(output.poll_write(&mut ctx, b"safe")), 4);
    drop(sink);
    assert_eq!(read(&output, &mut ctx, 4), Poll::Ready(b"safe".to_vec()));
    assert!(read(&output, &mut ctx, 4).is_pending());
}

#[test]
fn cancellation_discards_unread_bytes_and_wakes_a_parked_epoch_flush() {
    let output = Output::new(4);
    let (count, waker) = counter();
    let mut ctx = Context::from_waker(&waker);
    assert_eq!(ready(output.poll_write(&mut ctx, b"data")), 4);
    assert_eq!(read(&output, &mut ctx, 1), Poll::Ready(b"d".to_vec()));
    assert!(output.poll_flush(&mut ctx).is_pending());
    output.abort();
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert!(matches!(output.poll_flush(&mut ctx), Poll::Ready(Err(_))));
    assert!(matches!(
        output.poll_write(&mut ctx, b"x"),
        Poll::Ready(Err(_))
    ));
    let state = output.state.lock();
    assert!(state.bytes.is_empty());
    assert_eq!((state.accepted, state.consumed), (4, 1));
    drop(state);
    output.abort();
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
}

#[test]
fn wraparound_reads_preserve_order_and_the_byte_bound() {
    let output = Output::new(7);
    let waker = Waker::noop();
    let mut ctx = Context::from_waker(waker);
    let input: Vec<u8> = (0..=255).cycle().take(2048).collect();
    let mut sent = 0;
    let mut received = Vec::new();
    while received.len() < input.len() {
        if sent < input.len() {
            if let Poll::Ready(Ok(count)) = output.poll_write(&mut ctx, &input[sent..]) {
                sent += count;
            }
        }
        if let Poll::Ready(bytes) = read(&output, &mut ctx, 3) {
            received.extend_from_slice(&bytes);
        }
    }
    assert_eq!(received, input);
    assert_eq!(output.state.lock().high_water, 7);
    ready(output.poll_flush(&mut ctx));
}

// br-asupersync-bi2462.57: these controlled results exercise the native
// spawn/join boundary used by open_reader. Actual TCP/TLS and verified-byte
// delivery remain covered by the public journeys in atp_live_stream.rs.
fn run_reader_runtime(workers: usize, future: impl Future<Output = ()> + Send + 'static) {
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
    .expect("native live reader runtime");
    let future: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(future);
    runtime.block_on(runtime.handle().spawn(future));
    let started = Instant::now();
    while !runtime.is_quiescent() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "live reader worker must drain"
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
        stream_nonce: [0x69; 32],
        epochs: 2,
        bytes: 13,
        chain: [0x96; 32],
    };
    LiveStreamReport {
        outcome: if success {
            Ok(super::super::LiveStreamReceipt {
                prefix: prefix.clone(),
                source_sha256: [0x5a; 32],
            })
        } else {
            Err(LiveStreamError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "sink failed after a partial epoch",
            )))
        },
        prefix: Some(prefix),
        sink_written_bytes: if success { 13 } else { 17 },
    }
}

fn assert_retained_report(report: &LiveStreamReport, success: bool) {
    let expected = completed_report(success);
    assert_eq!(report.prefix, expected.prefix);
    assert_eq!(report.sink_written_bytes, expected.sink_written_bytes);
    if success {
        assert_eq!(
            report.outcome.as_ref().expect("final protocol result retained"),
            expected.outcome.as_ref().unwrap()
        );
    } else {
        match report.outcome.as_ref().unwrap_err() {
            LiveStreamError::Io(error) => {
                assert_eq!(error.kind(), io::ErrorKind::WriteZero);
                assert_eq!(error.to_string(), "sink failed after a partial epoch");
            }
            other => panic!("original sink failure was lost: {other:?}"),
        }
    }
}

#[test]
fn live_reader_retains_protocol_report_when_late_cancellation_wins_the_join() {
    use crate::io::AsyncReadExt;
    use crate::sync::Notify;
    use std::time::Duration;

    for workers in [1, 2] {
        for success in [false, true] {
            run_reader_runtime(workers, async move {
                let cx = Cx::current().expect("live reader owner");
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
                let mut reader = LiveStreamReader::spawn_worker(
                    &cx,
                    &scope,
                    Output::new(1),
                    move |_child| async move {
                        // The result and sink-write accounting are known before
                        // cancellation. Park without acknowledging it, as a
                        // completing wire operation can race a late abort.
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
                assert!(reader.terminal().is_none());
                assert!(reader.retained_report().is_none());
                let reason = CancelReason::user("cancel after live receiver result");
                {
                    let mut cancelled = Box::pin(reader.cancel_and_wait(reason.clone()));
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
                            .expect("cancelled live receiver retires");
                    assert!(
                        matches!(terminal, Err(JoinError::Cancelled(actual)) if actual == &reason)
                    );
                }
                assert_eq!(admission.active.load(Ordering::Relaxed), 0);
                for _ in 0..3 {
                    assert!(
                        matches!(reader.wait_terminal().await, Err(JoinError::Cancelled(actual)) if actual == &reason)
                    );
                    assert_retained_report(reader.retained_report().unwrap(), success);
                }
                let mut byte = [0];
                assert_eq!(
                    reader.read(&mut byte).await.unwrap_err().kind(),
                    io::ErrorKind::Interrupted,
                    "a retained report must not turn cancelled reads into EOF"
                );
                assert_retained_report(reader.retained_report().unwrap(), success);
            });
        }
    }
}

#[test]
fn live_reader_retained_report_preserves_successful_terminal_results() {
    use crate::io::AsyncReadExt;

    for workers in [1, 2] {
        run_reader_runtime(workers, async {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let mut reader = LiveStreamReader::spawn_worker(
                &cx,
                &scope,
                Output::new(1),
                |_child| async { completed_report(true) },
            )
            .unwrap();
            for _ in 0..3 {
                let terminal: &Result<LiveStreamReport, JoinError> = reader.wait_terminal().await;
                assert_retained_report(terminal.as_ref().unwrap(), true);
                assert_retained_report(reader.retained_report().unwrap(), true);
                assert!(reader.terminal().unwrap().is_ok());
            }
            let mut byte = [0];
            assert_eq!(reader.read(&mut byte).await.unwrap(), 0);
        });
    }
}

#[test]
fn live_reader_does_not_invent_a_report_when_the_worker_panics() {
    for workers in [1, 2] {
        run_reader_runtime(workers, async {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let mut reader = LiveStreamReader::spawn_worker(
                &cx,
                &scope,
                Output::new(1),
                |_child| async {
                    poll_fn(|_| -> Poll<LiveStreamReport> {
                        panic!("live receiver panicked before returning its report")
                    })
                    .await
                },
            )
            .unwrap();
            for _ in 0..3 {
                match reader.wait_terminal().await {
                    Err(JoinError::Panicked(payload)) => assert_eq!(
                        payload.message(),
                        "live receiver panicked before returning its report"
                    ),
                    other => panic!("receiver panic attribution was lost: {other:?}"),
                }
                assert!(reader.retained_report().is_none());
            }
        });
    }
}
