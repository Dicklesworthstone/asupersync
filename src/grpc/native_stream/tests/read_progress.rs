//! ReadBuf progress and terminal read failures through both native call owners.

use super::*;
use std::sync::atomic::AtomicBool;

#[derive(Clone, Copy, Debug)]
enum ReadCompletion {
    Ready,
    Pending,
    Interrupted,
    Failed,
}

struct ProgressIo {
    inner: FixtureIo,
    completion: ReadCompletion,
    ready_reads: usize,
    empty_interrupts: usize,
    fail_on_empty: bool,
    failed: bool,
    after_read: Option<Box<dyn FnOnce() + Send>>,
}

impl AsyncRead for ProgressIo {
    fn poll_read(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        assert!(!this.failed, "read polled after terminal read failure");
        if this.empty_interrupts != 0 {
            this.empty_interrupts -= 1;
            this.inner.probe.read_calls.fetch_add(1, Ordering::SeqCst);
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        let result = Pin::new(&mut this.inner).poll_read(task, buf);
        if let Some(after_read) = this.after_read.take() {
            after_read();
        }
        if buf.filled().is_empty() {
            if this.fail_on_empty
                && this.inner.probe.position.load(Ordering::SeqCst) == this.inner.bytes.len()
            {
                this.failed = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "response read failed",
                )));
            }
            return result;
        }
        if this.ready_reads != 0 {
            this.ready_reads -= 1;
            return result;
        }
        match this.completion {
            ReadCompletion::Ready => result,
            ReadCompletion::Pending => Poll::Pending,
            ReadCompletion::Interrupted => Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
            ReadCompletion::Failed => {
                this.failed = true;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "response read failed",
                )))
            }
        }
    }
}

impl AsyncWrite for ProgressIo {
    fn poll_write(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        assert!(!this.failed, "write polled after terminal read failure");
        Pin::new(&mut this.inner).poll_write(task, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        assert!(!this.failed, "flush polled after terminal read failure");
        Pin::new(&mut this.inner).poll_flush(task)
    }

    fn poll_shutdown(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        assert!(!this.failed, "shutdown polled after terminal read failure");
        Pin::new(&mut this.inner).poll_shutdown(task)
    }
}

fn progress_io(
    wire: Vec<u8>,
    chunk: usize,
    completion: ReadCompletion,
) -> (ProgressIo, Arc<Probe>) {
    let (inner, probe) = fixture(wire, chunk, false);
    (
        ProgressIo {
            inner,
            completion,
            ready_reads: 0,
            empty_interrupts: 0,
            fail_on_empty: false,
            failed: false,
            after_read: None,
        },
        probe,
    )
}

enum Call {
    Server(NativeServerStream<ProgressIo, IdentityCodec>),
    Duplex(NativeDuplexStream<ProgressIo, IdentityCodec>),
}

impl Call {
    fn new(duplex: bool, cx: &Cx, io: ProgressIo, config: NativeStreamConfig) -> Self {
        if duplex {
            Self::Duplex(
                NativeDuplexStream::new(
                    cx,
                    io,
                    "localhost",
                    "/test.Service/Exchange",
                    Request::new(()),
                    IdentityCodec,
                    config,
                )
                .unwrap(),
            )
        } else {
            Self::Server(
                NativeServerStream::new(
                    cx,
                    io,
                    "localhost",
                    "/test.Service/Watch",
                    Request::new(Bytes::from_static(b"request")),
                    IdentityCodec,
                    config,
                )
                .unwrap(),
            )
        }
    }

    fn keepalive(self) -> Self {
        let policy = NativeStreamKeepalive::new(Duration::from_secs(2), Duration::from_secs(1))
            .unwrap()
            .with_progress_aware_timeout();
        match self {
            Self::Server(call) => Self::Server(call.with_keepalive(policy).unwrap()),
            Self::Duplex(call) => Self::Duplex(call.with_keepalive(policy).unwrap()),
        }
    }

    fn message(&mut self) -> Result<Option<Bytes>, Status> {
        match self {
            Self::Server(call) => run(call.message()),
            Self::Duplex(call) => loop {
                match run(call.next_event())? {
                    Some(NativeDuplexEvent::Message(message)) => return Ok(Some(message)),
                    Some(NativeDuplexEvent::RequestFlushed) => {}
                    None => return Ok(None),
                }
            },
        }
    }

    // A broken connection must not announce another usable request slot.
    fn message_after_failure(&mut self) -> Result<Option<Bytes>, Status> {
        match self {
            Self::Server(call) => run(call.message()),
            Self::Duplex(call) => {
                let result = run(call.next_event())?;
                assert!(!call.request_ready());
                match result {
                    Some(NativeDuplexEvent::Message(message)) => Ok(Some(message)),
                    Some(NativeDuplexEvent::RequestFlushed) => {
                        panic!("failed reader published RequestFlushed")
                    }
                    None => Ok(None),
                }
            }
        }
    }

    fn poll(&mut self, task: &mut Context<'_>) -> bool {
        match self {
            Self::Server(call) => call.poll_message(task).is_pending(),
            Self::Duplex(call) => call.poll_event(task).is_pending(),
        }
    }
}

fn two_messages() -> Vec<u8> {
    let mut wire = start();
    let mut data = message(b"first");
    data.extend(message(b"second"));
    wire.extend(frame(0, 0, &data));
    wire
}

#[test]
fn pending_and_interrupted_reads_preserve_every_fragment_in_both_stream_modes() {
    for duplex in [false, true] {
        for completion in [ReadCompletion::Pending, ReadCompletion::Interrupted] {
            let mut wire = two_messages();
            wire.extend(headers(&[("grpc-status", "0")], true));
            let (mut io, probe) = progress_io(wire, 1, completion);
            io.empty_interrupts = 3;
            let mut call = Call::new(duplex, &Cx::for_testing(), io, NativeStreamConfig::default());
            assert_eq!(call.message().unwrap().unwrap().as_ref(), b"first");
            assert_eq!(call.message().unwrap().unwrap().as_ref(), b"second");
            assert!(call.message().unwrap().is_none());
            assert!(probe.read_calls.load(Ordering::SeqCst) > POLL_STEPS);
            assert_eq!(probe.drops.load(Ordering::SeqCst), 1);
        }
    }
}

#[test]
fn complete_peer_response_wins_over_filled_read_error_and_retires_transport() {
    for duplex in [false, true] {
        for reject in [false, true] {
            for failed_write in [false, true] {
                let mut wire = two_messages();
                wire.extend(headers(
                    &[("grpc-status", if reject { "7" } else { "0" })],
                    true,
                ));
                let (io, probe) = progress_io(wire, FRAME_BYTES, ReadCompletion::Failed);
                if failed_write {
                    *probe.write_limit.lock().unwrap() = Some(0);
                }
                let mut call =
                    Call::new(duplex, &Cx::for_testing(), io, NativeStreamConfig::default());
                assert_eq!(
                    call.message_after_failure().unwrap().unwrap().as_ref(),
                    b"first"
                );
                assert_eq!(probe.drops.load(Ordering::SeqCst), 1);
                assert_eq!(
                    call.message_after_failure().unwrap().unwrap().as_ref(),
                    b"second"
                );
                let end = call.message_after_failure();
                if reject {
                    assert_eq!(end.unwrap_err().code(), Code::PermissionDenied);
                } else {
                    assert!(end.unwrap().is_none());
                }
                assert!(call.message_after_failure().unwrap().is_none());
                assert_eq!(probe.read_calls.load(Ordering::SeqCst), 1);
            }
        }
    }
}

#[test]
fn incomplete_frames_or_messages_defer_original_failure_until_complete_messages_are_consumed() {
    for duplex in [false, true] {
        for partial_frame in [false, true] {
            for failed_write in [false, true] {
                let mut wire = two_messages();
                let mut incomplete = frame(0, 0, &message(b"unfinished"));
                if partial_frame {
                    incomplete.truncate(incomplete.len() - 3);
                } else {
                    incomplete = frame(0, 0, &message(b"unfinished")[..7]);
                }
                wire.extend(incomplete);
                let (io, probe) = progress_io(wire, FRAME_BYTES, ReadCompletion::Failed);
                if failed_write {
                    *probe.write_limit.lock().unwrap() = Some(0);
                }
                let mut call =
                    Call::new(duplex, &Cx::for_testing(), io, NativeStreamConfig::default());
                assert_eq!(
                    call.message_after_failure().unwrap().unwrap().as_ref(),
                    b"first"
                );
                assert_eq!(
                    call.message_after_failure().unwrap().unwrap().as_ref(),
                    b"second"
                );
                let failure = call.message_after_failure().unwrap_err();
                let expected = if failed_write {
                    io_status(io::ErrorKind::BrokenPipe.into())
                } else {
                    io_status(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "response read failed",
                    ))
                };
                assert_eq!(failure.code(), expected.code());
                assert_eq!(failure.message(), expected.message());
                assert!(call.message_after_failure().unwrap().is_none());
                assert_eq!(probe.read_calls.load(Ordering::SeqCst), 1);
                assert_eq!(probe.drops.load(Ordering::SeqCst), 1);
            }
        }
    }
}

#[test]
fn duplex_read_ahead_keeps_complete_messages_before_empty_error_or_eof() {
    for eof in [false, true] {
        let (mut io, probe) = progress_io(two_messages(), FRAME_BYTES, ReadCompletion::Ready);
        io.fail_on_empty = !eof;
        io.inner.eof = eof;
        let mut call = Call::new(true, &Cx::for_testing(), io, NativeStreamConfig::default());
        assert_eq!(
            call.message_after_failure().unwrap().unwrap().as_ref(),
            b"first"
        );
        assert_eq!(probe.drops.load(Ordering::SeqCst), 1);
        assert_eq!(
            call.message_after_failure().unwrap().unwrap().as_ref(),
            b"second"
        );
        assert_eq!(
            call.message_after_failure().unwrap_err().code(),
            Code::Unavailable
        );
        assert!(call.message_after_failure().unwrap().is_none());
        assert_eq!(probe.read_calls.load(Ordering::SeqCst), 2);
    }
}

#[test]
fn read_failure_revokes_a_previously_available_duplex_request_slot() {
    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(20)));
    let cx = timed_cx(&clock);
    let (io, probe) = progress_io(two_messages(), FRAME_BYTES, ReadCompletion::Failed);
    probe.readable.store(0, Ordering::SeqCst);
    let Call::Duplex(mut call) = Call::new(true, &cx, io, NativeStreamConfig::default()) else {
        unreachable!();
    };
    assert!(matches!(
        run(call.next_event()).unwrap(),
        Some(NativeDuplexEvent::RequestFlushed)
    ));
    assert!(call.request_ready());
    probe.readable.store(usize::MAX, Ordering::SeqCst);
    assert!(matches!(
        run(call.next_event()).unwrap(),
        Some(NativeDuplexEvent::Message(value)) if value.as_ref() == b"first"
    ));
    assert!(!call.request_ready());
    assert_eq!(
        call.queue_message(&Bytes::from_static(b"too-late"))
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        call.close_requests().unwrap_err().code(),
        Code::FailedPrecondition
    );
    assert_eq!(probe.drops.load(Ordering::SeqCst), 1);
    assert!(matches!(
        run(call.next_event()).unwrap(),
        Some(NativeDuplexEvent::Message(value)) if value.as_ref() == b"second"
    ));
    assert_eq!(probe.read_calls.load(Ordering::SeqCst), 2);
    let policy =
        NativeStreamKeepalive::new(Duration::from_secs(2), Duration::from_secs(1)).unwrap();
    assert_eq!(
        call.with_keepalive(policy).unwrap_err().code(),
        Code::FailedPrecondition,
        "retired transport cannot install another keepalive policy"
    );
}

#[test]
fn cancellation_or_deadline_during_read_refuses_its_progress_without_retrying() {
    for duplex in [false, true] {
        for deadline in [false, true] {
            for completion in [
                ReadCompletion::Ready,
                ReadCompletion::Pending,
                ReadCompletion::Interrupted,
                ReadCompletion::Failed,
            ] {
                let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(20)));
                let cx = timed_cx(&clock);
                let mut wire = two_messages();
                wire.extend(headers(&[("grpc-status", "0")], true));
                let (mut io, probe) = progress_io(wire, FRAME_BYTES, completion);
                let owner = cx.clone();
                let advance = Arc::clone(&clock);
                io.after_read = Some(Box::new(move || {
                    if deadline {
                        advance.advance_to(Time::from_secs(22));
                    } else {
                        owner.cancel_with(CancelKind::User, Some("cancel from reader"));
                    }
                }));
                let config = NativeStreamConfig {
                    timeout: Some(Duration::from_secs(1)),
                    ..NativeStreamConfig::default()
                };
                let mut call = Call::new(duplex, &cx, io, config);
                assert_eq!(
                    call.message_after_failure().unwrap_err().code(),
                    if deadline {
                        Code::DeadlineExceeded
                    } else {
                        Code::Cancelled
                    }
                );
                assert!(call.message_after_failure().unwrap().is_none());
                assert_eq!(probe.read_calls.load(Ordering::SeqCst), 1);
                assert_eq!(probe.drops.load(Ordering::SeqCst), 1);
            }
        }
    }
}

#[test]
fn expired_keepalive_drains_failed_read_progress_and_prior_body_before_reporting_status() {
    for duplex in [false, true] {
        for terminal in [false, true] {
            let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(20)));
            let cx = timed_cx(&clock);
            let initial = start().len();
            let mut wire = two_messages();
            if terminal {
                wire.extend(headers(&[("grpc-status", "0")], true));
            }
            let (mut io, probe) = progress_io(
                wire,
                FRAME_BYTES,
                if terminal {
                    ReadCompletion::Failed
                } else {
                    ReadCompletion::Ready
                },
            );
            io.ready_reads = 1;
            io.fail_on_empty = !terminal;
            probe.readable.store(initial, Ordering::SeqCst);
            let mut call = Call::new(duplex, &cx, io, NativeStreamConfig::default()).keepalive();
            match &mut call {
                Call::Server(call) => {
                    run(call.headers()).unwrap();
                }
                Call::Duplex(call) => assert!(matches!(
                    run(call.next_event()).unwrap(),
                    Some(NativeDuplexEvent::RequestFlushed)
                )),
            }
            let mut task = Context::from_waker(Waker::noop());
            clock.advance_to(Time::from_secs(22));
            assert!(call.poll(&mut task), "probe waits for peer response");
            clock.advance_to(Time::from_secs(23));
            probe.readable.store(usize::MAX, Ordering::SeqCst);
            assert_eq!(
                call.message_after_failure().unwrap().unwrap().as_ref(),
                b"first"
            );
            assert_eq!(probe.drops.load(Ordering::SeqCst), 1);
            assert_eq!(
                call.message_after_failure().unwrap().unwrap().as_ref(),
                b"second"
            );
            let end = call.message_after_failure();
            if terminal {
                assert!(end.unwrap().is_none());
            } else {
                assert_eq!(end.unwrap_err().code(), Code::Unavailable);
            }
            assert!(call.message_after_failure().unwrap().is_none());
        }
    }
}

struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn empty_interrupted_reads_yield_at_the_cooperative_budget() {
    let (mut io, probe) = progress_io(Vec::new(), FRAME_BYTES, ReadCompletion::Ready);
    io.empty_interrupts = usize::MAX;
    let mut call = Call::new(false, &Cx::for_testing(), io, NativeStreamConfig::default());
    let flag = Arc::new(WakeFlag(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&flag));
    let mut task = Context::from_waker(&waker);
    assert!(call.poll(&mut task));
    assert_eq!(probe.read_calls.load(Ordering::SeqCst), POLL_STEPS);
    assert!(flag.0.load(Ordering::SeqCst));
}
