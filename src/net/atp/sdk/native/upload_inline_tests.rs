use super::*;

#[test]
fn upload_names_cannot_escape_the_spool_or_alias_windows_devices() {
    for name in [
        "", ".", "..", "../file", "a/b", "a\\b", "C:foo", "NUL", "x.", "x ",
    ] {
        assert!(
            NativeUploadOptions::new("spool", name).validate().is_err(),
            "{name:?}"
        );
    }
    assert!(
        NativeUploadOptions::new("spool", "payload.bin")
            .validate()
            .is_ok()
    );
}

#[test]
fn bounded_reads_probe_only_one_byte_past_the_limit_without_overflow() {
    assert_eq!(read_window(65536, 0, 0), 1);
    assert_eq!(read_window(65536, 100, 99), 2);
    assert_eq!(read_window(65536, 100, 100), 1);
    assert_eq!(read_window(65536, u64::MAX, 0), 65536);
    assert_eq!(read_window(65536, u64::MAX, u64::MAX), 1);
    for limit in 0..128 {
        for written in 0..=limit {
            let window = read_window(17, limit, written);
            assert!((1..=17).contains(&window));
            assert!(window as u64 <= limit - written + 1);
        }
    }
}

#[test]
fn buffer_reader_delivers_exact_prefixes_and_only_then_eof() {
    let mut reader = BufferReader(b"abcdefg");
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut output = Vec::new();
    loop {
        let mut bytes = [0u8; 3];
        let mut buf = ReadBuf::new(&mut bytes);
        assert!(matches!(
            Pin::new(&mut reader).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        if buf.filled().is_empty() {
            break;
        }
        output.extend_from_slice(buf.filled());
    }
    assert_eq!(output, b"abcdefg");
}

mod source_clock {
    use super::*;
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId, Time};
    use std::cell::Cell;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Wake, Waker};

    fn virtual_owner(now: Time, task: u32) -> (Cx, Arc<VirtualClock>, TimerDriverHandle) {
        let clock = Arc::new(VirtualClock::starting_at(now));
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let cx = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(task, 0),
            Budget::INFINITE,
            None,
            None,
            None,
            Some(timer.clone()),
            None,
        );
        (cx, clock, timer)
    }

    struct GatedReader<'a> {
        ready: &'a Cell<bool>,
        polls: &'a Cell<usize>,
        polling_task: TaskId,
    }

    impl AsyncRead for GatedReader<'_> {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            assert_eq!(
                Cx::current().unwrap().task_id(),
                self.polling_task,
                "the source retains the polling task's authority"
            );
            self.polls.set(self.polls.get() + 1);
            if self.ready.get() {
                buffer.put_slice(b"x");
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn source_idle_deadline_uses_owner_clock_and_preserves_ready_boundary() {
        for foreign_now in [Time::ZERO, Time::from_secs(1_000_000)] {
            // Pending at the deadline, ready at the deadline, ready too late,
            // and dropped while pending all exercise the real source wait.
            for finish in 0..4 {
                let (owner, clock, timer) = virtual_owner(Time::from_nanos(100), 10);
                let (foreign, _, foreign_timer) = virtual_owner(foreign_now, 11);
                let polling_task = foreign.task_id();
                let _ambient = Cx::set_current(Some(foreign));
                let ready = Cell::new(false);
                let polls = Cell::new(0);
                let mut reader = GatedReader {
                    ready: &ready,
                    polls: &polls,
                    polling_task,
                };
                let mut buffer = [0_u8; 1];
                let mut read = Box::pin(read_source(
                    &owner,
                    &mut reader,
                    &mut buffer,
                    Duration::from_nanos(10),
                ));
                let wakes = Arc::new(WakeCount::default());
                let waker = Waker::from(Arc::clone(&wakes));
                let mut task = Context::from_waker(&waker);
                assert!(read.as_mut().poll(&mut task).is_pending());
                assert_eq!(timer.pending_count(), 1);
                assert_eq!(foreign_timer.pending_count(), 0);
                assert_eq!(owner.inner.read().cancel_waker_registrations.len(), 1);

                clock.advance(9);
                assert_eq!(timer.process_timers(), 0);
                assert!(read.as_mut().poll(&mut task).is_pending());
                assert_eq!(polls.get(), 2);
                if finish != 3 {
                    ready.set(finish != 0);
                    clock.advance(if finish == 2 { 2 } else { 1 });
                    assert!(
                        timer.process_timers() > 0,
                        "owner clock wakes the source wait"
                    );
                    assert!(wakes.0.load(Ordering::SeqCst) > 0);
                    let result = read.as_mut().poll(&mut task);
                    if finish == 1 {
                        assert!(matches!(result, Poll::Ready(Ok(1))));
                    } else {
                        assert!(matches!(
                            result,
                            Poll::Ready(Err(NativeUploadError::SourceTimeout))
                        ));
                    }
                    assert_eq!(polls.get(), if finish == 2 { 2 } else { 3 });
                }
                drop(read);
                assert_eq!(timer.pending_count(), 0);
                assert_eq!(foreign_timer.pending_count(), 0);
                assert!(owner.inner.read().cancel_waker_registrations.is_empty());
            }
        }
    }

    #[test]
    fn owner_cancellation_wakes_a_quiet_source_without_consuming_foreign_cancellation() {
        let (owner, _, timer) = virtual_owner(Time::from_nanos(100), 20);
        let (foreign, _, foreign_timer) = virtual_owner(Time::ZERO, 21);
        let polling_task = foreign.task_id();
        foreign.cancel_with(crate::types::CancelKind::User, Some("foreign cancellation"));
        let _ambient = Cx::set_current(Some(foreign));
        let ready = Cell::new(false);
        let polls = Cell::new(0);
        let mut reader = GatedReader {
            ready: &ready,
            polls: &polls,
            polling_task,
        };
        let mut buffer = [0_u8; 1];
        let mut read = Box::pin(read_source(
            &owner,
            &mut reader,
            &mut buffer,
            Duration::from_nanos(10),
        ));
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut task = Context::from_waker(&waker);
        assert!(read.as_mut().poll(&mut task).is_pending());
        assert_eq!(polls.get(), 1);
        let before = wakes.0.load(Ordering::SeqCst);
        owner.cancel_with(
            crate::types::CancelKind::User,
            Some("source owner cancelled"),
        );
        assert!(wakes.0.load(Ordering::SeqCst) > before);
        let expected = owner.cancel_reason().unwrap();
        assert!(matches!(
            read.as_mut().poll(&mut task),
            Poll::Ready(Err(NativeUploadError::Cancelled { reason: Some(reason) }))
                if reason == expected
        ));
        assert_eq!(polls.get(), 1, "cancelled source must not be read again");
        drop(read);
        assert_eq!(timer.pending_count(), 0);
        assert_eq!(foreign_timer.pending_count(), 0);
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    }

    /// A socket that finds its task cancelled while it is read.
    struct InterruptedReader(Option<Cx>);

    impl AsyncRead for InterruptedReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if let Some(owner) = &self.0 {
                owner.cancel_with(
                    crate::types::CancelKind::User,
                    Some("source owner cancelled"),
                );
            }
            Poll::Ready(Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")))
        }
    }

    /// br-asupersync-bi2462.358: the source can see the cancellation before
    /// the upload does. That was reported as an I/O error, without the reason.
    #[test]
    fn a_source_that_sees_the_cancellation_first_does_not_hide_its_reason() {
        for cancelled in [true, false] {
            let (owner, _, _) = virtual_owner(Time::from_nanos(100), 22);
            let mut reader = InterruptedReader(cancelled.then(|| owner.clone()));
            let mut buffer = [0_u8; 1];
            let mut read = Box::pin(read_source(
                &owner,
                &mut reader,
                &mut buffer,
                Duration::from_nanos(10),
            ));
            let mut task = Context::from_waker(Waker::noop());
            let Poll::Ready(Err(error)) = read.as_mut().poll(&mut task) else {
                panic!("the failed read ends the upload");
            };
            match error {
                NativeUploadError::Cancelled {
                    reason: Some(reason),
                } if cancelled => assert_eq!(Some(reason), owner.cancel_reason()),
                // Without a cancellation it is an error of the source.
                NativeUploadError::Io(error) if !cancelled => {
                    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                }
                other => panic!("cancelled={cancelled}: {other:?}"),
            }
        }
    }

    #[test]
    fn driverless_source_owner_keeps_its_wall_clock_budget_under_foreign_time() {
        let owner = {
            let _owner = Cx::set_current(Some(Cx::for_testing()));
            let deadline = crate::time::wall_now() + Duration::from_secs(60);
            Cx::for_testing_with_budget(Budget::INFINITE.with_deadline(deadline))
        };
        assert!(owner.timer_driver().is_none());
        let (foreign, _, foreign_timer) = virtual_owner(Time::from_nanos(u64::MAX - 1), 31);
        let polling_task = foreign.task_id();
        let _ambient = Cx::set_current(Some(foreign));
        assert!(
            validate_upload(&owner, &NativeUploadOptions::new("spool", "payload.bin")).is_ok(),
            "upload admission must check the owner's wall-clock deadline"
        );
        let ready = Cell::new(false);
        let polls = Cell::new(0);
        let mut reader = GatedReader {
            ready: &ready,
            polls: &polls,
            polling_task,
        };
        let mut buffer = [0_u8; 1];
        let mut read = Box::pin(read_source(
            &owner,
            &mut reader,
            &mut buffer,
            Duration::from_secs(30),
        ));
        let mut task = Context::from_waker(Waker::noop());
        assert!(read.as_mut().poll(&mut task).is_pending());
        assert_eq!(polls.get(), 1);
        assert!(
            checkpoint(&owner).is_ok(),
            "post-read and publication checkpoints use the same owner clock"
        );
        assert!(owner.cancel_reason().is_none());
        assert_eq!(foreign_timer.pending_count(), 0);
        drop(read);
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    }
}
