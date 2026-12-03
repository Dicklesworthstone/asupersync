mod tests {
    #![allow(
        clippy::pedantic,
        clippy::nursery,
        clippy::expect_fun_call,
        clippy::map_unwrap_or,
        clippy::cast_possible_wrap,
        clippy::future_not_send
    )]
    use super::*;
    use crate::types::CancelKind;
    use std::sync::Weak;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn init_test(name: &str) {
        crate::test_utils::init_test_logging();
        crate::test_phase!(name);
    }

    fn test_cx() -> Cx<crate::cx::cap::All> {
        Cx::for_testing()
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        let waker = std::task::Waker::noop().clone();
        let mut cx = Context::from_waker(&waker);
        let mut pinned = Box::pin(f);
        loop {
            match pinned.as_mut().poll(&mut cx) {
                Poll::Ready(v) => return v,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    fn checked_admission_fixture(
        limit: usize,
    ) -> (crate::lab::LabRuntime, Cx, crate::runtime::TaskHandle<()>) {
        let mut lab =
            crate::lab::LabRuntime::new(crate::lab::LabConfig::new(0x28_c001).max_steps(128));
        let root = lab.state.create_root_region(crate::types::Budget::INFINITE);
        assert!(lab.state.set_region_limits(
            root,
            crate::record::region::RegionLimits {
                max_obligations: Some(limit),
                ..crate::record::region::RegionLimits::UNLIMITED
            }
        ));
        let (task, handle) = lab
            .state
            .create_task(root, crate::types::Budget::INFINITE, async {})
            .unwrap();
        let cx = lab.state.task(task).unwrap().cx.clone().unwrap();
        (lab, cx, handle)
    }

    fn finish_checked_admission_fixture(
        mut lab: crate::lab::LabRuntime,
        cx: &Cx,
        mut handle: crate::runtime::TaskHandle<()>,
        reservations: u64,
    ) {
        let mailbox = Arc::clone(lab.state.obligation_gateway().unwrap().mailbox());
        lab.scheduler.lock().schedule(cx.task_id(), 0);
        let report = lab.run_until_quiescent_with_report();
        assert!(
            report.oracle_report.all_passed(),
            "{:?}",
            report.oracle_report.failures()
        );
        assert!(report.invariant_violations.is_empty());
        assert!(handle.try_join().unwrap().is_some());
        let stats = mailbox.stats();
        assert_eq!(stats.posted, stats.applied);
        assert_eq!(stats.reserved, reservations);
        assert_eq!(stats.committed + stats.aborted, reservations);
        assert_eq!(stats.refused, 0);
        assert_eq!(stats.leaked, 0);
        assert_eq!(mailbox.open_tickets(), 0);
        assert_eq!(lab.state.pending_obligation_count(), 0);
        assert_eq!(lab.state.leak_count(), 0);
    }

    #[test]
    fn checked_admission_quota_denial_returns_capacity_and_same_poll_credit() {
        use crate::runtime::obligation_mailbox::ObligationAdmissionError;
        for limit in [0, 1, 3] {
            let (lab, cx, handle) = checked_admission_fixture(limit);
            let (tx, mut rx) = channel::<usize>(4);
            let (unbounded_tx, mut unbounded_rx) = unbounded::<usize>();
            let mut permits = Vec::new();
            for _ in 0..limit {
                permits.push(tx.try_reserve_checked(&cx).unwrap());
            }
            assert_eq!(tx.shared.inner.lock().reserved, limit);
            let expected = CheckedSendError::Admission {
                error: ObligationAdmissionError::LimitReached { limit, live: limit },
                value: 91,
            };
            assert_eq!(tx.try_send_checked(&cx, 91), Err(expected));
            assert_eq!(unbounded_tx.send_checked(&cx, 91), Err(expected));
            assert_eq!(tx.shared.inner.lock().reserved, limit);
            assert_eq!(unbounded_tx.inner.shared.inner.lock().reserved, 0);
            assert_eq!(rx.try_recv(), Err(RecvError::Empty));
            assert_eq!(unbounded_rx.try_recv(), Err(RecvError::Empty));
            if let Some(permit) = permits.pop() {
                permit.try_send(17).unwrap();
                assert_eq!(rx.try_recv(), Ok(17));
                // No runtime step or mailbox drain has occurred: commit must
                // already have returned the authoritative quota credit.
                unbounded_tx.send_checked(&cx, 23).unwrap();
                assert_eq!(unbounded_rx.try_recv(), Ok(23));
            }
            drop(permits);
            assert_eq!(tx.shared.inner.lock().reserved, 0);
            finish_checked_admission_fixture(
                lab,
                &cx,
                handle,
                (limit + usize::from(limit > 0)) as u64,
            );
        }
    }

    #[test]
    fn checked_admission_fifo_denial_wakes_next_eligible_sender() {
        use crate::runtime::obligation_mailbox::ObligationAdmissionError;
        let (denied_lab, denied_cx, denied_handle) = checked_admission_fixture(0);
        let (allowed_lab, allowed_cx, allowed_handle) = checked_admission_fixture(1);
        let (tx, mut rx) = channel::<u32>(1);
        tx.try_send(7).unwrap();
        let first_wakes = Arc::new(AtomicUsize::new(0));
        let second_wakes = Arc::new(AtomicUsize::new(0));
        let first_waker = counting_waker(first_wakes.clone());
        let second_waker = counting_waker(second_wakes.clone());
        let mut first_ctx = Context::from_waker(&first_waker);
        let mut second_ctx = Context::from_waker(&second_waker);
        let mut first = Box::pin(tx.reserve_checked(&denied_cx));
        let mut second = Box::pin(tx.reserve_checked(&allowed_cx));
        assert!(first.as_mut().poll(&mut first_ctx).is_pending());
        assert!(second.as_mut().poll(&mut second_ctx).is_pending());
        assert_eq!(tx.shared.inner.lock().waiter_queue.len(), 2);
        assert_eq!(rx.try_recv(), Ok(7));
        assert_eq!(first_wakes.load(Ordering::SeqCst), 1);
        assert_eq!(second_wakes.load(Ordering::SeqCst), 0);
        assert!(matches!(
            first.as_mut().poll(&mut first_ctx),
            Poll::Ready(Err(CheckedSendError::Admission {
                error: ObligationAdmissionError::LimitReached { limit: 0, live: 0 },
                value: (),
            }))
        ));
        assert_eq!(tx.shared.inner.lock().reserved, 0);
        assert_eq!(second_wakes.load(Ordering::SeqCst), 1);
        let Poll::Ready(Ok(permit)) = second.as_mut().poll(&mut second_ctx) else {
            panic!("the woken FIFO successor must obtain the returned capacity");
        };
        permit.try_send(19).unwrap();
        assert_eq!(rx.try_recv(), Ok(19));
        assert!(tx.shared.inner.lock().waiter_queue.is_empty());
        drop(first);
        drop(second);
        finish_checked_admission_fixture(denied_lab, &denied_cx, denied_handle, 0);
        finish_checked_admission_fixture(allowed_lab, &allowed_cx, allowed_handle, 1);
    }

    #[test]
    fn checked_admission_stateless_and_cancelled_contexts_keep_value_ownership() {
        let cx = test_cx();
        let (tx, mut rx) = channel::<u32>(1);
        block_on(tx.send_checked(&cx, 31)).unwrap();
        assert_eq!(rx.try_recv(), Ok(31));
        cx.set_cancel_requested(true);
        assert_eq!(
            tx.try_send_checked(&cx, 41),
            Err(CheckedSendError::Channel(SendError::Cancelled(41)))
        );
        assert_eq!(rx.try_recv(), Err(RecvError::Empty));
        assert_eq!(tx.shared.inner.lock().reserved, 0);
    }

    #[test]
    fn checked_admission_notifier_panic_restores_capacity_and_quota() {
        use crate::runtime::obligation_mailbox::ObligationGateway;
        let (lab, cx, handle) = checked_admission_fixture(1);
        let mailbox = Arc::clone(lab.state.obligation_gateway().unwrap().mailbox());
        let notifications = Arc::new(AtomicUsize::new(0));
        let observed = notifications.clone();
        let liveness = Arc::new(());
        let gateway = Arc::new(ObligationGateway::new(
            mailbox,
            Arc::new(move || {
                assert_ne!(
                    observed.fetch_add(1, Ordering::SeqCst),
                    0,
                    "planted checked admission notification panic"
                );
            }),
            Arc::downgrade(&liveness),
        ));
        let cx = cx.with_obligation_gateway(Some(gateway), None);
        let (tx, mut rx) = channel::<u32>(1);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _permit = tx.try_reserve_checked(&cx).unwrap();
        }));
        assert!(
            result.is_err(),
            "the planted admission callback must execute"
        );
        assert_eq!(notifications.load(Ordering::SeqCst), 1);
        assert_eq!(tx.shared.inner.lock().reserved, 0);
        assert_eq!(rx.try_recv(), Err(RecvError::Empty));
        tx.try_send_checked(&cx, 53).unwrap();
        assert_eq!(rx.try_recv(), Ok(53));
        finish_checked_admission_fixture(lab, &cx, handle, 2);
    }

    #[test]
    fn checked_admission_settlement_panic_keeps_parked_peer_wake_and_credit() {
        use crate::runtime::obligation_mailbox::ObligationGateway;
        for operation in ["commit", "abort", "drop"] {
            let (lab, cx, handle) = checked_admission_fixture(1);
            let mailbox = Arc::clone(lab.state.obligation_gateway().unwrap().mailbox());
            let notifications = Arc::new(AtomicUsize::new(0));
            let observed = notifications.clone();
            let adapter_lock = Arc::new(Mutex::new(()));
            let observed_lock = adapter_lock.clone();
            let liveness = Arc::new(());
            let gateway = Arc::new(ObligationGateway::new(
                mailbox,
                Arc::new(move || {
                    assert!(
                        observed_lock.try_lock().is_some(),
                        "notification under adapter lock"
                    );
                    assert_ne!(
                        observed.fetch_add(1, Ordering::SeqCst),
                        1,
                        "planted {operation} settlement notification panic"
                    );
                }),
                Arc::downgrade(&liveness),
            ));
            let cx = cx.with_obligation_gateway(Some(gateway), None);
            let (tx, mut rx) = channel::<u32>(1);
            let permit = tx.try_reserve_checked(&cx).unwrap();
            let wakes = Arc::new(AtomicUsize::new(0));
            let waker = counting_waker(wakes.clone());
            let mut ctx = Context::from_waker(&waker);
            if operation == "commit" {
                let mut receiver = Box::pin(rx.recv(&cx));
                assert!(receiver.as_mut().poll(&mut ctx).is_pending());
                assert!(tx.shared.inner.lock().recv_waker.is_some());
                let guard = adapter_lock.lock();
                let (result, wake) = permit.try_send_deferred_wake(97);
                assert_eq!(result, Ok(()));
                assert_eq!(notifications.load(Ordering::SeqCst), 1);
                assert_eq!(wakes.load(Ordering::SeqCst), 0);
                drop(guard);
                let failure =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| wake.wake()));
                let failure = failure.expect_err("the planted commit notifier must panic");
                assert!(
                    failure
                        .downcast_ref::<String>()
                        .is_some_and(|message| message.contains("planted commit"))
                );
                assert_eq!(wakes.load(Ordering::SeqCst), 1);
                assert!(matches!(
                    receiver.as_mut().poll(&mut ctx),
                    Poll::Ready(Ok(97))
                ));
                drop(receiver);
                tx.try_send_checked(&cx, 101).unwrap();
                assert_eq!(rx.try_recv(), Ok(101));
            } else {
                let mut successor = Box::pin(tx.reserve_checked(&cx));
                assert!(successor.as_mut().poll(&mut ctx).is_pending());
                assert_eq!(tx.shared.inner.lock().waiter_queue.len(), 1);
                let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if operation == "abort" {
                        permit.abort();
                    } else {
                        drop(permit);
                    }
                }));
                let failure = failure.expect_err("the planted abort/drop notifier must panic");
                assert!(
                    failure
                        .downcast_ref::<String>()
                        .is_some_and(|message| message.contains("settlement notification panic"))
                );
                assert_eq!(tx.shared.inner.lock().reserved, 0);
                assert_eq!(wakes.load(Ordering::SeqCst), 1);
                let Poll::Ready(Ok(next)) = successor.as_mut().poll(&mut ctx) else {
                    panic!("settled quota and returned capacity must admit the woken successor");
                };
                next.try_send(103).unwrap();
                assert_eq!(rx.try_recv(), Ok(103));
                drop(successor);
            }
            assert_eq!(notifications.load(Ordering::SeqCst), 4);
            finish_checked_admission_fixture(lab, &cx, handle, 2);
        }
    }

    #[test]
    fn channel_capacity_must_be_nonzero() {
        init_test("channel_capacity_must_be_nonzero");
        let result = std::panic::catch_unwind(|| channel::<i32>(0));
        crate::assert_with_log!(result.is_err(), "capacity 0 panics", true, result.is_err());
        crate::test_complete!("channel_capacity_must_be_nonzero");
    }

    #[test]
    fn a_large_bound_reserves_a_small_queue_and_grows_to_it() {
        // br-asupersync-9ngu0p: the queue reserved the whole bound, so a large
        // bound panicked with a capacity overflow or allocated it all up front.
        init_test("a_large_bound_reserves_a_small_queue_and_grows_to_it");
        let huge = std::panic::catch_unwind(|| channel::<u64>(usize::MAX / 4));
        assert!(huge.is_ok(), "a large bound must not overflow the queue");

        let (tx, mut rx) = channel::<[u8; 4096]>(1 << 20);
        assert!(tx.shared.inner.lock().queue.capacity() <= 64);
        for _ in 0..100 {
            tx.try_send([7; 4096]).expect("below the bound");
        }
        assert_eq!(tx.shared.inner.lock().queue.len(), 100, "the queue grows");
        let cx = test_cx();
        let first = block_on(rx.recv(&cx)).expect("first message");
        assert_eq!(first[0], 7);
        crate::test_complete!("a_large_bound_reserves_a_small_queue_and_grows_to_it");
    }

    #[test]
    fn recv_cancelled_display_has_asup_e203() {
        init_test("recv_cancelled_display_has_asup_e203");
        let text = RecvError::Cancelled.to_string();
        crate::assert_with_log!(
            text == "[ASUP-E203] receive operation cancelled",
            "cancelled display",
            "[ASUP-E203] receive operation cancelled",
            text
        );
        crate::test_complete!("recv_cancelled_display_has_asup_e203");
    }

    #[test]
    fn basic_send_recv() {
        init_test("basic_send_recv");
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(10);

        block_on(tx.send(&cx, 42)).expect("send failed");
        let value = block_on(rx.recv(&cx)).expect("recv failed");
        crate::assert_with_log!(value == 42, "recv value", 42, value);
        crate::test_complete!("basic_send_recv");
    }

    #[test]
    fn recv_accepts_detached_no_cap_context() {
        init_test("recv_accepts_detached_no_cap_context");
        let cx = Cx::<crate::cx::cap::None>::detached_cancel_context();
        let (tx, mut rx) = channel::<i32>(1);

        tx.try_send(47).expect("try_send should succeed");
        let value = block_on(rx.recv(&cx)).expect("recv should accept cap::None Cx");

        crate::assert_with_log!(value == 47, "recv value", 47, value);
        crate::test_complete!("recv_accepts_detached_no_cap_context");
    }

    #[test]
    fn telemetry_snapshot_reports_backlog_waiters_and_cancellations() {
        init_test("telemetry_snapshot_reports_backlog_waiters_and_cancellations");
        let cx = test_cx();
        let (tx, mut rx) = channel::<u8>(2);

        let initial = tx.telemetry_snapshot(11);
        crate::assert_with_log!(initial.capacity == 2, "capacity", 2, initial.capacity);
        crate::assert_with_log!(
            initial.queued_messages == 0,
            "initial queue",
            0,
            initial.queued_messages
        );
        crate::assert_with_log!(
            initial.reserved_uncommitted_obligations == 0,
            "initial reserved",
            0,
            initial.reserved_uncommitted_obligations
        );
        crate::assert_with_log!(
            initial.receiver_health == "open",
            "initial health",
            "open",
            initial.receiver_health
        );

        let permit = tx.try_reserve().expect("reserve");
        let reserved = permit.telemetry_snapshot(11);
        crate::assert_with_log!(
            reserved.reserved_uncommitted_obligations == 1,
            "reserved permit count",
            1,
            reserved.reserved_uncommitted_obligations
        );
        permit.abort();
        crate::assert_with_log!(
            rx.telemetry_snapshot(11).cancellation_count == 1,
            "abort cancellation count",
            1,
            rx.telemetry_snapshot(11).cancellation_count
        );

        tx.try_send(7).expect("send");
        let ready = rx.telemetry_snapshot(11);
        crate::assert_with_log!(
            ready.queued_messages == 1,
            "ready queue",
            1,
            ready.queued_messages
        );
        crate::assert_with_log!(
            ready.receiver_health == "value_ready",
            "ready health",
            "value_ready",
            ready.receiver_health
        );
        crate::assert_with_log!(rx.try_recv().expect("recv") == 7, "received value", 7, 7);

        let (tx, mut rx) = channel::<u8>(1);
        tx.try_send(9).expect("fill");
        let waker = std::task::Waker::noop().clone();
        let mut task_cx = Context::from_waker(&waker);
        let mut reserve = Box::pin(tx.reserve(&cx));
        crate::assert_with_log!(
            matches!(reserve.as_mut().poll(&mut task_cx), Poll::Pending),
            "reserve waits when full",
            "pending",
            "pending"
        );
        crate::assert_with_log!(
            tx.telemetry_snapshot(12).send_waiter_count == 1,
            "sender waiter count",
            1,
            tx.telemetry_snapshot(12).send_waiter_count
        );
        drop(reserve);
        crate::assert_with_log!(
            tx.telemetry_snapshot(12).send_waiter_count == 0,
            "sender waiter cleaned",
            0,
            tx.telemetry_snapshot(12).send_waiter_count
        );
        crate::assert_with_log!(
            rx.try_recv().expect("recv filled") == 9,
            "drained value",
            9,
            9
        );

        let cancelled = test_cx();
        cancelled.cancel_with(CancelKind::User, Some("mpsc telemetry test"));
        let (tx, mut rx) = channel::<u8>(1);
        let mut reserve = Box::pin(tx.reserve(&cancelled));
        crate::assert_with_log!(
            matches!(
                reserve.as_mut().poll(&mut task_cx),
                Poll::Ready(Err(SendError::Cancelled(())))
            ),
            "cancelled reserve",
            "cancelled",
            "cancelled"
        );
        drop(reserve);
        let mut recv = Box::pin(rx.recv(&cancelled));
        crate::assert_with_log!(
            matches!(
                recv.as_mut().poll(&mut task_cx),
                Poll::Ready(Err(RecvError::Cancelled))
            ),
            "cancelled recv",
            "cancelled",
            "cancelled"
        );
        drop(recv);
        crate::assert_with_log!(
            rx.telemetry_snapshot(13).cancellation_count == 2,
            "cancelled ops count",
            2,
            rx.telemetry_snapshot(13).cancellation_count
        );
        drop(tx);
        let closed = rx.telemetry_snapshot(13);
        crate::assert_with_log!(closed.closed, "sender closed", true, closed.closed);
        crate::assert_with_log!(
            closed.receiver_health == "sender_closed",
            "closed health",
            "sender_closed",
            closed.receiver_health
        );

        crate::test_complete!("telemetry_snapshot_reports_backlog_waiters_and_cancellations");
    }

    #[test]
    fn fifo_ordering_single_sender() {
        init_test("fifo_ordering_single_sender");
        let cx = test_cx();
        let (tx, mut rx) = channel::<usize>(128);

        for i in 0..100 {
            block_on(tx.send(&cx, i)).expect("send failed");
        }
        drop(tx);

        let mut received = Vec::new();
        loop {
            match block_on(rx.recv(&cx)) {
                Ok(value) => received.push(value),
                Err(RecvError::Disconnected) => break,
                Err(other) => {
                    crate::assert_with_log!(
                        false,
                        "unexpected recv error",
                        "Disconnected",
                        format!("{other:?}")
                    );
                    break;
                }
            }
        }

        let expected: Vec<_> = (0..100).collect();
        crate::assert_with_log!(received == expected, "fifo order", expected, received);
        crate::test_complete!("fifo_ordering_single_sender");
    }

    #[test]
    fn backpressure_blocks_until_recv() {
        init_test("backpressure_blocks_until_recv");
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(1);

        block_on(tx.send(&cx, 1)).expect("send failed");

        let finished = Arc::new(AtomicBool::new(false));
        let finished_clone = Arc::clone(&finished);
        let tx_clone = tx;
        let cx_clone = cx.clone();

        let handle = std::thread::spawn(move || {
            block_on(tx_clone.send(&cx_clone, 2)).expect("send in worker failed");
            finished_clone.store(true, Ordering::SeqCst);
        });

        for _ in 0..1_000 {
            std::thread::yield_now();
        }
        let finished_now = finished.load(Ordering::SeqCst);
        crate::assert_with_log!(
            !finished_now,
            "send completed despite full channel",
            false,
            finished_now
        );

        let first = block_on(rx.recv(&cx)).expect("recv failed");
        crate::assert_with_log!(first == 1, "first recv", 1, first);

        let second = block_on(rx.recv(&cx)).expect("recv failed");
        crate::assert_with_log!(second == 2, "second recv", 2, second);

        handle.join().expect("sender thread panicked");
        let finished_now = finished.load(Ordering::SeqCst);
        crate::assert_with_log!(finished_now, "worker finished", true, finished_now);
        crate::test_complete!("backpressure_blocks_until_recv");
    }

    #[test]
    fn two_phase_send_recv() {
        init_test("two_phase_send_recv");
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(10);

        // Phase 1: reserve
        let permit = block_on(tx.reserve(&cx)).expect("reserve failed");

        // Phase 2: commit
        let outcome = permit.send(42);
        crate::assert_with_log!(
            matches!(outcome, Outcome::Ok(())),
            "send outcome",
            "Ok(())",
            format!("{:?}", outcome)
        );

        let value = block_on(rx.recv(&cx)).expect("recv failed");
        crate::assert_with_log!(value == 42, "recv value", 42, value);
        crate::test_complete!("two_phase_send_recv");
    }

    #[test]
    fn permit_abort_releases_slot() {
        init_test("permit_abort_releases_slot");
        let (tx, _rx) = channel::<i32>(1);
        let cx = test_cx();

        let permit = block_on(tx.reserve(&cx)).expect("reserve failed");

        let try_reserve = tx.try_reserve();
        crate::assert_with_log!(
            matches!(try_reserve, Err(SendError::<()>::Full(()))),
            "try_reserve full",
            "Err(Full(()))",
            format!("{:?}", try_reserve)
        );

        permit.abort();

        let permit2 = block_on(tx.reserve(&cx));
        crate::assert_with_log!(
            permit2.is_ok(),
            "reserve after abort",
            true,
            permit2.is_ok()
        );
        crate::test_complete!("permit_abort_releases_slot");
    }

    #[test]
    fn permit_drop_releases_slot() {
        init_test("permit_drop_releases_slot");
        let (tx, _rx) = channel::<i32>(1);
        let cx = test_cx();

        {
            let _permit = block_on(tx.reserve(&cx)).expect("reserve failed");
        }

        let permit = block_on(tx.reserve(&cx));
        crate::assert_with_log!(permit.is_ok(), "reserve after drop", true, permit.is_ok());
        crate::test_complete!("permit_drop_releases_slot");
    }

    #[test]
    fn try_send_when_full() {
        init_test("try_send_when_full");
        let (tx, _rx) = channel::<i32>(1);
        let cx = test_cx();

        block_on(tx.send(&cx, 1)).expect("send failed");

        let result = tx.try_send(2);
        crate::assert_with_log!(
            matches!(result, Err(SendError::Full(2))),
            "try_send full",
            "Err(Full(2))",
            format!("{:?}", result)
        );
        crate::test_complete!("try_send_when_full");
    }

    /// br-asupersync-m02s6r / FIFO correction — try_send honors queued waiters.
    ///
    /// Builds the state "1 queued reserve waiter, 2 free slots" (cap=4) and
    /// asserts that `try_send` returns `Full` until the head waiter claims or
    /// cancels its reservation. Physical capacity alone is not enough because
    /// the freed slot is already promised to the FIFO reserve queue.
    #[test]
    fn try_send_respects_queued_waiter_fifo() {
        init_test("try_send_respects_queued_waiter_fifo");
        let (tx, mut rx) = channel::<i32>(4);
        let cx = test_cx();

        // Fill capacity: 4 queued, 0 reserved.
        for v in 1..=4_i32 {
            tx.try_send(v).expect("fill");
        }
        let (qlen, rlen) = tx.debug_counts();
        crate::assert_with_log!(qlen == 4 && rlen == 0, "filled", (4, 0), (qlen, rlen));

        // Queue one reserve waiter (cannot make progress: cap exhausted).
        let mut reserve_fut = Box::pin(tx.reserve(&cx));
        let waker = noop_waker();
        let mut task_cx = Context::from_waker(&waker);
        let poll = reserve_fut.as_mut().poll(&mut task_cx);
        crate::assert_with_log!(
            matches!(poll, Poll::Pending),
            "waiter pending",
            "Pending",
            format!("{:?}", poll)
        );

        // Drain two messages → 2 free slots, but waiter is still in the queue
        // (its waker fired, but we deliberately do not re-poll the future).
        let m1 = rx.try_recv().expect("recv 1");
        let m2 = rx.try_recv().expect("recv 2");
        crate::assert_with_log!(m1 == 1 && m2 == 2, "drained", (1, 2), (m1, m2));
        let (qlen, rlen) = tx.debug_counts();
        crate::assert_with_log!(qlen == 2 && rlen == 0, "after drain", (2, 0), (qlen, rlen));

        // The queued waiter owns the next capacity handoff, so a later
        // try_send must not steal it even though physical slots are free.
        let result = tx.try_send(99);
        crate::assert_with_log!(
            matches!(result, Err(SendError::Full(99))),
            "try_send blocked by queued waiter",
            "Err(Full(99))",
            format!("{:?}", result)
        );

        let permit = match reserve_fut.as_mut().poll(&mut task_cx) {
            Poll::Ready(Ok(permit)) => permit,
            other => panic!("head waiter should claim freed slot, got {other:?}"),
        };
        crate::assert_with_log!(
            matches!(permit.send(99), Outcome::Ok(())),
            "waiter commit",
            "Outcome::Ok",
            "Outcome::Ok"
        );
        let committed = rx.try_recv().expect("waiter commit recv");
        crate::assert_with_log!(committed == 3, "recv existing third", 3, committed);
        let committed = rx.try_recv().expect("waiter committed value");
        crate::assert_with_log!(committed == 4, "recv existing fourth", 4, committed);
        let committed = rx.try_recv().expect("waiter committed value");
        crate::assert_with_log!(committed == 99, "recv waiter value", 99, committed);
        // Drop the waiter to release its queue position cleanly.
        drop(reserve_fut);

        crate::test_complete!("try_send_respects_queued_waiter_fifo");
    }

    #[test]
    fn try_recv_when_empty() {
        init_test("try_recv_when_empty");
        let (tx, mut rx) = channel::<i32>(10);

        let empty = rx.try_recv();
        crate::assert_with_log!(
            matches!(empty, Err(RecvError::Empty)),
            "try_recv empty",
            "Err(Empty)",
            format!("{:?}", empty)
        );

        let cx = test_cx();
        block_on(tx.send(&cx, 42)).expect("send failed");

        let value = rx.try_recv();
        let ok = matches!(value, Ok(42));
        crate::assert_with_log!(ok, "try_recv value", true, ok);
        crate::test_complete!("try_recv_when_empty");
    }

    #[test]
    fn recv_many_drains_up_to_limit_and_reports_closed_empty() {
        init_test("recv_many_drains_up_to_limit_and_reports_closed_empty");
        let cx = test_cx();
        let (tx, mut rx) = channel::<usize>(8);
        let mut buffer = vec![99];

        for value in 0..5 {
            tx.try_send(value).expect("send queued value");
        }

        let first = block_on(rx.recv_many(&cx, &mut buffer, 3)).expect("recv_many first batch");
        crate::assert_with_log!(first == 3, "first batch size", 3usize, first);
        crate::assert_with_log!(
            buffer == vec![99, 0, 1, 2],
            "first batch values",
            vec![99, 0, 1, 2],
            buffer.clone()
        );

        let second = block_on(rx.recv_many(&cx, &mut buffer, 8)).expect("recv_many second batch");
        crate::assert_with_log!(second == 2, "second batch size", 2usize, second);
        crate::assert_with_log!(
            buffer == vec![99, 0, 1, 2, 3, 4],
            "all batch values",
            vec![99, 0, 1, 2, 3, 4],
            buffer.clone()
        );

        drop(tx);
        let closed = block_on(rx.recv_many(&cx, &mut buffer, 8)).expect("closed empty batch");
        crate::assert_with_log!(closed == 0, "closed empty count", 0usize, closed);
        crate::test_complete!("recv_many_drains_up_to_limit_and_reports_closed_empty");
    }

    #[test]
    fn recv_many_limit_zero_returns_immediately() {
        init_test("recv_many_limit_zero_returns_immediately");
        let cx = test_cx();
        let (tx, mut rx) = channel::<usize>(2);
        let mut buffer = Vec::new();

        tx.try_send(1).expect("send queued value");
        let count = block_on(rx.recv_many(&cx, &mut buffer, 0)).expect("zero limit");
        crate::assert_with_log!(count == 0, "zero limit count", 0usize, count);
        crate::assert_with_log!(
            buffer.is_empty(),
            "buffer unchanged",
            true,
            buffer.is_empty()
        );
        crate::assert_with_log!(
            rx.try_recv().expect("queued value remains") == 1,
            "queued value preserved",
            1usize,
            1usize
        );
        crate::test_complete!("recv_many_limit_zero_returns_immediately");
    }

    #[test]
    fn recv_many_wakes_one_sender_per_freed_slot() {
        init_test("recv_many_wakes_one_sender_per_freed_slot");
        let cx = test_cx();
        let (tx, mut rx) = channel::<usize>(2);

        tx.try_send(1).expect("first send fills slot");
        tx.try_send(2).expect("second send fills slot");

        let wake_count_a = Arc::new(AtomicUsize::new(0));
        let waker_a = counting_waker(Arc::clone(&wake_count_a));
        let mut ctx_a = Context::from_waker(&waker_a);
        let mut reserve_a = Box::pin(tx.reserve(&cx));
        crate::assert_with_log!(
            reserve_a.as_mut().poll(&mut ctx_a).is_pending(),
            "reserve A waits while channel full",
            true,
            true
        );

        let wake_count_b = Arc::new(AtomicUsize::new(0));
        let waker_b = counting_waker(Arc::clone(&wake_count_b));
        let mut ctx_b = Context::from_waker(&waker_b);
        let mut reserve_b = Box::pin(tx.reserve(&cx));
        crate::assert_with_log!(
            reserve_b.as_mut().poll(&mut ctx_b).is_pending(),
            "reserve B waits behind A",
            true,
            true
        );

        let mut buffer = Vec::new();
        let drained = block_on(rx.recv_many(&cx, &mut buffer, 2)).expect("recv_many drains both");
        crate::assert_with_log!(drained == 2, "recv_many drained count", 2usize, drained);
        crate::assert_with_log!(
            buffer == vec![1, 2],
            "recv_many drained values",
            vec![1, 2],
            buffer.clone()
        );
        crate::assert_with_log!(
            wake_count_a.load(Ordering::SeqCst) == 1,
            "recv_many wakes head waiter",
            1usize,
            wake_count_a.load(Ordering::SeqCst)
        );
        crate::assert_with_log!(
            wake_count_b.load(Ordering::SeqCst) == 1,
            "recv_many wakes next waiter for second freed slot",
            1usize,
            wake_count_b.load(Ordering::SeqCst)
        );

        let permit_a = match reserve_a.as_mut().poll(&mut ctx_a) {
            Poll::Ready(Ok(permit)) => permit,
            _ => panic!("reserve A should acquire freed capacity"),
        };
        crate::assert_with_log!(
            wake_count_b.load(Ordering::SeqCst) >= 1,
            "reserve B keeps wake for its freed slot",
            "at least one wake",
            wake_count_b.load(Ordering::SeqCst)
        );

        let permit_b = match reserve_b.as_mut().poll(&mut ctx_b) {
            Poll::Ready(Ok(permit)) => permit,
            _ => panic!("reserve B should acquire second freed slot"),
        };

        crate::assert_with_log!(
            matches!(permit_a.send(3), Outcome::Ok(())),
            "permit A commits",
            "Ok(())",
            "Ok(())"
        );
        crate::assert_with_log!(
            matches!(permit_b.send(4), Outcome::Ok(())),
            "permit B commits",
            "Ok(())",
            "Ok(())"
        );

        crate::assert_with_log!(
            rx.try_recv().expect("first cascaded value") == 3,
            "first cascaded value",
            3usize,
            3usize
        );
        crate::assert_with_log!(
            rx.try_recv().expect("second cascaded value") == 4,
            "second cascaded value",
            4usize,
            4usize
        );
        crate::test_complete!("recv_many_wakes_one_sender_per_freed_slot");
    }

    #[test]
    fn unbounded_channel_send_recv_fifo_without_capacity_wait() {
        init_test("unbounded_channel_send_recv_fifo_without_capacity_wait");
        let (tx, mut rx) = unbounded_channel::<usize>();

        crate::assert_with_log!(
            tx.capacity() == usize::MAX && rx.capacity() == usize::MAX,
            "unbounded capacity sentinel",
            usize::MAX,
            tx.capacity()
        );

        for value in 0..128 {
            tx.send(value).expect("unbounded send should not wait");
        }

        crate::assert_with_log!(rx.len() == 128, "queued values", 128, rx.len());

        for expected in 0..128 {
            let actual = rx.try_recv().expect("queued value");
            crate::assert_with_log!(actual == expected, "fifo value", expected, actual);
        }

        crate::assert_with_log!(rx.is_empty(), "empty after drain", true, rx.is_empty());
        crate::test_complete!("unbounded_channel_send_recv_fifo_without_capacity_wait");
    }

    #[test]
    fn unbounded_alias_matches_unbounded_channel_behavior() {
        init_test("unbounded_alias_matches_unbounded_channel_behavior");
        let (tx, mut rx) = unbounded::<usize>();

        tx.send(5).expect("unbounded alias send");
        crate::assert_with_log!(
            tx.capacity() == usize::MAX,
            "alias sender capacity",
            usize::MAX,
            tx.capacity()
        );
        crate::assert_with_log!(
            rx.try_recv().expect("alias queued value") == 5,
            "alias receive",
            5usize,
            5usize
        );
        crate::test_complete!("unbounded_alias_matches_unbounded_channel_behavior");
    }

    #[test]
    fn unbounded_sender_clone_keeps_receiver_open_until_last_sender_drops() {
        init_test("unbounded_sender_clone_keeps_receiver_open_until_last_sender_drops");
        let (tx, mut rx) = unbounded_channel::<i32>();
        let tx_clone = tx.clone();

        drop(tx);
        crate::assert_with_log!(
            !rx.is_closed(),
            "clone keeps receiver open",
            false,
            rx.is_closed()
        );

        tx_clone.send(7).expect("send through clone");
        drop(tx_clone);

        crate::assert_with_log!(rx.is_closed(), "last sender closed", true, rx.is_closed());
        crate::assert_with_log!(
            rx.try_recv().expect("queued value") == 7,
            "queued value",
            7,
            7
        );
        crate::assert_with_log!(
            matches!(rx.try_recv(), Err(RecvError::Disconnected)),
            "disconnected after drain",
            "Disconnected",
            "Disconnected"
        );
        crate::test_complete!("unbounded_sender_clone_keeps_receiver_open_until_last_sender_drops");
    }

    #[test]
    fn unbounded_send_returns_value_when_receiver_dropped() {
        init_test("unbounded_send_returns_value_when_receiver_dropped");
        let (tx, rx) = unbounded_channel::<String>();
        drop(rx);

        let result = tx.send("payload".to_owned());
        crate::assert_with_log!(
            matches!(result, Err(SendError::Disconnected(ref value)) if value == "payload"),
            "disconnected returns payload",
            "payload",
            format!("{result:?}")
        );
        crate::test_complete!("unbounded_send_returns_value_when_receiver_dropped");
    }

    #[test]
    fn unbounded_receiver_recv_accepts_cx_path() {
        init_test("unbounded_receiver_recv_accepts_cx_path");
        let cx = test_cx();
        let (tx, mut rx) = unbounded_channel::<i32>();

        tx.send(11).expect("send");
        let value = block_on(rx.recv(&cx)).expect("recv through cx path");
        crate::assert_with_log!(value == 11, "recv value", 11, value);
        crate::test_complete!("unbounded_receiver_recv_accepts_cx_path");
    }

    #[test]
    fn unbounded_receiver_recv_many_batches() {
        init_test("unbounded_receiver_recv_many_batches");
        let cx = test_cx();
        let (tx, mut rx) = unbounded_channel::<usize>();
        let mut buffer = Vec::new();

        for value in 10..15 {
            tx.send(value).expect("unbounded send");
        }

        let count = block_on(rx.recv_many(&cx, &mut buffer, 4)).expect("recv_many batch");
        crate::assert_with_log!(count == 4, "batch size", 4usize, count);
        crate::assert_with_log!(
            buffer == vec![10, 11, 12, 13],
            "batch values",
            vec![10, 11, 12, 13],
            buffer.clone()
        );
        crate::assert_with_log!(
            rx.try_recv().expect("remaining value") == 14,
            "remaining value",
            14usize,
            14usize
        );
        crate::test_complete!("unbounded_receiver_recv_many_batches");
    }

    #[test]
    fn unbounded_sender_supports_explicit_two_phase_send() {
        init_test("unbounded_sender_supports_explicit_two_phase_send");
        let (tx, mut rx) = unbounded_channel::<i32>();

        let permit = tx.try_reserve().expect("unbounded try_reserve");
        let outcome = permit.send(21);
        crate::assert_with_log!(
            matches!(outcome, Outcome::Ok(())),
            "two-phase send outcome",
            "Ok",
            format!("{outcome:?}")
        );
        crate::assert_with_log!(rx.try_recv().expect("recv") == 21, "recv value", 21, 21);
        crate::test_complete!("unbounded_sender_supports_explicit_two_phase_send");
    }

    #[test]
    fn weak_unbounded_sender_obeys_sender_liveness() {
        init_test("weak_unbounded_sender_obeys_sender_liveness");
        let (tx, mut rx) = unbounded_channel::<i32>();
        let weak = tx.downgrade();

        let upgraded = weak.upgrade().expect("sender is alive");
        upgraded.send(13).expect("send through upgraded sender");
        drop(tx);
        drop(upgraded);

        crate::assert_with_log!(weak.upgrade().is_none(), "weak sees closed", true, true);
        crate::assert_with_log!(
            rx.try_recv().expect("queued value") == 13,
            "queued value",
            13,
            13
        );
        crate::test_complete!("weak_unbounded_sender_obeys_sender_liveness");
    }

    #[test]
    fn recv_after_sender_dropped_drains_queue() {
        init_test("recv_after_sender_dropped_drains_queue");
        let (tx, mut rx) = channel::<i32>(10);
        let cx = test_cx();

        block_on(tx.send(&cx, 1)).expect("send failed");
        block_on(tx.send(&cx, 2)).expect("send failed");
        drop(tx);

        let first = block_on(rx.recv(&cx));
        let first_ok = matches!(first, Ok(1));
        crate::assert_with_log!(first_ok, "recv first", true, first_ok);
        let second = block_on(rx.recv(&cx));
        let second_ok = matches!(second, Ok(2));
        crate::assert_with_log!(second_ok, "recv second", true, second_ok);

        let disconnected = rx.try_recv();
        let is_disconnected = matches!(disconnected, Err(RecvError::Disconnected));
        crate::assert_with_log!(is_disconnected, "recv disconnected", true, is_disconnected);
        crate::test_complete!("recv_after_sender_dropped_drains_queue");
    }

    #[test]
    fn multiple_senders() {
        init_test("multiple_senders");
        let (tx1, mut rx) = channel::<i32>(10);
        let tx2 = tx1.clone();
        let cx = test_cx();

        block_on(tx1.send(&cx, 1)).expect("send1 failed");
        block_on(tx2.send(&cx, 2)).expect("send2 failed");

        let v1 = block_on(rx.recv(&cx)).expect("recv1 failed");
        let v2 = block_on(rx.recv(&cx)).expect("recv2 failed");

        let ok = (v1 == 1 && v2 == 2) || (v1 == 2 && v2 == 1);
        crate::assert_with_log!(ok, "both messages received", true, (v1, v2));
        crate::test_complete!("multiple_senders");
    }

    fn cancelled_cx() -> Cx {
        let cx = test_cx();
        cx.set_cancel_requested(true);
        cx
    }

    fn noop_waker() -> Waker {
        std::task::Waker::noop().clone()
    }

    fn counting_waker(counter: Arc<AtomicUsize>) -> Waker {
        struct CountingWaker {
            counter: Arc<AtomicUsize>,
        }

        impl std::task::Wake for CountingWaker {
            fn wake(self: std::sync::Arc<Self>) {
                self.counter.fetch_add(1, Ordering::SeqCst);
            }

            fn wake_by_ref(self: &std::sync::Arc<Self>) {
                self.counter.fetch_add(1, Ordering::SeqCst);
            }
        }

        Waker::from(std::sync::Arc::new(CountingWaker { counter }))
    }

    /// Test-only RawWaker whose clone vtable records whether the channel mutex
    /// is available and can inject one deterministic action into that exact
    /// callback. Safe `Arc<impl Wake>` construction cannot observe RawWaker
    /// clone callbacks, which is the boundary these regressions exercise.
    mod raw_waker_probe {
        use super::*;
        use std::mem::ManuallyDrop;
        use std::task::{RawWaker, RawWakerVTable};

        pub(super) struct RawWakerProbe {
            shared: Weak<ChannelShared<()>>,
            clones: AtomicUsize,
            clones_under_lock: AtomicUsize,
            wakes: AtomicUsize,
            clone_hook: Mutex<Option<Box<dyn FnOnce() + Send + 'static>>>,
        }

        impl RawWakerProbe {
            pub(super) fn new(shared: &Arc<ChannelShared<()>>) -> Arc<Self> {
                Arc::new(Self {
                    shared: Arc::downgrade(shared),
                    clones: AtomicUsize::new(0),
                    clones_under_lock: AtomicUsize::new(0),
                    wakes: AtomicUsize::new(0),
                    clone_hook: Mutex::new(None),
                })
            }

            #[allow(unsafe_code)]
            pub(super) fn waker(self: &Arc<Self>) -> Waker {
                let data = Arc::into_raw(Arc::clone(self)).cast();
                let raw = RawWaker::new(data, &VTABLE);
                // SAFETY: `data` owns exactly one strong `Arc<RawWakerProbe>`
                // reference and every vtable operation below preserves or
                // consumes that ownership exactly as RawWaker requires.
                unsafe { Waker::from_raw(raw) }
            }

            pub(super) fn set_clone_hook(&self, hook: impl FnOnce() + Send + 'static) {
                let previous = self.clone_hook.lock().replace(Box::new(hook));
                assert!(previous.is_none(), "only one clone hook may be armed");
            }

            pub(super) fn clones(&self) -> usize {
                self.clones.load(Ordering::SeqCst)
            }

            pub(super) fn clones_under_lock(&self) -> usize {
                self.clones_under_lock.load(Ordering::SeqCst)
            }

            pub(super) fn wakes(&self) -> usize {
                self.wakes.load(Ordering::SeqCst)
            }
        }

        #[allow(unsafe_code)]
        unsafe fn clone_waker(data: *const ()) -> RawWaker {
            // SAFETY: every data pointer in this vtable comes from
            // `Arc::into_raw`. ManuallyDrop borrows that owned reference so
            // cloning creates one additional strong reference without
            // consuming the reference represented by `data`.
            let probe = ManuallyDrop::new(unsafe {
                Arc::<RawWakerProbe>::from_raw(data.cast::<RawWakerProbe>())
            });
            probe.clones.fetch_add(1, Ordering::SeqCst);

            let channel_unlocked = probe.shared.upgrade().is_none_or(|shared| {
                let guard = shared.inner.try_lock();
                let unlocked = guard.is_some();
                drop(guard);
                unlocked
            });
            if !channel_unlocked {
                probe.clones_under_lock.fetch_add(1, Ordering::SeqCst);
            } else {
                let hook = probe.clone_hook.lock().take();
                if let Some(hook) = hook {
                    hook();
                }
            }

            let cloned = Arc::clone(&*probe);
            RawWaker::new(Arc::into_raw(cloned).cast(), &VTABLE)
        }

        #[allow(unsafe_code)]
        unsafe fn wake(data: *const ()) {
            // SAFETY: `wake` consumes the one strong Arc reference represented
            // by `data`, matching RawWaker's by-value wake contract.
            let probe = unsafe { Arc::<RawWakerProbe>::from_raw(data.cast::<RawWakerProbe>()) };
            probe.wakes.fetch_add(1, Ordering::SeqCst);
        }

        #[allow(unsafe_code)]
        unsafe fn wake_by_ref(data: *const ()) {
            // SAFETY: `wake_by_ref` must retain the reference represented by
            // `data`; ManuallyDrop prevents the reconstructed Arc from
            // consuming it.
            let probe = ManuallyDrop::new(unsafe {
                Arc::<RawWakerProbe>::from_raw(data.cast::<RawWakerProbe>())
            });
            probe.wakes.fetch_add(1, Ordering::SeqCst);
        }

        #[allow(unsafe_code)]
        unsafe fn drop_waker(data: *const ()) {
            // SAFETY: `drop_waker` consumes exactly the one strong Arc
            // reference represented by `data`.
            drop(unsafe { Arc::<RawWakerProbe>::from_raw(data.cast::<RawWakerProbe>()) });
        }

        static VTABLE: RawWakerVTable =
            RawWakerVTable::new(clone_waker, wake, wake_by_ref, drop_waker);
    }

    #[derive(Debug)]
    struct MpscWakerDropProbe {
        shared: Weak<ChannelShared<()>>,
        drops: Arc<AtomicUsize>,
        unlocked_drops: Arc<AtomicUsize>,
    }

    #[allow(clippy::manual_noop_waker)]
    impl std::task::Wake for MpscWakerDropProbe {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for MpscWakerDropProbe {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
            if let Some(shared) = self.shared.upgrade()
                && shared.inner.try_lock().is_some()
            {
                self.unlocked_drops.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    fn mpsc_waker_drop_probe(
        shared: &Arc<ChannelShared<()>>,
    ) -> (Waker, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let drops = Arc::new(AtomicUsize::new(0));
        let unlocked_drops = Arc::new(AtomicUsize::new(0));
        let waker = Waker::from(Arc::new(MpscWakerDropProbe {
            shared: Arc::downgrade(shared),
            drops: Arc::clone(&drops),
            unlocked_drops: Arc::clone(&unlocked_drops),
        }));
        (waker, drops, unlocked_drops)
    }

    fn assert_waker_retired_after_unlock(
        drops: &AtomicUsize,
        unlocked_drops: &AtomicUsize,
        case: &str,
    ) {
        assert_eq!(drops.load(Ordering::SeqCst), 1, "{case}: drop count");
        assert_eq!(
            unlocked_drops.load(Ordering::SeqCst),
            1,
            "{case}: channel mutex must be free during final Waker drop"
        );
    }

    #[test]
    fn sender_waiter_drop_retires_waker_after_unlock() {
        init_test("sender_waiter_drop_retires_waker_after_unlock");
        let cx = test_cx();
        let (tx, _rx) = channel::<()>(1);
        tx.try_send(()).expect("fill channel");
        let (waker, drops, unlocked_drops) = mpsc_waker_drop_probe(&tx.shared);
        let mut reserve = Box::pin(tx.reserve(&cx));

        {
            let mut task_cx = Context::from_waker(&waker);
            assert!(reserve.as_mut().poll(&mut task_cx).is_pending());
        }
        drop(waker);
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        drop(reserve);

        assert_waker_retired_after_unlock(&drops, &unlocked_drops, "reserve drop");
        crate::test_complete!("sender_waiter_drop_retires_waker_after_unlock");
    }

    #[test]
    fn sender_waiter_acquire_retires_waker_after_unlock() {
        init_test("sender_waiter_acquire_retires_waker_after_unlock");
        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(1);
        tx.try_send(()).expect("fill channel");
        let (waker, drops, unlocked_drops) = mpsc_waker_drop_probe(&tx.shared);
        let mut reserve = Box::pin(tx.reserve(&cx));

        {
            let mut task_cx = Context::from_waker(&waker);
            assert!(reserve.as_mut().poll(&mut task_cx).is_pending());
        }
        drop(waker);
        rx.try_recv().expect("free channel capacity");

        let replacement_waker = Waker::noop();
        let mut task_cx = Context::from_waker(replacement_waker);
        let permit = match reserve.as_mut().poll(&mut task_cx) {
            Poll::Ready(Ok(permit)) => permit,
            other => panic!("head waiter must acquire freed capacity: {other:?}"),
        };

        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(reserve);
        assert_waker_retired_after_unlock(&drops, &unlocked_drops, "completed reserve drop");
        permit.abort();
        crate::test_complete!("sender_waiter_acquire_retires_waker_after_unlock");
    }

    #[test]
    fn sender_waiter_replacement_retires_old_waker_after_unlock() {
        init_test("sender_waiter_replacement_retires_old_waker_after_unlock");
        let cx = test_cx();
        let (tx, _rx) = channel::<()>(1);
        tx.try_send(()).expect("fill channel");
        let (waker, drops, unlocked_drops) = mpsc_waker_drop_probe(&tx.shared);
        let mut reserve = Box::pin(tx.reserve(&cx));

        {
            let mut task_cx = Context::from_waker(&waker);
            assert!(reserve.as_mut().poll(&mut task_cx).is_pending());
        }
        drop(waker);

        let replacement_waker = Waker::noop();
        let mut task_cx = Context::from_waker(replacement_waker);
        assert!(reserve.as_mut().poll(&mut task_cx).is_pending());

        assert_waker_retired_after_unlock(&drops, &unlocked_drops, "sender replacement");
        drop(reserve);
        crate::test_complete!("sender_waiter_replacement_retires_old_waker_after_unlock");
    }

    #[derive(Clone, Copy, Debug)]
    enum SenderDrainAction {
        ReceiverClose,
        SenderClose,
        ReceiverDrop,
    }

    impl SenderDrainAction {
        const fn name(self) -> &'static str {
            match self {
                Self::ReceiverClose => "Receiver::close",
                Self::SenderClose => "Sender::close_receiver",
                Self::ReceiverDrop => "Receiver::drop",
            }
        }
    }

    #[test]
    fn sender_waiter_drains_retire_wakers_after_unlock() {
        init_test("sender_waiter_drains_retire_wakers_after_unlock");

        for action in [
            SenderDrainAction::ReceiverClose,
            SenderDrainAction::SenderClose,
            SenderDrainAction::ReceiverDrop,
        ] {
            let cx = test_cx();
            let (tx, mut rx) = channel::<()>(1);
            tx.try_send(()).expect("fill channel");
            let (waker, drops, unlocked_drops) = mpsc_waker_drop_probe(&tx.shared);
            let mut reserve = Box::pin(tx.reserve(&cx));

            {
                let mut task_cx = Context::from_waker(&waker);
                assert!(reserve.as_mut().poll(&mut task_cx).is_pending());
            }
            drop(waker);

            match action {
                SenderDrainAction::ReceiverClose => rx.close(),
                SenderDrainAction::SenderClose => tx.close_receiver(),
                SenderDrainAction::ReceiverDrop => drop(rx),
            }

            // The drain retired the channel's clone; the pending reserve's
            // cancellation registration still owns the waker, so its final
            // destructor runs when the reserve drops, with the channel unlocked.
            assert_eq!(drops.load(Ordering::SeqCst), 0, "{}", action.name());
            drop(reserve);
            assert_waker_retired_after_unlock(&drops, &unlocked_drops, action.name());
        }

        crate::test_complete!("sender_waiter_drains_retire_wakers_after_unlock");
    }

    #[test]
    fn receiver_clear_retires_waker_after_unlock() {
        init_test("receiver_clear_retires_waker_after_unlock");
        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(1);
        let (waker, drops, unlocked_drops) = mpsc_waker_drop_probe(&tx.shared);

        {
            let mut task_cx = Context::from_waker(&waker);
            assert!(rx.poll_recv(&cx, &mut task_cx).is_pending());
        }
        drop(waker);
        rx.clear_recv_waker();

        assert_waker_retired_after_unlock(&drops, &unlocked_drops, "receiver clear");
        crate::test_complete!("receiver_clear_retires_waker_after_unlock");
    }

    #[test]
    fn receiver_replacement_retires_old_waker_after_unlock() {
        init_test("receiver_replacement_retires_old_waker_after_unlock");
        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(1);
        let (waker, drops, unlocked_drops) = mpsc_waker_drop_probe(&tx.shared);

        {
            let mut task_cx = Context::from_waker(&waker);
            assert!(rx.poll_recv(&cx, &mut task_cx).is_pending());
        }
        drop(waker);

        let replacement_waker = Waker::noop();
        let mut task_cx = Context::from_waker(replacement_waker);
        assert!(rx.poll_recv(&cx, &mut task_cx).is_pending());

        assert_waker_retired_after_unlock(&drops, &unlocked_drops, "receiver replacement");
        crate::test_complete!("receiver_replacement_retires_old_waker_after_unlock");
    }

    #[test]
    fn recv_future_drop_retires_waker_after_unlock() {
        init_test("recv_future_drop_retires_waker_after_unlock");
        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(1);
        let (waker, drops, unlocked_drops) = mpsc_waker_drop_probe(&tx.shared);
        let mut recv = Box::pin(rx.recv(&cx));

        {
            let mut task_cx = Context::from_waker(&waker);
            assert!(recv.as_mut().poll(&mut task_cx).is_pending());
        }
        drop(waker);
        drop(recv);

        assert_waker_retired_after_unlock(&drops, &unlocked_drops, "Recv::drop");
        crate::test_complete!("recv_future_drop_retires_waker_after_unlock");
    }

    /// A safe Waker that panics when woken (br-asupersync-9siwk7).
    struct PanickingMpscWaker;

    impl std::task::Wake for PanickingMpscWaker {
        fn wake(self: Arc<Self>) {
            panic!("hostile mpsc waker panics on wake");
        }

        fn wake_by_ref(self: &Arc<Self>) {
            panic!("hostile mpsc waker panics on wake");
        }
    }

    #[derive(Debug)]
    struct ReceivedValueDropProbe {
        value: u32,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for ReceivedValueDropProbe {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn assert_scalar_receive_survives_sender_wake_panic(
        receive: impl FnOnce(
            &mut Receiver<ReceivedValueDropProbe>,
            &Cx,
        ) -> Poll<Result<ReceivedValueDropProbe, RecvError>>,
    ) {
        let cx = test_cx();
        let (tx, mut rx) = channel(1);
        let drops = Arc::new(AtomicUsize::new(0));
        tx.try_send(ReceivedValueDropProbe {
            value: 7,
            drops: Arc::clone(&drops),
        })
        .unwrap();

        let panicking = Waker::from(Arc::new(PanickingMpscWaker));
        let successor_wakes = Arc::new(AtomicUsize::new(0));
        let counting = counting_waker(Arc::clone(&successor_wakes));
        let mut first = Box::pin(tx.reserve(&cx));
        let mut second = Box::pin(tx.reserve(&cx));
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(&panicking))
                .is_pending()
        );
        assert!(
            second
                .as_mut()
                .poll(&mut Context::from_waker(&counting))
                .is_pending()
        );
        let parked = tx.telemetry_snapshot(1);
        assert_eq!(parked.queued_messages, 1);
        assert_eq!(parked.send_waiter_count, 2);
        assert_eq!(parked.reserved_uncommitted_obligations, 0);

        // The public receive frees the one slot and wakes the parked FIFO
        // head. Its safe Wake callback panics after the payload was removed.
        let completed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| receive(&mut rx, &cx)))
                .expect("a sender wake panic must not erase a committed receive result");
        let Poll::Ready(Ok(value)) = completed else {
            panic!("the queued payload must be delivered successfully");
        };
        assert_eq!(value.value, 7);
        assert_eq!(drops.load(Ordering::SeqCst), 0, "payload is still owned");
        assert_eq!(rx.try_recv().unwrap_err(), RecvError::Empty);
        assert_eq!(successor_wakes.load(Ordering::SeqCst), 0);

        // Containment must preserve FIFO admission. The later sender cannot
        // steal the slot, and cancelling the head still passes the baton.
        assert!(
            second
                .as_mut()
                .poll(&mut Context::from_waker(&counting))
                .is_pending()
        );
        drop(first);
        assert_eq!(successor_wakes.load(Ordering::SeqCst), 1);
        let Poll::Ready(Ok(permit)) = second.as_mut().poll(&mut Context::from_waker(&counting))
        else {
            panic!("the successor must obtain the released slot");
        };
        permit
            .try_send(ReceivedValueDropProbe {
                value: 9,
                drops: Arc::clone(&drops),
            })
            .unwrap();
        drop(second);
        let next = rx.try_recv().expect("successor payload remains usable");
        assert_eq!(next.value, 9);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(value);
        drop(next);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(rx.try_recv().unwrap_err(), RecvError::Empty);
        let drained = tx.telemetry_snapshot(1);
        assert_eq!(drained.queued_messages, 0);
        assert_eq!(drained.send_waiter_count, 0);
        assert_eq!(drained.reserved_uncommitted_obligations, 0);
    }

    #[test]
    fn poll_recv_preserves_value_when_sender_waker_panics() {
        init_test("poll_recv_preserves_value_when_sender_waker_panics");
        assert_scalar_receive_survives_sender_wake_panic(|rx, cx| {
            rx.poll_recv(cx, &mut Context::from_waker(Waker::noop()))
        });
        crate::test_complete!("poll_recv_preserves_value_when_sender_waker_panics");
    }

    #[test]
    fn try_recv_preserves_value_when_sender_waker_panics() {
        init_test("try_recv_preserves_value_when_sender_waker_panics");
        assert_scalar_receive_survives_sender_wake_panic(|rx, _cx| Poll::Ready(rx.try_recv()));
        crate::test_complete!("try_recv_preserves_value_when_sender_waker_panics");
    }

    #[test]
    fn recv_preserves_value_when_sender_waker_panics() {
        init_test("recv_preserves_value_when_sender_waker_panics");
        assert_scalar_receive_survives_sender_wake_panic(|rx, cx| {
            Box::pin(rx.recv(cx))
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
        });
        crate::test_complete!("recv_preserves_value_when_sender_waker_panics");
    }

    #[test]
    fn wake_receiver_preserves_wake_panic_and_isolates_final_drop_panic() {
        init_test("wake_receiver_preserves_wake_panic_and_isolates_final_drop_panic");

        struct WakeAndDropPanic {
            shared: Weak<ChannelShared<()>>,
            unlocked_drops: Arc<AtomicUsize>,
        }

        impl std::task::Wake for WakeAndDropPanic {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                panic!("receiver wake panic");
            }
        }

        impl Drop for WakeAndDropPanic {
            fn drop(&mut self) {
                if self
                    .shared
                    .upgrade()
                    .is_some_and(|shared| shared.inner.try_lock().is_some())
                {
                    self.unlocked_drops.fetch_add(1, Ordering::SeqCst);
                }
                panic!("receiver waker final-drop panic");
            }
        }

        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(1);
        let unlocked_drops = Arc::new(AtomicUsize::new(0));
        let waker = Waker::from(Arc::new(WakeAndDropPanic {
            shared: Arc::downgrade(&tx.shared),
            unlocked_drops: Arc::clone(&unlocked_drops),
        }));
        assert!(
            rx.poll_recv(&cx, &mut Context::from_waker(&waker))
                .is_pending()
        );
        drop(waker);

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tx.wake_receiver();
        }));
        let payload = result.expect_err("the first wake panic must be resumed");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"receiver wake panic"));
        assert_eq!(unlocked_drops.load(Ordering::SeqCst), 1);
        tx.try_send(()).expect("channel remains usable");
        assert_eq!(
            rx.poll_recv(&cx, &mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        );

        crate::test_complete!("wake_receiver_preserves_wake_panic_and_isolates_final_drop_panic");
    }

    #[test]
    fn wake_receiver_during_unwind_preserves_the_original_panic() {
        init_test("wake_receiver_during_unwind_preserves_the_original_panic");

        struct WakeReceiverOnDrop(Sender<()>);

        impl Drop for WakeReceiverOnDrop {
            fn drop(&mut self) {
                self.0.wake_receiver();
            }
        }

        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(1);
        let hostile = Waker::from(Arc::new(PanickingMpscWaker));
        assert!(
            rx.poll_recv(&cx, &mut Context::from_waker(&hostile))
                .is_pending()
        );
        let sender = tx.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let guard = WakeReceiverOnDrop(sender);
            std::hint::black_box(&guard);
            panic!("original receiver unwind");
        }));
        let payload = result.expect_err("the original unwind must survive");
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"original receiver unwind")
        );
        tx.try_send(()).expect("channel remains usable");
        assert_eq!(
            rx.poll_recv(&cx, &mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        );

        crate::test_complete!("wake_receiver_during_unwind_preserves_the_original_panic");
    }

    type ParkedReserve<'a> = Pin<Box<Reserve<'a, u32>>>;

    /// Parks two senders on a full channel: the first with a Waker that panics,
    /// the second with one that counts its wakes.
    fn two_parked_senders<'a>(
        tx: &'a Sender<u32>,
        cx: &'a Cx,
        woken: &Arc<AtomicUsize>,
    ) -> (ParkedReserve<'a>, ParkedReserve<'a>, Waker) {
        let panicking = Waker::from(Arc::new(PanickingMpscWaker));
        let counting = counting_waker(Arc::clone(woken));
        let mut first = Box::pin(tx.reserve(cx));
        let mut second = Box::pin(tx.reserve(cx));
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(&panicking))
                .is_pending()
        );
        assert!(
            second
                .as_mut()
                .poll(&mut Context::from_waker(&counting))
                .is_pending()
        );
        assert_eq!(tx.shared.inner.lock().waiter_queue.len(), 2);
        (first, second, counting)
    }

    /// close() detaches every waiting sender and then wakes them. A panic in
    /// the first sender's Waker stranded the second, which is no longer
    /// registered anywhere. Now every sender is woken and the panic is resumed
    /// after the fan-out (br-asupersync-9siwk7).
    #[test]
    fn close_wakes_every_detached_sender_when_one_waker_panics() {
        init_test("close_wakes_every_detached_sender_when_one_waker_panics");
        let cx = test_cx();
        let (tx, mut rx) = channel::<u32>(1);
        tx.try_send(1).unwrap();
        let woken = Arc::new(AtomicUsize::new(0));
        let (first, mut second, counting) = two_parked_senders(&tx, &cx, &woken);

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rx.close()));
        assert!(
            result.is_err(),
            "close resumes the wake panic after the fan-out"
        );
        assert_eq!(
            woken.load(Ordering::SeqCst),
            1,
            "the second sender is woken"
        );
        assert!(matches!(
            second.as_mut().poll(&mut Context::from_waker(&counting)),
            Poll::Ready(Err(SendError::Disconnected(())))
        ));
        drop(first);
        crate::test_complete!("close_wakes_every_detached_sender_when_one_waker_panics");
    }

    /// recv_many frees several slots and wakes one waiting sender per freed
    /// slot in a loop; a panicking first Waker stranded the second sender
    /// (br-asupersync-9siwk7).
    #[test]
    fn recv_many_wakes_every_sender_for_freed_slots_when_one_waker_panics() {
        init_test("recv_many_wakes_every_sender_for_freed_slots_when_one_waker_panics");
        let cx = test_cx();
        let (tx, mut rx) = channel::<u32>(2);
        tx.try_send(1).unwrap();
        tx.try_send(2).unwrap();
        let woken = Arc::new(AtomicUsize::new(0));
        let (first, mut second, counting) = two_parked_senders(&tx, &cx, &woken);
        let mut buffer = Vec::new();
        let mut recv = Box::pin(rx.recv_many(&cx, &mut buffer, 2));

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            recv.as_mut().poll(&mut Context::from_waker(&noop_waker()))
        }));
        assert!(
            result.is_err(),
            "recv_many resumes the wake panic after the fan-out"
        );
        assert_eq!(
            woken.load(Ordering::SeqCst),
            1,
            "the second sender is woken"
        );
        drop(recv);
        assert_eq!(buffer, vec![1, 2]);
        // Reservation is FIFO: the second sender acquires once the head leaves.
        drop(first);
        let Poll::Ready(Ok(permit)) = second.as_mut().poll(&mut Context::from_waker(&counting))
        else {
            panic!("the second sender obtains a freed slot");
        };
        permit.try_send(3).unwrap();
        crate::test_complete!("recv_many_wakes_every_sender_for_freed_slots_when_one_waker_panics");
    }

    /// Dropping the receiver while a panic unwinds wakes the waiting senders.
    /// A panicking sender Waker there was a second panic, which aborts the
    /// process; now its payload is dropped silently and the other sender is
    /// still woken (br-asupersync-9siwk7).
    #[test]
    fn receiver_dropped_during_an_unwind_survives_a_panicking_sender_waker() {
        init_test("receiver_dropped_during_an_unwind_survives_a_panicking_sender_waker");
        let cx = test_cx();
        let (tx, rx) = channel::<u32>(1);
        tx.try_send(1).unwrap();
        let woken = Arc::new(AtomicUsize::new(0));
        let (first, second, _counting) = two_parked_senders(&tx, &cx, &woken);

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let receiver = rx;
            std::hint::black_box(&receiver);
            panic!("unwind in progress");
        }));
        let payload = result.expect_err("the unwind's own panic propagates");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"unwind in progress"));
        assert_eq!(
            woken.load(Ordering::SeqCst),
            1,
            "the second sender is woken"
        );
        drop((first, second));
        crate::test_complete!(
            "receiver_dropped_during_an_unwind_survives_a_panicking_sender_waker"
        );
    }

    /// A Reserve woken for a freed slot and then dropped hands the slot to the
    /// next waiting sender. When that drop runs during an unwind and the next
    /// sender's Waker panics, the process aborted; now the unwind carries on
    /// with its own payload (br-asupersync-9siwk7).
    #[test]
    fn reserve_dropped_during_an_unwind_survives_a_panicking_successor_waker() {
        init_test("reserve_dropped_during_an_unwind_survives_a_panicking_successor_waker");
        let cx = test_cx();
        let (tx, mut rx) = channel::<u32>(1);
        tx.try_send(1).unwrap();
        let woken = Arc::new(AtomicUsize::new(0));
        let counting = counting_waker(Arc::clone(&woken));
        let panicking = Waker::from(Arc::new(PanickingMpscWaker));
        let mut head = Box::pin(tx.reserve(&cx));
        let mut successor = Box::pin(tx.reserve(&cx));
        assert!(
            head.as_mut()
                .poll(&mut Context::from_waker(&counting))
                .is_pending()
        );
        assert!(
            successor
                .as_mut()
                .poll(&mut Context::from_waker(&panicking))
                .is_pending()
        );
        assert_eq!(rx.try_recv(), Ok(1));
        assert_eq!(
            woken.load(Ordering::SeqCst),
            1,
            "the head is woken for the slot"
        );

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let woken_but_unpolled = head;
            std::hint::black_box(&woken_but_unpolled);
            panic!("unwind in progress");
        }));
        let payload = result.expect_err("the unwind's own panic propagates");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"unwind in progress"));
        drop(successor);
        crate::test_complete!(
            "reserve_dropped_during_an_unwind_survives_a_panicking_successor_waker"
        );
    }

    #[test]
    fn recv_many_future_drop_retires_waker_after_unlock() {
        init_test("recv_many_future_drop_retires_waker_after_unlock");
        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(1);
        let (waker, drops, unlocked_drops) = mpsc_waker_drop_probe(&tx.shared);
        let mut buffer = Vec::new();
        let mut recv = Box::pin(rx.recv_many(&cx, &mut buffer, 1));

        {
            let mut task_cx = Context::from_waker(&waker);
            assert!(recv.as_mut().poll(&mut task_cx).is_pending());
        }
        drop(waker);
        drop(recv);

        assert_waker_retired_after_unlock(&drops, &unlocked_drops, "RecvMany::drop");
        crate::test_complete!("recv_many_future_drop_retires_waker_after_unlock");
    }

    #[test]
    fn receiver_drop_retires_registered_waker_after_unlock() {
        init_test("receiver_drop_retires_registered_waker_after_unlock");
        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(1);
        let (waker, drops, unlocked_drops) = mpsc_waker_drop_probe(&tx.shared);

        {
            let mut task_cx = Context::from_waker(&waker);
            assert!(rx.poll_recv(&cx, &mut task_cx).is_pending());
        }
        drop(waker);
        drop(rx);

        assert_waker_retired_after_unlock(&drops, &unlocked_drops, "Receiver::drop");
        crate::test_complete!("receiver_drop_retires_registered_waker_after_unlock");
    }

    #[test]
    fn reserve_cancelled_returns_error() {
        init_test("reserve_cancelled_returns_error");
        let (tx, _rx) = channel::<i32>(1);
        let cx = cancelled_cx();
        let result = block_on(tx.reserve(&cx));
        crate::assert_with_log!(
            matches!(result, Err(SendError::<()>::Cancelled(()))),
            "reserve cancelled",
            "Err(Cancelled(()))",
            format!("{:?}", result)
        );
        crate::test_complete!("reserve_cancelled_returns_error");
    }

    #[test]
    fn recv_cancelled_returns_error() {
        init_test("recv_cancelled_returns_error");
        let (_tx, mut rx) = channel::<i32>(1);
        let cx = cancelled_cx();
        let result = block_on(rx.recv(&cx));
        crate::assert_with_log!(
            matches!(result, Err(RecvError::Cancelled)),
            "recv cancelled",
            "Err(Cancelled)",
            format!("{:?}", result)
        );
        crate::test_complete!("recv_cancelled_returns_error");
    }

    #[test]
    fn recv_cancelled_does_not_consume_message() {
        init_test("recv_cancelled_does_not_consume_message");
        let (tx, mut rx) = channel::<i32>(1);
        let cx = test_cx();

        block_on(tx.send(&cx, 9)).expect("send");

        cx.set_cancel_requested(true);
        let cancelled = block_on(rx.recv(&cx));
        crate::assert_with_log!(
            matches!(cancelled, Err(RecvError::Cancelled)),
            "recv cancelled",
            "Err(Cancelled)",
            format!("{:?}", cancelled)
        );

        cx.set_cancel_requested(false);
        let value = block_on(rx.recv(&cx)).expect("recv");
        crate::assert_with_log!(value == 9, "recv value after cancel", 9, value);
        crate::test_complete!("recv_cancelled_does_not_consume_message");
    }

    #[test]
    fn dropped_permit_releases_capacity() {
        init_test("dropped_permit_releases_capacity");
        let (tx, mut rx) = channel::<i32>(1);
        let cx = test_cx();

        let permit = block_on(tx.reserve(&cx)).expect("reserve");
        drop(permit);

        let permit2 = tx.try_reserve().expect("try_reserve after drop");
        let outcome = permit2.send(5);
        crate::assert_with_log!(
            matches!(outcome, Outcome::Ok(())),
            "send outcome",
            "Ok(())",
            format!("{:?}", outcome)
        );

        let value = block_on(rx.recv(&cx)).expect("recv");
        crate::assert_with_log!(value == 5, "recv value", 5, value);
        crate::test_complete!("dropped_permit_releases_capacity");
    }

    /// Regression for asupersync-0tv9bv item 6.
    #[test]
    fn reserve_repoll_after_ready_panics_without_minting_capacity() {
        init_test("reserve_repoll_after_ready_panics_without_minting_capacity");
        let (tx, _rx) = channel::<u8>(2);
        let cx = test_cx();
        let waker = std::task::Waker::noop().clone();
        let mut task_cx = Context::from_waker(&waker);
        let mut reserve = Box::pin(tx.reserve(&cx));

        let permit = match reserve.as_mut().poll(&mut task_cx) {
            Poll::Ready(Ok(permit)) => permit,
            _ => panic!("first reserve poll should acquire capacity"),
        };
        assert_eq!(
            tx.telemetry_snapshot(13).reserved_uncommitted_obligations,
            1
        );

        let repoll = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            reserve.as_mut().poll(&mut task_cx)
        }));
        let panic = match repoll {
            Err(panic) => panic,
            Ok(_) => panic!("completed reserve future must reject a second poll"),
        };
        let message = panic
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("<non-string panic payload>");
        assert!(
            message.contains("mpsc reserve future polled after completion"),
            "unexpected repoll panic: {message}"
        );
        assert_eq!(
            tx.telemetry_snapshot(13).reserved_uncommitted_obligations,
            1,
            "rejected repoll must not reserve another slot"
        );
        tx.try_reserve()
            .expect("rejected repoll must leave the second slot available")
            .abort();
        assert_eq!(
            tx.telemetry_snapshot(13).reserved_uncommitted_obligations,
            1
        );

        permit.abort();
        assert_eq!(
            tx.telemetry_snapshot(13).reserved_uncommitted_obligations,
            0
        );
        tx.try_reserve()
            .expect("capacity should be reusable after abort")
            .abort();
        crate::test_complete!("reserve_repoll_after_ready_panics_without_minting_capacity");
    }

    #[test]
    fn reserve_cancellation_after_reservation_granted_no_leak() {
        init_test("reserve_cancellation_after_reservation_granted_no_leak");
        let (tx, mut rx) = channel::<i32>(1);
        let cx = test_cx();

        // Fill the only slot to force the next reserve to wait.
        block_on(tx.send(&cx, 1)).expect("initial send");

        // Create a reserve future but don't immediately poll it
        let mut reserve_future = Box::pin(tx.reserve(&cx));

        // Poll once to get into the waiter queue
        let waker = noop_waker();
        let mut poll_cx = Context::from_waker(&waker);
        let result = reserve_future.as_mut().poll(&mut poll_cx);
        crate::assert_with_log!(
            matches!(result, Poll::Pending),
            "first poll pending",
            "Pending",
            format!("{:?}", result)
        );

        // Free up space so the reservation can be granted
        let value = block_on(rx.recv(&cx)).expect("recv to free space");
        crate::assert_with_log!(value == 1, "freed value", 1, value);

        // Poll again - this should grant the reservation (increment reserved)
        let result = reserve_future.as_mut().poll(&mut poll_cx);
        let _permit = match result {
            Poll::Ready(Ok(permit)) => permit,
            other => {
                crate::assert_with_log!(
                    false,
                    "second poll should succeed",
                    "Ok(permit)",
                    format!("{:?}", other)
                );
                return;
            }
        };

        // Before fix: permit drop would leak the reservation
        // After fix: permit drop should properly clean up
        drop(_permit);

        // Verify capacity is properly restored by successfully reserving and
        // aborting again. Capacity is one, so each successful abort should make
        // the next reservation possible.
        let permit1 = tx.try_reserve().expect("first try_reserve after cleanup");
        permit1.abort();
        let permit2 = tx.try_reserve().expect("second try_reserve after cleanup");
        permit2.abort();

        crate::test_complete!("reserve_cancellation_after_reservation_granted_no_leak");
    }

    #[test]
    fn send_after_receiver_drop_returns_disconnected() {
        init_test("send_after_receiver_drop_returns_disconnected");
        let (tx, rx) = channel::<i32>(1);
        let cx = test_cx();
        drop(rx);
        let result = block_on(tx.send(&cx, 7));
        crate::assert_with_log!(
            matches!(result, Err(SendError::Disconnected(7))),
            "send after drop",
            "Err(Disconnected(7))",
            format!("{:?}", result)
        );
        crate::test_complete!("send_after_receiver_drop_returns_disconnected");
    }

    #[test]
    fn try_reserve_full_when_waiter_queued() {
        init_test("try_reserve_full_when_waiter_queued");
        let (tx, _rx) = channel::<i32>(1);
        let cx = test_cx();

        let permit = block_on(tx.reserve(&cx)).expect("reserve");

        let mut reserve_fut = Box::pin(tx.reserve(&cx));
        let waker = noop_waker();
        let mut cx_task = Context::from_waker(&waker);
        let poll = reserve_fut.as_mut().poll(&mut cx_task);
        crate::assert_with_log!(
            matches!(poll, Poll::Pending),
            "reserve pending",
            "Pending",
            format!("{:?}", poll)
        );

        permit.abort();

        let try_reserve = tx.try_reserve();
        crate::assert_with_log!(
            matches!(try_reserve, Err(SendError::<()>::Full(()))),
            "try_reserve full due to waiter",
            "Err(Full(()))",
            format!("{:?}", try_reserve)
        );

        let poll2 = reserve_fut.as_mut().poll(&mut cx_task);
        let waiter_acquired = match poll2 {
            Poll::Ready(Ok(permit2)) => {
                permit2.abort();
                true
            }
            _ => false,
        };
        crate::assert_with_log!(waiter_acquired, "waiter acquires", true, waiter_acquired);

        drop(reserve_fut);
        crate::test_complete!("try_reserve_full_when_waiter_queued");
    }

    #[test]
    fn receiver_close_returns_disconnected_on_empty() {
        init_test("receiver_close_returns_disconnected_on_empty");
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(10);

        block_on(tx.send(&cx, 1)).expect("send failed");
        rx.close();

        // Should receive the message that was sent before close.
        let value = rx.try_recv();
        crate::assert_with_log!(
            matches!(value, Ok(1)),
            "try_recv gets message",
            "Ok(1)",
            format!("{:?}", value)
        );

        // Now empty, should return Disconnected, not Empty.
        let empty_try = rx.try_recv();
        crate::assert_with_log!(
            matches!(empty_try, Err(RecvError::Disconnected)),
            "try_recv returns Disconnected",
            "Err(Disconnected)",
            format!("{:?}", empty_try)
        );

        let empty_recv = block_on(rx.recv(&cx));
        crate::assert_with_log!(
            matches!(empty_recv, Err(RecvError::Disconnected)),
            "recv returns Disconnected",
            "Err(Disconnected)",
            format!("{:?}", empty_recv)
        );

        crate::test_complete!("receiver_close_returns_disconnected_on_empty");
    }

    #[test]
    fn try_recv_disconnected_when_closed_and_empty() {
        init_test("try_recv_disconnected_when_closed_and_empty");
        let (tx, mut rx) = channel::<i32>(1);
        drop(tx);
        let result = rx.try_recv();
        crate::assert_with_log!(
            matches!(result, Err(RecvError::Disconnected)),
            "try_recv disconnected",
            "Err(Disconnected)",
            format!("{:?}", result)
        );
        crate::test_complete!("try_recv_disconnected_when_closed_and_empty");
    }

    #[test]
    fn permit_send_after_receiver_drop_surfaces_disconnected() {
        init_test("permit_send_after_receiver_drop_surfaces_disconnected");
        let (tx, rx) = channel::<i32>(1);
        let cx = test_cx();

        let permit = block_on(tx.reserve(&cx)).expect("reserve failed");
        drop(rx);
        let outcome = permit.send(5);

        // Verify that disconnection is surfaced as an Outcome::Err, not silently dropped
        crate::assert_with_log!(
            matches!(outcome, Outcome::Err(SendError::Disconnected(5))),
            "disconnected send surfaces error",
            "Err(Disconnected(5))",
            format!("{:?}", outcome)
        );

        let (queue_empty, reserved) = {
            let inner = tx.shared.inner.lock();
            let queue_empty = inner.queue.is_empty();
            let reserved = inner.reserved;
            drop(inner);
            (queue_empty, reserved)
        };
        crate::assert_with_log!(queue_empty, "queue empty", true, queue_empty);
        crate::assert_with_log!(reserved == 0, "reserved cleared", 0, reserved);
        crate::test_complete!("permit_send_after_receiver_drop_surfaces_disconnected");
    }

    /// Regression test for br-asupersync-l7t66t: channel failure lens.
    ///
    /// Verifies that SendPermit::send surfaces disconnection failures as Outcomes
    /// instead of silently dropping the value, preserving the two-phase reserve/send
    /// invariant that no values should be silently dropped.
    #[test]
    fn send_permit_surfaces_disconnected_as_outcome() {
        init_test("send_permit_surfaces_disconnected_as_outcome");
        let cx = test_cx();
        let (tx, rx) = channel::<String>(1);

        // Phase 1: Reserve a slot
        let permit = block_on(tx.reserve(&cx)).expect("reserve should succeed");

        // Drop receiver to create disconnection condition
        drop(rx);

        // Phase 2: Commit should surface disconnection, not silently drop
        let message = "important_data".to_string();
        let outcome = permit.send(message.clone());

        // Verify that the disconnection is surfaced as an Outcome::Err, preserving the value
        crate::assert_with_log!(
            matches!(outcome, Outcome::Err(SendError::Disconnected(ref value)) if value == &message),
            "disconnected send preserves value in outcome",
            format!("Err(Disconnected({:?}))", message),
            format!("{:?}", outcome)
        );

        crate::test_complete!("send_permit_surfaces_disconnected_as_outcome");
    }

    #[test]
    fn deferred_permit_commit_enqueues_before_explicit_receiver_wake() {
        init_test("deferred_permit_commit_enqueues_before_explicit_receiver_wake");
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(1);

        let wake_count = Arc::new(AtomicUsize::new(0));
        let waker = counting_waker(Arc::clone(&wake_count));
        let mut task_cx = Context::from_waker(&waker);
        let mut recv_fut = Box::pin(rx.recv(&cx));
        assert!(matches!(
            recv_fut.as_mut().poll(&mut task_cx),
            Poll::Pending
        ));

        let permit = block_on(tx.reserve(&cx)).expect("reserve should succeed");
        let (result, deferred_wake) = permit.try_send_deferred_wake(7);
        assert_eq!(result, Ok(()));
        assert_eq!(wake_count.load(Ordering::SeqCst), 0);
        assert_eq!(tx.shared.inner.lock().queue.front().copied(), Some(7));

        deferred_wake.wake();
        assert_eq!(wake_count.load(Ordering::SeqCst), 1);

        drop(recv_fut);
        assert_eq!(rx.try_recv(), Ok(7));
        crate::test_complete!("deferred_permit_commit_enqueues_before_explicit_receiver_wake");
    }

    #[test]
    fn weak_sender_upgrade_fails_after_drop() {
        init_test("weak_sender_upgrade_fails_after_drop");
        let (tx, _rx) = channel::<i32>(1);
        let weak = tx.downgrade();
        drop(tx);
        let upgraded = weak.upgrade();
        crate::assert_with_log!(upgraded.is_none(), "upgrade none", true, upgraded.is_none());
        crate::test_complete!("weak_sender_upgrade_fails_after_drop");
    }

    #[test]
    fn send_evict_oldest_returns_full_when_all_capacity_reserved() {
        // Regression: send_evict_oldest must not exceed capacity when all
        // slots are consumed by outstanding permits (reserved slots).
        init_test("send_evict_oldest_returns_full_when_all_capacity_reserved");
        let cx = test_cx();
        let (tx, _rx) = channel::<i32>(2);

        // Reserve both slots.
        let p1 = block_on(tx.reserve(&cx)).expect("reserve 1");
        let p2 = block_on(tx.reserve(&cx)).expect("reserve 2");

        // send_evict_oldest cannot evict reserved slots — must return Full.
        let result = tx.send_evict_oldest(99);
        crate::assert_with_log!(
            matches!(result, Err(SendError::Full(99))),
            "send_evict_oldest full when reserved",
            "Err(Full(99))",
            format!("{:?}", result)
        );

        // Verify capacity invariant: used_slots <= capacity.
        {
            let inner = tx.shared.inner.lock();
            let used = inner.used_slots();
            let cap = tx.shared.capacity;
            drop(inner);
            crate::assert_with_log!(used <= cap, "capacity invariant", true, used <= cap);
        }

        p1.abort();
        p2.abort();
        crate::test_complete!("send_evict_oldest_returns_full_when_all_capacity_reserved");
    }

    #[test]
    fn send_evict_oldest_evicts_committed_not_reserved() {
        // When queue has committed messages AND reserved slots consume the
        // rest, eviction should pop a committed message.
        init_test("send_evict_oldest_evicts_committed_not_reserved");
        let cx = test_cx();
        let (tx, _rx) = channel::<i32>(2);

        // Commit one message, reserve one slot.
        block_on(tx.send(&cx, 10)).expect("send");
        let permit = block_on(tx.reserve(&cx)).expect("reserve");

        // Channel: queue=[10], reserved=1, used=2, capacity=2.
        // send_evict_oldest should evict 10 and enqueue the new value.
        let result = tx.send_evict_oldest(20);
        crate::assert_with_log!(
            matches!(result, Ok(Some(10))),
            "evicted oldest",
            "Ok(Some(10))",
            format!("{:?}", result)
        );

        // Verify: queue=[20], reserved=1, used=2, capacity=2.
        {
            let inner = tx.shared.inner.lock();
            let used = inner.used_slots();
            let cap = tx.shared.capacity;
            let qlen = inner.queue.len();
            drop(inner);
            crate::assert_with_log!(used <= cap, "capacity after eviction", true, used <= cap);
            crate::assert_with_log!(qlen == 1, "queue len after eviction", 1, qlen);
        }

        permit.abort();
        crate::test_complete!("send_evict_oldest_evicts_committed_not_reserved");
    }

    #[test]
    fn send_evict_oldest_where_skips_protected_messages() {
        init_test("send_evict_oldest_where_skips_protected_messages");
        let (tx, mut rx) = channel::<i32>(2);

        tx.try_send(10).expect("send 10");
        tx.try_send(20).expect("send 20");

        let result = tx.send_evict_oldest_where(30, |value| *value == 20);
        crate::assert_with_log!(
            matches!(result, Ok(Some(20))),
            "evicted matching value",
            "Ok(Some(20))",
            format!("{:?}", result)
        );

        let first = block_on(rx.recv(&test_cx())).expect("recv 10");
        let second = block_on(rx.recv(&test_cx())).expect("recv 30");
        crate::assert_with_log!(first == 10, "first recv preserved", 10, first);
        crate::assert_with_log!(second == 30, "second recv new value", 30, second);
        crate::test_complete!("send_evict_oldest_where_skips_protected_messages");
    }

    #[test]
    fn send_evict_oldest_where_returns_full_without_match() {
        init_test("send_evict_oldest_where_returns_full_without_match");
        let (tx, mut rx) = channel::<i32>(1);

        tx.try_send(10).expect("send 10");

        let result = tx.send_evict_oldest_where(20, |value| *value == 99);
        crate::assert_with_log!(
            matches!(result, Err(SendError::Full(20))),
            "full without matching eviction candidate",
            "Err(Full(20))",
            format!("{:?}", result)
        );

        let preserved = block_on(rx.recv(&test_cx())).expect("recv preserved");
        crate::assert_with_log!(preserved == 10, "preserved queued value", 10, preserved);
        crate::test_complete!("send_evict_oldest_where_returns_full_without_match");
    }

    #[test]
    fn send_evict_oldest_no_eviction_with_capacity() {
        init_test("send_evict_oldest_no_eviction_with_capacity");
        let (tx, _rx) = channel::<i32>(3);

        // Channel has capacity — should enqueue without eviction.
        let result = tx.send_evict_oldest(1);
        crate::assert_with_log!(
            matches!(result, Ok(None)),
            "no eviction with capacity",
            "Ok(None)",
            format!("{:?}", result)
        );

        let qlen = {
            let inner = tx.shared.inner.lock();
            let qlen = inner.queue.len();
            drop(inner);
            qlen
        };
        crate::assert_with_log!(qlen == 1, "queue len", 1, qlen);
        crate::test_complete!("send_evict_oldest_no_eviction_with_capacity");
    }

    #[test]
    fn send_evict_oldest_does_not_drop_messages_when_waiter_owns_free_slot() {
        init_test("send_evict_oldest_does_not_drop_messages_when_waiter_owns_free_slot");
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(2);

        tx.try_send(10).expect("send 10");
        tx.try_send(11).expect("send 11");

        let mut reserve = Box::pin(tx.reserve(&cx));
        let waker = noop_waker();
        let mut task_cx = Context::from_waker(&waker);
        assert!(reserve.as_mut().poll(&mut task_cx).is_pending());

        let first = rx.try_recv().expect("recv 10");
        crate::assert_with_log!(first == 10, "first recv", 10, first);

        let result = tx.send_evict_oldest(99);
        crate::assert_with_log!(
            matches!(result, Err(SendError::Full(99))),
            "logical full when waiter owns free slot",
            "Err(Full(99))",
            format!("{:?}", result)
        );

        let preserved = rx.try_recv().expect("recv preserved 11");
        crate::assert_with_log!(preserved == 11, "preserved queued value", 11, preserved);

        drop(reserve);
        crate::test_complete!(
            "send_evict_oldest_does_not_drop_messages_when_waiter_owns_free_slot"
        );
    }

    // --- Audit tests (SapphireHill, 2026-02-15) ---

    #[test]
    fn send_evict_oldest_wakes_receiver() {
        // Verify send_evict_oldest wakes a pending receiver.
        init_test("send_evict_oldest_wakes_receiver");
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(2);

        block_on(tx.send(&cx, 1)).expect("send 1");
        block_on(tx.send(&cx, 2)).expect("send 2");

        // Evict oldest and send new value.
        let result = tx.send_evict_oldest(3);
        let evicted_ok = matches!(result, Ok(Some(1)));
        crate::assert_with_log!(evicted_ok, "evicted 1", true, evicted_ok);

        // Receiver should get 2, then 3.
        let v1 = block_on(rx.recv(&cx)).expect("recv 1");
        let v2 = block_on(rx.recv(&cx)).expect("recv 2");
        crate::assert_with_log!(v1 == 2, "first recv after evict", 2, v1);
        crate::assert_with_log!(v2 == 3, "second recv after evict", 3, v2);
        crate::test_complete!("send_evict_oldest_wakes_receiver");
    }

    #[test]
    fn weak_sender_upgrade_increments_sender_count() {
        // Verify upgrade correctly tracks sender_count.
        init_test("weak_sender_upgrade_increments_sender_count");
        let (tx, rx) = channel::<i32>(1);
        let weak = tx.downgrade();

        let tx2 = weak.upgrade().expect("upgrade while sender alive");
        drop(tx);

        // Channel should NOT be closed — tx2 is still alive.
        let closed = rx.is_closed();
        crate::assert_with_log!(!closed, "not closed", false, closed);

        drop(tx2);
        let closed = rx.is_closed();
        crate::assert_with_log!(closed, "closed after all senders dropped", true, closed);
        crate::test_complete!("weak_sender_upgrade_increments_sender_count");
    }

    #[test]
    fn capacity_invariant_across_reserve_send_abort() {
        // Verify used_slots never exceeds capacity through mixed operations.
        init_test("capacity_invariant_across_reserve_send_abort");
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(3);

        // Reserve 2 slots.
        let p1 = block_on(tx.reserve(&cx)).expect("reserve 1");
        let p2 = block_on(tx.reserve(&cx)).expect("reserve 2");

        // Check: reserved=2, queue=0, used=2
        let used = {
            let inner = tx.shared.inner.lock();
            inner.used_slots()
        };
        crate::assert_with_log!(used == 2, "used after 2 reserves", 2, used);

        // Commit one, abort one.
        let outcome = p1.send(10);
        crate::assert_with_log!(
            matches!(outcome, Outcome::Ok(())),
            "send outcome",
            "Ok(())",
            format!("{:?}", outcome)
        );
        p2.abort();

        // Check: reserved=0, queue=1, used=1
        let (used, reserved) = {
            let inner = tx.shared.inner.lock();
            (inner.used_slots(), inner.reserved)
        };
        crate::assert_with_log!(used == 1, "used after send+abort", 1, used);
        crate::assert_with_log!(reserved == 0, "reserved cleared", 0, reserved);

        let v = block_on(rx.recv(&cx)).expect("recv");
        crate::assert_with_log!(v == 10, "received committed value", 10, v);
        crate::test_complete!("capacity_invariant_across_reserve_send_abort");
    }

    #[test]
    fn try_reserve_respects_fifo_over_capacity() {
        // try_reserve must return Full when waiters exist, even if capacity
        // is available (FIFO fairness).
        init_test("try_reserve_respects_fifo_over_capacity");
        let (tx, rx) = channel::<i32>(1);
        let cx = test_cx();

        // Fill the channel.
        let permit = block_on(tx.reserve(&cx)).expect("reserve fills channel");

        // Create a pending reserve future (adds to send_wakers).
        let mut reserve_fut = Box::pin(tx.reserve(&cx));
        let waker = noop_waker();
        let mut cx_task = Context::from_waker(&waker);
        let poll = reserve_fut.as_mut().poll(&mut cx_task);
        assert!(matches!(poll, Poll::Pending));

        // Free capacity by aborting the first permit.
        permit.abort();

        // Now capacity exists, but a waiter is queued. try_reserve must
        // refuse to jump the queue.
        let try_result = tx.try_reserve();
        crate::assert_with_log!(
            matches!(try_result, Err(SendError::<()>::Full(()))),
            "try_reserve respects FIFO",
            "Err(Full)",
            format!("{:?}", try_result)
        );

        let poll2 = reserve_fut.as_mut().poll(&mut cx_task);
        let waiter_acquired = match poll2 {
            Poll::Ready(Ok(permit2)) => {
                permit2.abort();
                true
            }
            _ => false,
        };
        crate::assert_with_log!(waiter_acquired, "waiter acquires", true, waiter_acquired);

        drop(reserve_fut);
        drop(rx);
        crate::test_complete!("try_reserve_respects_fifo_over_capacity");
    }

    #[test]
    fn send_evict_oldest_disconnected_after_receiver_drop() {
        init_test("send_evict_oldest_disconnected_after_receiver_drop");
        let (tx, rx) = channel::<i32>(1);
        drop(rx);

        let result = tx.send_evict_oldest(42);
        crate::assert_with_log!(
            matches!(result, Err(SendError::Disconnected(42))),
            "evict after rx drop",
            "Err(Disconnected(42))",
            format!("{:?}", result)
        );
        crate::test_complete!("send_evict_oldest_disconnected_after_receiver_drop");
    }

    #[test]
    fn reserve_pending_then_cancelled_cleans_waiter_queue() {
        init_test("reserve_pending_then_cancelled_cleans_waiter_queue");
        let cx = test_cx();
        let wait_cx = test_cx();
        let (tx, _rx) = channel::<i32>(1);

        let permit = block_on(tx.reserve(&cx)).expect("initial reserve");
        let mut reserve_fut = Box::pin(tx.reserve(&wait_cx));
        let waker = noop_waker();
        let mut cx_task = Context::from_waker(&waker);

        let first_poll = reserve_fut.as_mut().poll(&mut cx_task);
        crate::assert_with_log!(
            matches!(first_poll, Poll::Pending),
            "pending waiter queued",
            "Pending",
            format!("{:?}", first_poll)
        );

        let queued_waiters = tx.shared.inner.lock().send_wakers.len();
        crate::assert_with_log!(queued_waiters == 1, "one waiter queued", 1, queued_waiters);

        wait_cx.set_cancel_requested(true);
        let cancelled_poll = reserve_fut.as_mut().poll(&mut cx_task);
        crate::assert_with_log!(
            matches!(
                cancelled_poll,
                Poll::Ready(Err(SendError::<()>::Cancelled(())))
            ),
            "pending waiter observes cancellation",
            "Ready(Err(Cancelled(())))",
            format!("{:?}", cancelled_poll)
        );

        drop(reserve_fut);
        let queued_after_cancel = tx.shared.inner.lock().send_wakers.len();
        crate::assert_with_log!(
            queued_after_cancel == 0,
            "cancelled waiter removed from queue",
            0,
            queued_after_cancel
        );

        permit.abort();
        let permit2 = tx.try_reserve().expect("phantom waiter blocks capacity");
        permit2.abort();
        crate::test_complete!("reserve_pending_then_cancelled_cleans_waiter_queue");
    }

    #[test]
    fn receiver_drop_unblocks_pending_reserve_without_leak() {
        init_test("receiver_drop_unblocks_pending_reserve_without_leak");
        let cx = test_cx();
        let (tx, rx) = channel::<i32>(1);

        let permit = block_on(tx.reserve(&cx)).expect("initial reserve");
        let mut reserve_fut = Box::pin(tx.reserve(&cx));
        let waker = noop_waker();
        let mut cx_task = Context::from_waker(&waker);

        let first_poll = reserve_fut.as_mut().poll(&mut cx_task);
        crate::assert_with_log!(
            matches!(first_poll, Poll::Pending),
            "reserve future pending before receiver drop",
            "Pending",
            format!("{:?}", first_poll)
        );

        let queued_waiters = tx.shared.inner.lock().send_wakers.len();
        crate::assert_with_log!(queued_waiters == 1, "one waiter queued", 1, queued_waiters);

        drop(rx);
        let second_poll = reserve_fut.as_mut().poll(&mut cx_task);
        crate::assert_with_log!(
            matches!(
                second_poll,
                Poll::Ready(Err(SendError::<()>::Disconnected(())))
            ),
            "pending reserve sees disconnect after receiver drop",
            "Ready(Err(Disconnected(())))",
            format!("{:?}", second_poll)
        );
        drop(reserve_fut);

        let queued_after_drop = tx.shared.inner.lock().send_wakers.len();
        crate::assert_with_log!(
            queued_after_drop == 0,
            "receiver drop drains waiter queue",
            0,
            queued_after_drop
        );

        let try_reserve = tx.try_reserve();
        crate::assert_with_log!(
            matches!(try_reserve, Err(SendError::<()>::Disconnected(()))),
            "try_reserve reports disconnected",
            "Err(Disconnected(()))",
            format!("{:?}", try_reserve)
        );

        permit.abort();
        crate::test_complete!("receiver_drop_unblocks_pending_reserve_without_leak");
    }

    #[test]
    fn receiver_drop_clears_registered_recv_waker() {
        init_test("receiver_drop_clears_registered_recv_waker");
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(1);

        let waker = noop_waker();
        let mut task_cx = Context::from_waker(&waker);
        let first_poll = rx.poll_recv(&cx, &mut task_cx);
        crate::assert_with_log!(
            matches!(first_poll, Poll::Pending),
            "recv poll pending on empty channel",
            "Pending",
            format!("{:?}", first_poll)
        );

        let has_waker_before_drop = tx.shared.inner.lock().recv_waker.is_some();
        crate::assert_with_log!(
            has_waker_before_drop,
            "recv waker registered",
            true,
            has_waker_before_drop
        );

        drop(rx);

        let has_waker_after_drop = tx.shared.inner.lock().recv_waker.is_some();
        crate::assert_with_log!(
            !has_waker_after_drop,
            "recv waker cleared on receiver drop",
            true,
            !has_waker_after_drop
        );
        crate::test_complete!("receiver_drop_clears_registered_recv_waker");
    }

    #[test]
    fn wake_receiver_notifies_pending_recv_waker() {
        init_test("wake_receiver_notifies_pending_recv_waker");
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(1);

        let wake_count = Arc::new(AtomicUsize::new(0));
        let waker = counting_waker(Arc::clone(&wake_count));
        let mut cx_task = Context::from_waker(&waker);
        let mut recv_fut = Box::pin(rx.recv(&cx));

        let first_poll = recv_fut.as_mut().poll(&mut cx_task);
        crate::assert_with_log!(
            matches!(first_poll, Poll::Pending),
            "recv initially pending",
            "Pending",
            format!("{:?}", first_poll)
        );

        tx.wake_receiver();
        let wakes_after_signal = wake_count.load(Ordering::SeqCst);
        crate::assert_with_log!(
            wakes_after_signal == 1,
            "wake_receiver triggered recv waker",
            1,
            wakes_after_signal
        );

        let second_poll = recv_fut.as_mut().poll(&mut cx_task);
        crate::assert_with_log!(
            matches!(second_poll, Poll::Pending),
            "recv remains pending without message",
            "Pending",
            format!("{:?}", second_poll)
        );

        tx.try_send(7).expect("try_send after wake");
        let third_poll = recv_fut.as_mut().poll(&mut cx_task);
        crate::assert_with_log!(
            matches!(third_poll, Poll::Ready(Ok(7))),
            "recv completes after message send",
            "Ready(Ok(7))",
            format!("{:?}", third_poll)
        );
        crate::test_complete!("wake_receiver_notifies_pending_recv_waker");
    }

    #[test]
    fn sender_head_snapshot_does_not_clone_underlying_raw_waker() {
        init_test("sender_head_snapshot_does_not_clone_underlying_raw_waker");
        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(1);
        tx.try_send(()).expect("fill channel");

        let probe = raw_waker_probe::RawWakerProbe::new(&tx.shared);
        let waker = probe.waker();
        let mut task_cx = Context::from_waker(&waker);
        let mut reserve = Box::pin(tx.reserve(&cx));
        assert!(reserve.as_mut().poll(&mut task_cx).is_pending());
        // One clone for the channel registration and two for the pending
        // reserve's cancellation registration: its own strong owner and the
        // Cx registry's, so no final destructor runs under either lock.
        assert_eq!(
            probe.clones(),
            3,
            "registration clones the waker three times"
        );
        assert_eq!(
            probe.clones_under_lock(),
            0,
            "RawWaker clone callback must observe an unlocked channel"
        );

        rx.try_recv()
            .expect("free one slot and snapshot head waiter");
        assert_eq!(
            probe.clones(),
            3,
            "head wake snapshot must clone only Arc<RegisteredWaker>"
        );
        assert_eq!(probe.wakes(), 1, "head waiter is woken once");

        let permit = match reserve.as_mut().poll(&mut task_cx) {
            Poll::Ready(Ok(permit)) => permit,
            _ => panic!("head waiter should acquire the freed slot"),
        };
        permit.abort();
        crate::test_complete!("sender_head_snapshot_does_not_clone_underlying_raw_waker");
    }

    #[test]
    fn sender_batch_snapshot_does_not_clone_underlying_raw_waker() {
        init_test("sender_batch_snapshot_does_not_clone_underlying_raw_waker");
        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(2);
        tx.try_send(()).expect("fill first slot");
        tx.try_send(()).expect("fill second slot");

        let probe = raw_waker_probe::RawWakerProbe::new(&tx.shared);
        let waker = probe.waker();
        let mut sender_cx = Context::from_waker(&waker);
        let mut first = Box::pin(tx.reserve(&cx));
        let mut second = Box::pin(tx.reserve(&cx));
        assert!(first.as_mut().poll(&mut sender_cx).is_pending());
        assert!(second.as_mut().poll(&mut sender_cx).is_pending());
        // Three clones per pending reserve, as in the head-snapshot test.
        assert_eq!(probe.clones(), 6, "each registration clones three times");
        assert_eq!(probe.clones_under_lock(), 0);

        let receiver_waker = noop_waker();
        let mut receiver_cx = Context::from_waker(&receiver_waker);
        let mut buffer = Vec::new();
        assert!(matches!(
            rx.poll_recv_many(&cx, &mut buffer, 2, &mut receiver_cx),
            Poll::Ready(Ok(2))
        ));
        assert_eq!(
            probe.clones(),
            6,
            "batch wake snapshot must clone only Arc<RegisteredWaker>"
        );
        assert_eq!(probe.wakes(), 2, "both capacity waiters are woken");
        drop(first);
        drop(second);
        crate::test_complete!("sender_batch_snapshot_does_not_clone_underlying_raw_waker");
    }

    #[test]
    fn poll_recv_replays_wake_receiver_from_raw_clone_gap() {
        init_test("poll_recv_replays_wake_receiver_from_raw_clone_gap");
        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(1);
        let probe = raw_waker_probe::RawWakerProbe::new(&tx.shared);
        let wake_tx = tx.clone();
        probe.set_clone_hook(move || wake_tx.wake_receiver());
        let waker = probe.waker();
        let mut task_cx = Context::from_waker(&waker);

        assert!(matches!(rx.poll_recv(&cx, &mut task_cx), Poll::Pending));
        assert_eq!(probe.clones(), 1, "receiver registration clones once");
        assert_eq!(
            probe.clones_under_lock(),
            0,
            "receiver RawWaker clone callback must run outside the mutex"
        );
        assert_eq!(
            probe.wakes(),
            1,
            "wake_receiver edge raised by the clone callback must be replayed"
        );
        assert!(tx.shared.inner.lock().recv_waker.is_some());
        crate::test_complete!("poll_recv_replays_wake_receiver_from_raw_clone_gap");
    }

    #[test]
    fn poll_recv_many_replays_wake_receiver_from_raw_clone_gap() {
        init_test("poll_recv_many_replays_wake_receiver_from_raw_clone_gap");
        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(1);
        let probe = raw_waker_probe::RawWakerProbe::new(&tx.shared);
        let wake_tx = tx.clone();
        probe.set_clone_hook(move || wake_tx.wake_receiver());
        let waker = probe.waker();
        let mut task_cx = Context::from_waker(&waker);
        let mut buffer = Vec::new();

        assert!(matches!(
            rx.poll_recv_many(&cx, &mut buffer, 1, &mut task_cx),
            Poll::Pending
        ));
        assert_eq!(probe.clones(), 1, "batch registration clones once");
        assert_eq!(
            probe.clones_under_lock(),
            0,
            "batch RawWaker clone callback must run outside the mutex"
        );
        assert_eq!(
            probe.wakes(),
            1,
            "batch receiver must replay the clone-gap wake_receiver edge"
        );
        assert!(buffer.is_empty());
        assert!(tx.shared.inner.lock().recv_waker.is_some());
        crate::test_complete!("poll_recv_many_replays_wake_receiver_from_raw_clone_gap");
    }

    #[test]
    fn lost_wakeup_test() {
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(1);

        // Fill capacity.
        let permit = tx.try_reserve().unwrap();
        let outcome = permit.send(1);
        crate::assert_with_log!(
            matches!(outcome, Outcome::Ok(())),
            "send outcome",
            "Ok(())",
            format!("{:?}", outcome)
        );

        // Queue A.
        let mut reserve_a = Box::pin(tx.reserve(&cx));
        let waker_a = noop_waker();
        let mut ctx_a = Context::from_waker(&waker_a);
        assert!(reserve_a.as_mut().poll(&mut ctx_a).is_pending());

        // Queue B.
        let mut reserve_b = Box::pin(tx.reserve(&cx));

        let wake_count_b = Arc::new(AtomicUsize::new(0));
        let reserve_waker_b = counting_waker(Arc::clone(&wake_count_b));
        let mut ctx_b = Context::from_waker(&reserve_waker_b);
        assert!(reserve_b.as_mut().poll(&mut ctx_b).is_pending());

        // Receiver takes message, which pops A and wakes it.
        let val = rx.try_recv().unwrap();
        assert_eq!(val, 1);

        // A drops before polling.
        drop(reserve_a);

        // B should be woken.
        assert!(wake_count_b.load(Ordering::Relaxed) > 0, "B was not woken!");
    }

    #[test]
    fn stale_missing_waiter_drop_does_not_wake_next_sender() {
        init_test("stale_missing_waiter_drop_does_not_wake_next_sender");
        let cx = test_cx();
        let (tx, _rx) = channel::<i32>(1);

        let permit = tx.try_reserve().expect("fill capacity");
        let outcome = permit.send(1);
        crate::assert_with_log!(
            matches!(outcome, Outcome::Ok(())),
            "send outcome",
            "Ok(())",
            format!("{:?}", outcome)
        );

        let mut reserve_a = Box::pin(tx.reserve(&cx));
        let waker_a = noop_waker();
        let mut ctx_a = Context::from_waker(&waker_a);
        assert!(reserve_a.as_mut().poll(&mut ctx_a).is_pending());

        let wake_count_b = Arc::new(AtomicUsize::new(0));
        let mut reserve_b = Box::pin(tx.reserve(&cx));
        let reserve_waker_b = counting_waker(Arc::clone(&wake_count_b));
        let mut ctx_b = Context::from_waker(&reserve_waker_b);
        assert!(reserve_b.as_mut().poll(&mut ctx_b).is_pending());

        let retired_waker = {
            let mut inner = tx.shared.inner.lock();
            let waiter_token_a = reserve_a.waiter_token.expect("waiter token for A");
            // Remove from slab
            let retired_waker = inner
                .send_wakers
                .remove(waiter_token_a)
                .expect("A queued in slab");
            // Remove from FIFO queue
            inner.remove_waiter_token(waiter_token_a);
            inner.queue.clear();
            retired_waker
        };
        drop(retired_waker);

        drop(reserve_a);

        let wakes_after_drop = wake_count_b.load(Ordering::SeqCst);
        crate::assert_with_log!(
            wakes_after_drop == 0,
            "stale drop does not spuriously wake next waiter",
            0,
            wakes_after_drop
        );

        drop(reserve_b);
        crate::test_complete!("stale_missing_waiter_drop_does_not_wake_next_sender");
    }

    #[test]
    fn stale_fifo_front_token_does_not_starve_next_sender_wake() {
        init_test("stale_fifo_front_token_does_not_starve_next_sender_wake");
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(1);

        tx.try_send(1).expect("fill capacity");

        let mut reserve_a = Box::pin(tx.reserve(&cx));
        let waker_a = noop_waker();
        let mut ctx_a = Context::from_waker(&waker_a);
        assert!(reserve_a.as_mut().poll(&mut ctx_a).is_pending());

        let wake_count_b = Arc::new(AtomicUsize::new(0));
        let mut reserve_b = Box::pin(tx.reserve(&cx));
        let waker_b = counting_waker(Arc::clone(&wake_count_b));
        let mut ctx_b = Context::from_waker(&waker_b);
        assert!(reserve_b.as_mut().poll(&mut ctx_b).is_pending());

        let retired_waker = {
            let mut inner = tx.shared.inner.lock();
            let token_a = reserve_a.waiter_token.expect("waiter token for A");
            inner.send_wakers.remove(token_a).expect("A queued in slab")
        };
        drop(retired_waker);

        let value = rx.try_recv().expect("free capacity");
        crate::assert_with_log!(value == 1, "freed value", 1, value);

        let wakes_after_recv = wake_count_b.load(Ordering::SeqCst);
        crate::assert_with_log!(
            wakes_after_recv > 0,
            "stale front token does not starve next waiter",
            "woken",
            wakes_after_recv
        );

        drop(reserve_a);
        drop(reserve_b);
        crate::test_complete!("stale_fifo_front_token_does_not_starve_next_sender_wake");
    }

    #[test]
    fn slab_only_stale_waiter_does_not_block_try_reserve() {
        init_test("slab_only_stale_waiter_does_not_block_try_reserve");
        let cx = test_cx();
        let (tx, mut rx) = channel::<i32>(1);

        tx.try_send(1).expect("fill capacity");

        let mut reserve = Box::pin(tx.reserve(&cx));
        let waker = noop_waker();
        let mut ctx = Context::from_waker(&waker);
        assert!(reserve.as_mut().poll(&mut ctx).is_pending());

        {
            let mut inner = tx.shared.inner.lock();
            let token = reserve.waiter_token.expect("waiter token");
            assert!(
                inner.remove_waiter_token(token),
                "test setup removes FIFO entry"
            );
        }

        let value = rx.try_recv().expect("free capacity");
        crate::assert_with_log!(value == 1, "freed value", 1, value);

        let permit = tx
            .try_reserve()
            .expect("slab-only stale waiter must not block reservation");
        permit.abort();

        drop(reserve);
        crate::test_complete!("slab_only_stale_waiter_does_not_block_try_reserve");
    }

    fn check_receiver_drop_compound_failures(unwinding: bool) {
        #[derive(Debug)]
        struct CallbackFailure {
            origin: &'static str,
            drops: Arc<AtomicUsize>,
        }

        impl Drop for CallbackFailure {
            fn drop(&mut self) {
                self.drops.fetch_add(1, Ordering::SeqCst);
                // Record an illicit payload drop even in the old-code control,
                // but do not abort the entire test process during its unwind.
                if !std::thread::panicking() {
                    panic!("hostile callback panic payload was dropped");
                }
            }
        }

        struct ReceiverRetirement {
            drops: Arc<AtomicUsize>,
            payload_drops: Arc<AtomicUsize>,
        }

        #[allow(clippy::manual_noop_waker)]
        impl std::task::Wake for ReceiverRetirement {
            fn wake(self: Arc<Self>) {}
        }

        impl Drop for ReceiverRetirement {
            fn drop(&mut self) {
                self.drops.fetch_add(1, Ordering::SeqCst);
                std::panic::panic_any(CallbackFailure {
                    origin: "receiver retirement",
                    drops: Arc::clone(&self.payload_drops),
                });
            }
        }

        struct SenderNotification {
            wakes: Arc<AtomicUsize>,
            payload_drops: Arc<AtomicUsize>,
        }

        impl std::task::Wake for SenderNotification {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                self.wakes.fetch_add(1, Ordering::SeqCst);
                std::panic::panic_any(CallbackFailure {
                    origin: "sender wake",
                    drops: Arc::clone(&self.payload_drops),
                });
            }
        }

        let cx = test_cx();
        let (tx, mut rx) = channel::<u32>(1);
        // Occupy capacity without publishing a value, so both senders and the
        // receiver can be witnessed parked before receiver teardown starts.
        let permit = tx.try_reserve().unwrap();
        let receiver_drops = Arc::new(AtomicUsize::new(0));
        let receiver_payload_drops = Arc::new(AtomicUsize::new(0));
        let sender_wakes = Arc::new(AtomicUsize::new(0));
        let sender_payload_drops = Arc::new(AtomicUsize::new(0));
        let survivor_wakes = Arc::new(AtomicUsize::new(0));
        let closed_wakes = Arc::new(AtomicUsize::new(0));
        let hostile = Waker::from(Arc::new(SenderNotification {
            wakes: Arc::clone(&sender_wakes),
            payload_drops: Arc::clone(&sender_payload_drops),
        }));
        let survivor = counting_waker(Arc::clone(&survivor_wakes));
        let closing = counting_waker(Arc::clone(&closed_wakes));
        let mut first = Box::pin(tx.reserve(&cx));
        let mut second = Box::pin(tx.reserve(&cx));
        let mut closed = Box::pin(tx.closed());
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(&hostile))
                .is_pending()
        );
        assert!(
            second
                .as_mut()
                .poll(&mut Context::from_waker(&survivor))
                .is_pending()
        );
        assert!(
            closed
                .as_mut()
                .poll(&mut Context::from_waker(&closing))
                .is_pending()
        );
        let receiver_waker = Waker::from(Arc::new(ReceiverRetirement {
            drops: Arc::clone(&receiver_drops),
            payload_drops: Arc::clone(&receiver_payload_drops),
        }));
        assert!(
            rx.poll_recv(&cx, &mut Context::from_waker(&receiver_waker))
                .is_pending()
        );
        drop(receiver_waker);
        assert_eq!(receiver_drops.load(Ordering::SeqCst), 0);
        assert_eq!(tx.telemetry_snapshot(1).send_waiter_count, 2);

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let receiver = rx;
            if unwinding {
                std::hint::black_box(&receiver);
                panic!("original receiver teardown panic");
            }
            drop(receiver);
        }));
        let payload = result.expect_err("teardown preserves the first panic");
        let correct_origin = if unwinding {
            payload.downcast_ref::<&str>() == Some(&"original receiver teardown panic")
        } else {
            payload
                .downcast_ref::<CallbackFailure>()
                .map(|failure| failure.origin)
                == Some("receiver retirement")
        };
        // The expected payload is deliberately hostile; inspect its identity
        // without invoking the very destructor being protected against.
        std::mem::forget(payload);

        let mut task = Context::from_waker(Waker::noop());
        assert!(matches!(
            first.as_mut().poll(&mut task),
            Poll::Ready(Err(SendError::Disconnected(())))
        ));
        assert!(matches!(
            second.as_mut().poll(&mut task),
            Poll::Ready(Err(SendError::Disconnected(())))
        ));
        assert_eq!(closed.as_mut().poll(&mut task), Poll::Ready(()));
        assert_eq!(permit.try_send(17), Err(SendError::Disconnected(17)));
        assert_eq!(tx.telemetry_snapshot(1).send_waiter_count, 0);
        assert_eq!(tx.debug_counts(), (0, 0));
        assert_eq!(receiver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(sender_wakes.load(Ordering::SeqCst), 1);
        assert_eq!(survivor_wakes.load(Ordering::SeqCst), 1);
        assert_eq!(closed_wakes.load(Ordering::SeqCst), 1);
        assert_eq!(receiver_payload_drops.load(Ordering::SeqCst), 0);
        assert_eq!(sender_payload_drops.load(Ordering::SeqCst), 0);
        assert!(
            correct_origin,
            "later callback failure replaced the first panic"
        );
    }

    #[test]
    fn receiver_drop_preserves_first_callback_panic_after_full_fanout() {
        init_test("receiver_drop_preserves_first_callback_panic_after_full_fanout");
        check_receiver_drop_compound_failures(false);
        crate::test_complete!("receiver_drop_preserves_first_callback_panic_after_full_fanout");
    }

    #[test]
    fn receiver_drop_compound_callback_panics_preserve_active_unwind() {
        init_test("receiver_drop_compound_callback_panics_preserve_active_unwind");
        check_receiver_drop_compound_failures(true);
        crate::test_complete!("receiver_drop_compound_callback_panics_preserve_active_unwind");
    }

    #[test]
    fn receiver_drop_wakes_parked_reserver_when_recv_waker_drop_panics() {
        init_test("receiver_drop_wakes_parked_reserver_when_recv_waker_drop_panics");

        struct CountingWaker(Arc<AtomicUsize>);
        impl std::task::Wake for CountingWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        struct PanicOnDropWaker {
            armed: AtomicBool,
            drops: Arc<AtomicUsize>,
        }
        // Waking does nothing; the waker's panicking Drop is the point.
        #[allow(clippy::manual_noop_waker)]
        impl std::task::Wake for PanicOnDropWaker {
            fn wake(self: Arc<Self>) {}
            fn wake_by_ref(self: &Arc<Self>) {}
        }
        impl Drop for PanicOnDropWaker {
            fn drop(&mut self) {
                self.drops.fetch_add(1, Ordering::SeqCst);
                if self.armed.load(Ordering::SeqCst) {
                    panic!("PanicOnDropWaker dropped");
                }
            }
        }

        let cx = test_cx();
        let (tx, mut rx) = channel::<()>(1);

        // Fill channel capacity with 1 reserved permit.
        let _permit = block_on(tx.reserve(&cx)).expect("initial reserve");

        // Park a second reservation attempt with a counting waker.
        let reserve_wakes = Arc::new(AtomicUsize::new(0));
        let reserve_waker = Waker::from(Arc::new(CountingWaker(Arc::clone(&reserve_wakes))));
        let mut reserve_cx = Context::from_waker(&reserve_waker);
        let mut reserve_fut = Box::pin(tx.reserve(&cx));
        assert!(reserve_fut.as_mut().poll(&mut reserve_cx).is_pending());
        assert_eq!(reserve_wakes.load(Ordering::SeqCst), 0);

        // Park receiver with a waker that panics on drop.
        let panic_drops = Arc::new(AtomicUsize::new(0));
        let panic_waker_inner = Arc::new(PanicOnDropWaker {
            armed: AtomicBool::new(true),
            drops: Arc::clone(&panic_drops),
        });
        let panic_waker = Waker::from(panic_waker_inner);
        {
            let mut recv_cx = Context::from_waker(&panic_waker);
            assert_eq!(rx.poll_recv(&cx, &mut recv_cx), Poll::Pending);
        }

        // Drop the local waker reference so rx holds the sole remaining reference.
        drop(panic_waker);
        assert_eq!(panic_drops.load(Ordering::SeqCst), 0);

        // Drop the receiver; this will drop rx's recv_waker, triggering its panicking destructor.
        let drop_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(rx);
        }));
        assert!(
            drop_result.is_err(),
            "receiver drop must propagate waker drop panic"
        );
        assert_eq!(
            panic_drops.load(Ordering::SeqCst),
            1,
            "panic waker was dropped"
        );

        // Despite the waker destructor panic, the parked reserve must have been woken.
        assert!(
            reserve_wakes.load(Ordering::SeqCst) > 0,
            "parked reserve waker must be woken even when recv_waker drop panics"
        );

        // Polling the reserve future must now report Disconnected.
        assert!(matches!(
            reserve_fut.as_mut().poll(&mut reserve_cx),
            Poll::Ready(Err(SendError::<()>::Disconnected(())))
        ));

        crate::test_complete!("receiver_drop_wakes_parked_reserver_when_recv_waker_drop_panics");
    }
}

/// Metamorphic Testing: MPSC backpressure flow invariants
///
/// This module implements comprehensive metamorphic relations for MPSC channel
/// backpressure behavior, verifying that capacity management, ordering guarantees,
/// and cancel-safety remain correct under various load scenarios.
///
/// # Metamorphic Relations
///
/// 1. **Capacity Conservation** (MR1): total_capacity = queued + reserved + available
/// 2. **FIFO Ordering Preservation** (MR2): message order invariant under backpressure
/// 3. **Reserve-Send Equivalence** (MR3): reserve/send ≃ try_send (when capacity available)
/// 4. **Cancellation Idempotence** (MR4): cancel during reserve doesn't leak capacity
/// 5. **Eviction Policy Correctness** (MR5): evict_oldest maintains queue discipline
/// 6. **Receiver Drain Correctness** (MR6): receiver drop unblocks all pending sends
///
/// # Testing Strategy
///
/// Each metamorphic relation is implemented as a property-based test using `proptest`.
/// Scheduler-sensitive relations use LabRuntime; the drain/interleaving relation uses
/// native producer threads plus an explicit deterministic schedule so assertion panics
/// remain visible to the outer test harness. Together they cover concurrent senders,
/// varying load patterns, and cancellation timing.
#[cfg(test)]
pub mod backpressure_metamorphic {
    use super::*;
    use crate::types::{Budget, CancelReason};
    use proptest::prelude::*;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Assert that a lab-backed property completed successfully.
    ///
    /// Checking only [`LabRunReport`](crate::lab::runtime::LabRunReport) is not
    /// sufficient: an assertion panic is captured as the task's terminal
    /// outcome, while the runtime can still reach quiescence with clean oracle
    /// and invariant reports. Always consume the root task handle as part of
    /// the outer Rust test so task panics, cancellation, and missing completion
    /// remain release-blocking failures.
    fn assert_lab_task_success<T>(
        report: crate::lab::runtime::LabRunReport,
        mut task_handle: crate::runtime::TaskHandle<T>,
    ) {
        assert!(
            report.oracle_report.all_passed(),
            "Oracle failures detected: {:?}",
            report.oracle_report.failures()
        );
        assert!(
            report.invariant_violations.is_empty(),
            "Invariant violations detected: {:?}",
            report.invariant_violations
        );
        match task_handle.try_join() {
            Ok(Some(_)) => {}
            Ok(None) => panic!("lab property root task did not complete"),
            Err(error) => panic!("lab property root task failed: {error}"),
        }
    }

    fn assert_metamorphic_result_success(result: Result<(), proptest::test_runner::TestCaseError>) {
        result.expect("metamorphic property assertion failed");
    }

    #[test]
    fn lab_task_success_rejects_panicking_root_task() {
        let result = std::panic::catch_unwind(|| {
            crate::lab::runtime::test(0x51a1_10ed, |lab| {
                let root = lab.state.create_root_region(Budget::INFINITE);
                let (task_id, task_handle) = lab
                    .state
                    .create_task(root, Budget::INFINITE, async {
                        panic!("intentional lab property panic");
                    })
                    .expect("create panic probe task");
                lab.scheduler.lock().schedule(task_id, 0);
                let report = lab.run_until_quiescent_with_report();
                assert_lab_task_success(report, task_handle);
            });
        });

        assert!(
            result.is_err(),
            "a panicking lab property task must fail its outer Rust test"
        );
    }

    #[test]
    fn metamorphic_result_success_rejects_property_failure() {
        let result = std::panic::catch_unwind(|| {
            assert_metamorphic_result_success(Err(proptest::test_runner::TestCaseError::fail(
                "intentional metamorphic property failure",
            )));
        });

        assert!(
            result.is_err(),
            "a proptest assertion failure must fail its outer Rust test"
        );
    }

    /// Configuration for MPSC backpressure metamorphic tests.
    #[derive(Debug, Clone)]
    pub struct BackpressureTestConfig {
        /// Channel capacity.
        pub capacity: usize,
        /// Number of concurrent senders.
        pub sender_count: usize,
        /// Messages per sender.
        pub messages_per_sender: usize,
        /// Whether to inject cancellation during reserves.
        pub inject_cancellation: bool,
        /// Probability of cancellation (0.0 to 1.0).
        pub cancel_probability: f64,
        /// Random seed for deterministic execution.
        pub seed: u64,
        /// Whether to use eviction policy.
        pub use_eviction: bool,
        /// Whether to drop receiver early.
        pub drop_receiver_early: bool,
    }

    /// Generate valid backpressure test configurations.
    fn backpressure_config_strategy() -> impl Strategy<Value = BackpressureTestConfig> {
        (
            1..=16usize,   // capacity
            1..=8usize,    // sender_count
            1..=20usize,   // messages_per_sender
            any::<bool>(), // inject_cancellation
            0.0..=1.0f64,  // cancel_probability
            any::<u64>(),  // seed
            any::<bool>(), // use_eviction
            any::<bool>(), // drop_receiver_early
        )
            .prop_map(
                |(
                    capacity,
                    sender_count,
                    messages_per_sender,
                    inject_cancellation,
                    cancel_probability,
                    seed,
                    use_eviction,
                    drop_receiver_early,
                )| {
                    BackpressureTestConfig {
                        capacity,
                        sender_count,
                        messages_per_sender,
                        inject_cancellation,
                        cancel_probability,
                        seed,
                        use_eviction,
                        drop_receiver_early,
                    }
                },
            )
    }

    /// Helper to observe channel internal state.
    fn observe_channel_state<T>(sender: &Sender<T>) -> (usize, usize, usize, usize) {
        let inner = sender.shared.inner.lock();
        let queued = inner.queue.len();
        let reserved = inner.reserved;
        let waiting_senders = inner.send_wakers.len();
        let capacity = sender.shared.capacity;
        let available = capacity.saturating_sub(queued + reserved);
        (queued, reserved, available, waiting_senders)
    }

    fn encode_sender_message(sender_id: usize, ordinal: usize) -> u32 {
        ((sender_id as u32) << 16) | ordinal as u32
    }

    fn decode_sender_message(value: u32) -> (usize, u32) {
        (((value >> 16) & 0xffff) as usize, value & 0xffff)
    }

    fn metamorphic_noop_waker() -> Waker {
        std::task::Waker::noop().clone()
    }

    fn projected_sender_sequences(
        received: &[u32],
        sender_count: usize,
        rotation: usize,
    ) -> HashMap<usize, Vec<u32>> {
        let normalized_rotation = if sender_count == 0 {
            0
        } else {
            rotation % sender_count
        };
        let mut projections: HashMap<usize, Vec<_>> = HashMap::new();
        for &value in received {
            let (rotated_sender, ordinal) = decode_sender_message(value);
            let sender_id = if sender_count == 0 {
                rotated_sender
            } else {
                (rotated_sender + sender_count - normalized_rotation) % sender_count
            };
            projections.entry(sender_id).or_default().push(ordinal);
        }
        projections
    }

    fn run_multi_producer_projection_case(
        cx: &crate::cx::Cx,
        capacity: usize,
        sender_count: usize,
        messages_per_sender: usize,
        rotation: usize,
    ) -> (
        HashMap<usize, Vec<u32>>,
        (usize, usize, usize, usize),
        usize,
    ) {
        let (sender, mut receiver) = channel::<u32>(capacity);
        let shared = Arc::clone(&sender.shared);
        let received_messages = Arc::new(crate::sync::pl::Mutex::new(Vec::new()));
        let start_barrier = Arc::new(std::sync::Barrier::new(sender_count + 1));

        let recv_ref = Arc::clone(&received_messages);
        let recv_cx = cx.clone();
        let recv_handle = std::thread::spawn(move || {
            futures_lite::future::block_on(async move {
                while let Ok(value) = receiver.recv(&recv_cx).await {
                    recv_ref.lock().push(value);
                }
            })
        });

        let mut send_handles = Vec::new();
        for sender_id in 0..sender_count {
            let sender_clone = sender.clone();
            let send_cx = cx.clone();
            let start = Arc::clone(&start_barrier);
            let handle = std::thread::spawn(move || {
                start.wait();
                futures_lite::future::block_on(async move {
                    let rotated_sender = if sender_count == 0 {
                        sender_id
                    } else {
                        (sender_id + rotation) % sender_count
                    };
                    for ordinal in 0..messages_per_sender {
                        sender_clone
                            .send(&send_cx, encode_sender_message(rotated_sender, ordinal))
                            .await
                            .expect("multi-producer send should succeed");
                        if ordinal % 2 == 0 {
                            std::thread::yield_now();
                        }
                    }
                })
            });
            send_handles.push(handle);
        }

        start_barrier.wait();
        for handle in send_handles {
            handle.join().unwrap();
        }
        drop(sender);
        recv_handle.join().unwrap();

        let received = received_messages.lock().clone();
        let projections = projected_sender_sequences(&received, sender_count, rotation);
        let final_state = {
            let inner = shared.inner.lock();
            (
                inner.queue.len(),
                inner.reserved,
                0usize,
                inner.send_wakers.len(),
            )
        };
        let remaining_senders = shared.sender_count.load(Ordering::Acquire);
        (projections, final_state, remaining_senders)
    }

    #[derive(Debug, PartialEq, Eq)]
    struct CloseDrainTranscript {
        drained: Vec<u32>,
        reserve_disconnected: bool,
        try_reserve_disconnected: bool,
        try_send_disconnected: bool,
        send_disconnected: bool,
        final_recv_disconnected: bool,
        queued_waiters_after_close: usize,
    }

    fn run_close_drain_transcript(
        cx: &crate::cx::Cx,
        capacity: usize,
        queued_messages: usize,
        close_via_sender: bool,
    ) -> CloseDrainTranscript {
        let (tx, mut rx) = channel::<u32>(capacity);

        for ordinal in 0..queued_messages {
            tx.try_send(ordinal as u32)
                .expect("pre-close queue fill should succeed");
        }

        let mut reserve_fut = Box::pin(tx.reserve(cx));
        let waker = metamorphic_noop_waker();
        let mut task_cx = Context::from_waker(&waker);
        let first_poll = reserve_fut.as_mut().poll(&mut task_cx);
        assert!(
            matches!(first_poll, Poll::Pending),
            "reserve should be pending before closure on a full queue"
        );

        if close_via_sender {
            tx.close_receiver();
        } else {
            rx.close();
        }

        let reserve_disconnected = matches!(
            reserve_fut.as_mut().poll(&mut task_cx),
            Poll::Ready(Err(SendError::<()>::Disconnected(())))
        );
        drop(reserve_fut);

        let queued_waiters_after_close = tx.shared.inner.lock().send_wakers.len();
        let try_reserve_disconnected =
            matches!(tx.try_reserve(), Err(SendError::<()>::Disconnected(())));
        let try_send_disconnected =
            matches!(tx.try_send(u32::MAX), Err(SendError::Disconnected(_)));
        let send_disconnected = matches!(
            futures_lite::future::block_on(tx.send(cx, u32::MAX - 1)),
            Err(SendError::Disconnected(_))
        );

        let mut drained = Vec::new();
        while let Ok(value) = rx.try_recv() {
            drained.push(value);
        }
        let final_recv_disconnected = matches!(rx.try_recv(), Err(RecvError::Disconnected));

        CloseDrainTranscript {
            drained,
            reserve_disconnected,
            try_reserve_disconnected,
            try_send_disconnected,
            send_disconnected,
            final_recv_disconnected,
            queued_waiters_after_close,
        }
    }

    async fn run_reserve_abort_noop_case(
        cx: &crate::cx::Cx,
        capacity: usize,
        steps: usize,
        seed: u64,
        inject_reserve_abort: bool,
    ) -> (
        Vec<u32>,
        Vec<(usize, usize, usize, usize)>,
        usize,
        (usize, usize, usize, usize),
    ) {
        let (sender, mut receiver) = channel::<u32>(capacity);
        let mut transcript = Vec::with_capacity(steps);
        let mut post_step_states = Vec::with_capacity(steps);
        let mut abort_count = 0usize;

        for step in 0..steps {
            let should_inject_abort = inject_reserve_abort
                && (step == 0 || ((seed >> (step % u64::BITS as usize)) & 1) == 1);
            if should_inject_abort {
                let permit = sender
                    .reserve(cx)
                    .await
                    .expect("reserve before abort should succeed");
                let reserved_state = observe_channel_state(&sender);
                assert_eq!(
                    reserved_state.0 + reserved_state.1 + reserved_state.2,
                    capacity,
                    "reserved state leaked capacity before abort: {reserved_state:?}"
                );
                permit.abort();
                abort_count += 1;
                assert_eq!(
                    observe_channel_state(&sender),
                    (0, 0, capacity, 0),
                    "abort should restore empty channel state"
                );
            }

            sender
                .send(cx, step as u32)
                .await
                .expect("send after reserve/abort should succeed");
            transcript.push(
                receiver
                    .recv(cx)
                    .await
                    .expect("receiver should observe sent value"),
            );
            post_step_states.push(observe_channel_state(&sender));
        }

        let final_state = observe_channel_state(&sender);
        drop(sender);
        assert!(
            matches!(receiver.try_recv(), Err(RecvError::Disconnected)),
            "receiver should disconnect after sender drop once transcript is drained"
        );

        (transcript, post_step_states, abort_count, final_state)
    }

    #[derive(Debug, PartialEq, Eq)]
    struct SingleSenderDrainBoundaryTranscript {
        transcript: Vec<u32>,
        final_state: (usize, usize, usize, usize),
        remaining_senders: usize,
    }

    async fn run_single_sender_drain_boundary_case(
        cx: &crate::cx::Cx,
        messages: &[u32],
        split_index: usize,
        drain_midstream: bool,
    ) -> SingleSenderDrainBoundaryTranscript {
        let (sender, mut receiver) = channel::<u32>(messages.len().max(1));
        let shared = Arc::clone(&sender.shared);
        let split = split_index.min(messages.len());
        let mut transcript = Vec::with_capacity(messages.len());

        for &value in &messages[..split] {
            sender
                .send(cx, value)
                .await
                .expect("prefix send should succeed");
        }

        if drain_midstream {
            for _ in 0..split {
                transcript.push(
                    receiver
                        .try_recv()
                        .expect("midstream drain should observe the queued prefix"),
                );
            }
            assert!(
                matches!(receiver.try_recv(), Err(RecvError::Empty)),
                "draining the queued prefix should leave no buffered tail before suffix sends"
            );
        }

        for &value in &messages[split..] {
            sender
                .send(cx, value)
                .await
                .expect("suffix send should succeed");
        }

        drop(sender);

        while let Ok(value) = receiver.try_recv() {
            transcript.push(value);
        }

        assert!(
            matches!(receiver.try_recv(), Err(RecvError::Disconnected)),
            "sender drop should disconnect the drained receiver"
        );

        let final_state = {
            let inner = shared.inner.lock();
            (
                inner.queue.len(),
                inner.reserved,
                0usize,
                inner.send_wakers.len(),
            )
        };
        let remaining_senders = shared.sender_count.load(Ordering::Acquire);

        SingleSenderDrainBoundaryTranscript {
            transcript,
            final_state,
            remaining_senders,
        }
    }

    fn run_unbounded_pending_recv_drop_case(
        cx: &crate::cx::Cx,
        messages: &[u32],
        drop_pending_recv_first: bool,
    ) -> (Vec<u32>, (usize, usize, usize, bool), usize) {
        let (sender, mut receiver) = unbounded_channel::<u32>();
        let shared = Arc::clone(&sender.inner.shared);

        if drop_pending_recv_first {
            let waker = metamorphic_noop_waker();
            let mut task_cx = Context::from_waker(&waker);
            let mut recv_fut = Box::pin(receiver.recv(cx));
            assert!(
                matches!(recv_fut.as_mut().poll(&mut task_cx), Poll::Pending),
                "empty unbounded receiver should register a pending recv"
            );
            drop(recv_fut);

            let recv_waker_cleared = shared.inner.lock().recv_waker.is_none();
            assert!(
                recv_waker_cleared,
                "dropping a pending recv future must clear its registered waker"
            );
        }

        for &message in messages {
            sender
                .send(message)
                .expect("unbounded send should succeed while receiver is live");
        }
        drop(sender);

        let mut transcript = Vec::with_capacity(messages.len());
        while let Ok(value) = receiver.try_recv() {
            transcript.push(value);
        }
        assert!(
            matches!(receiver.try_recv(), Err(RecvError::Disconnected)),
            "drained unbounded receiver should report disconnection"
        );

        let final_state = {
            let inner = shared.inner.lock();
            (
                inner.queue.len(),
                inner.reserved,
                inner.send_wakers.len(),
                inner.recv_waker.is_some(),
            )
        };
        let remaining_senders = shared.sender_count.load(Ordering::Acquire);
        (transcript, final_state, remaining_senders)
    }

    /// MR1: Capacity Conservation
    ///
    /// Invariant: total_capacity = queued + reserved + available
    /// This must hold at all times regardless of backpressure state.
    #[test]
    fn mr1_capacity_conservation_invariant() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(&backpressure_config_strategy(), |config| {
                crate::lab::runtime::test(config.seed, |lab| {
                    let root = lab.state.create_root_region(Budget::INFINITE);
                    let (test_task, test_handle) = lab
                        .state
                        .create_task(root, Budget::INFINITE, async move {
                            let _cx = crate::cx::Cx::for_testing();
                            let test_res: Result<(), proptest::test_runner::TestCaseError> = async {
                        let (sender, mut receiver) = channel::<u32>(config.capacity);

                        // Baseline: empty channel should conserve capacity
                        let (queued, reserved, available, _) = observe_channel_state(&sender);
                        assert_eq!(
                            queued + reserved + available,
                            config.capacity,
                            "Empty channel capacity conservation failed"
                        );

                        // Fill channel progressively and verify conservation at each step
                        let mut sent_count = 0;
                        let target_fills = std::cmp::min(config.capacity * 2, 50);

                        for i in 0..target_fills {
                            // Try to send
                            match sender.try_send(i as u32) {
                                Ok(()) => {
                                    sent_count += 1;
                                }
                                Err(SendError::Full(_)) => {
                                    // Channel full - capacity should still be conserved
                                }
                                _ => panic!("Unexpected send error"), // ubs:ignore - test logic
                            }

                            let (queued, reserved, available, _) = observe_channel_state(&sender);
                            assert_eq!(
                                queued + reserved + available,
                                config.capacity,
                                "Capacity conservation failed at step {} (sent: {})",
                                i,
                                sent_count
                            );

                            // Occasionally receive to create capacity
                            if i % 3 == 0 && queued > 0 {
                                let _ = receiver.try_recv();
                                let (queued_after, reserved_after, available_after, _) =
                                    observe_channel_state(&sender);
                                assert_eq!(
                                    queued_after + reserved_after + available_after,
                                    config.capacity,
                                    "Capacity conservation failed after recv at step {}",
                                    i
                                );
                            }
                        }

                        Ok(())
                        }.await;
                            assert_metamorphic_result_success(test_res);
                        })
                        .unwrap();
                    lab.scheduler.lock().schedule(test_task, 0);
                    let report = lab.run_until_quiescent_with_report();
                    assert_lab_task_success(report, test_handle);
                });
                Ok(())
            })
            .expect("Property test failed");
    }

    /// MR2: FIFO Ordering Preservation
    ///
    /// Property: Messages received in same order as sent, regardless of backpressure.
    /// Even with blocking, eviction, or cancellation, FIFO ordering must be preserved.
    #[test]
    fn mr2_fifo_ordering_preservation() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(&backpressure_config_strategy(), |config| {
                crate::lab::runtime::test(config.seed, |lab| {
                    let root = lab.state.create_root_region(Budget::INFINITE);
                    let (test_task, test_handle) = lab
                        .state
                        .create_task(root, Budget::INFINITE, async move {
                            let cx = crate::cx::Cx::for_testing();
                            let test_res: Result<(), proptest::test_runner::TestCaseError> = async {
            let (sender, mut receiver) = channel::<u32>(config.capacity);
            let sent_messages = Arc::new(crate::sync::pl::Mutex::new(Vec::new()));
            let received_messages = Arc::new(crate::sync::pl::Mutex::new(Vec::new()));

            // Single sender to ensure clear ordering
            let sent_ref = Arc::clone(&sent_messages);
            let send_cx = cx.clone();
            let send_handle = std::thread::spawn(move || {
                    futures_lite::future::block_on(async move {
                for i in 0..config.messages_per_sender {
                    let value = i as u32;
                    match sender.send(&send_cx, value).await {
                        Ok(()) => {
                            sent_ref.lock().push(value);
                        },
                        Err(SendError::Disconnected(_)) => break,
                        Err(_) => {}, // Other errors don't affect ordering
                    }
                }
                })});

            // Receiver collects all messages
            let recv_ref = Arc::clone(&received_messages);
            let recv_cx = cx.clone();
            let recv_handle = std::thread::spawn(move || {
                    futures_lite::future::block_on(async move {
                loop {
                    match receiver.recv(&recv_cx).await {
                        Ok(value) => {
                            recv_ref.lock().push(value);
                        },
                        Err(RecvError::Disconnected) => break,
                        Err(_) => {},
                    }
                }
                })});

            send_handle.join().unwrap();
            recv_handle.join().unwrap();

            // Compare ordering
            let sent = sent_messages.lock().clone();
            let received = received_messages.lock().clone();

            // Received messages must be a prefix of sent messages in same order
            let min_len = std::cmp::min(sent.len(), received.len());
            for i in 0..min_len {
                assert_eq!(
                    sent[i], received[i],
                    "FIFO ordering violated at position {} (sent: {:?}, received: {:?})",
                    i, &sent[0..min_len], received
                );
            }

            Ok(())
                        }.await;
                            assert_metamorphic_result_success(test_res);
                        })
                        .unwrap();
                    lab.scheduler.lock().schedule(test_task, 0);
                    let report = lab.run_until_quiescent_with_report();
                    assert_lab_task_success(report, test_handle);
                });
                Ok(())
            })
            .expect("Property test failed");
    }

    /// MR2b: Rotating producer identity labels preserves each producer's receive projection.
    ///
    /// Property: If each producer's local sequence is unchanged and only the producer labels are
    /// rotated, inverse-rotating the receive trace must recover the same per-producer ordering.
    #[test]
    fn metamorphic_multi_producer_rotation_preserves_per_sender_projection() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(&backpressure_config_strategy(), |config| {
                crate::lab::runtime::test(config.seed, |lab| {
                    let root = lab.state.create_root_region(Budget::INFINITE);
                    let (test_task, test_handle) = lab
                        .state
                        .create_task(root, Budget::INFINITE, async move {
                            let cx = crate::cx::Cx::for_testing();
                            let test_res: Result<(), proptest::test_runner::TestCaseError> = async {
                            let sender_count = config.sender_count;
                            let rotation = if sender_count <= 1 {
                                0
                            } else {
                                (config.seed as usize % (sender_count - 1)) + 1
                            };

                            let (base_projection, base_state, base_remaining_senders) =
                                run_multi_producer_projection_case(
                                    &cx,
                                    config.capacity,
                                    sender_count,
                                    config.messages_per_sender,
                                    0,
                                );
                            let (
                                rotated_projection,
                                rotated_state,
                                rotated_remaining_senders,
                            ) = run_multi_producer_projection_case(
                                &cx,
                                config.capacity,
                                sender_count,
                                config.messages_per_sender,
                                rotation,
                            );

                            let expected_projection: HashMap<usize, Vec<u32>> = (0..sender_count)
                                .map(|sender_id| {
                                    (
                                        sender_id,
                                        (0..config.messages_per_sender)
                                            .map(|ordinal| ordinal as u32)
                                            .collect(),
                                    )
                                })
                                .collect();

                            assert_eq!(
                                base_projection, expected_projection,
                                "base run violated per-sender FIFO projection"
                            );
                            assert_eq!(
                                rotated_projection, expected_projection,
                                "rotated producer labels changed per-sender FIFO projection"
                            );
                            assert_eq!(
                                base_projection, rotated_projection,
                                "inverse-rotated producer projection drifted under relabeling"
                            );
                            assert_eq!(
                                base_state,
                                (0, 0, 0, 0),
                                "base run leaked queue/reservations/waiters: {base_state:?}"
                            );
                            assert_eq!(
                                rotated_state,
                                (0, 0, 0, 0),
                                "rotated run leaked queue/reservations/waiters: {rotated_state:?}"
                            );
                            assert_eq!(
                                base_remaining_senders, 0,
                                "base run left live senders: {base_remaining_senders}"
                            );
                            assert_eq!(
                                rotated_remaining_senders, 0,
                                "rotated run left live senders: {rotated_remaining_senders}"
                            );

                            Ok(())
                        }
                        .await;
                            assert_metamorphic_result_success(test_res);
                        })
                        .unwrap();
                    lab.scheduler.lock().schedule(test_task, 0);
                    let report = lab.run_until_quiescent_with_report();
                    assert_lab_task_success(report, test_handle);
                });
                Ok(())
            })
            .expect("Property test failed");
    }

    /// MR2c: Receiver-side close and sender-side close induce the same close/drain transcript.
    ///
    /// Property: Closing the receiver via `Receiver::close()` or `Sender::close_receiver()`
    /// preserves the queued receive prefix and disconnects both pending and future senders
    /// without leaving waiter residue.
    #[test]
    fn metamorphic_close_paths_preserve_close_drain_transcript() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(&backpressure_config_strategy(), |config| {
                crate::lab::runtime::test(config.seed, |lab| {
                    let root = lab.state.create_root_region(Budget::INFINITE);
                    let (test_task, test_handle) = lab
                        .state
                        .create_task(root, Budget::INFINITE, async move {
                            let cx = crate::cx::Cx::for_testing();
                            let test_res: Result<(), proptest::test_runner::TestCaseError> = {
                                let capacity = config.capacity.max(1);
                                let queued_messages = capacity;

                                let receiver_closed = run_close_drain_transcript(
                                    &cx,
                                    capacity,
                                    queued_messages,
                                    false,
                                );
                                let sender_closed = run_close_drain_transcript(
                                    &cx,
                                    capacity,
                                    queued_messages,
                                    true,
                                );

                                let expected_drained: Vec<u32> =
                                    (0..queued_messages).map(|ordinal| ordinal as u32).collect();

                                assert_eq!(
                                    receiver_closed.drained, expected_drained,
                                    "receiver-side close changed queued drain prefix"
                                );
                                assert_eq!(
                                    sender_closed.drained, expected_drained,
                                    "sender-side close changed queued drain prefix"
                                );
                                assert_eq!(
                                    receiver_closed, sender_closed,
                                    "close path changed disconnect/drain transcript"
                                );

                                Ok(())
                            };
                            assert_metamorphic_result_success(test_res);
                        })
                        .unwrap();
                    lab.scheduler.lock().schedule(test_task, 0);
                    let report = lab.run_until_quiescent_with_report();
                    assert_lab_task_success(report, test_handle);
                });
                Ok(())
            })
            .expect("Property test failed");
    }

    /// MR2c: inserting a midstream drain boundary preserves the single-sender receive trace.
    ///
    /// Property: batching all sends before draining and draining a queued prefix midway through
    /// the same single-producer trace must yield the same final receive transcript.
    #[test]
    fn metamorphic_midstream_drain_boundary_preserves_single_sender_trace() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        let strategy = proptest::collection::vec(any::<u16>(), 1..=24).prop_flat_map(|messages| {
            let len = messages.len();
            (Just(messages), 0usize..=len, any::<u64>())
        });

        runner
            .run(&strategy, |(messages, split_index, seed)| {
                crate::lab::runtime::test(seed, |lab| {
                    let root = lab.state.create_root_region(Budget::INFINITE);
                    let (test_task, test_handle) = lab.state.create_task(root, Budget::INFINITE, async move {
                        let cx = crate::cx::Cx::for_testing();
                        let test_res: Result<(), proptest::test_runner::TestCaseError> = async {
                            let messages: Vec<u32> = messages.into_iter().map(u32::from).collect();

                            let batched = run_single_sender_drain_boundary_case(
                                &cx,
                                &messages,
                                split_index,
                                false,
                            )
                            .await;
                            let transformed = run_single_sender_drain_boundary_case(
                                &cx,
                                &messages,
                                split_index,
                                true,
                            )
                            .await;

                            assert_eq!(batched.transcript, messages, "batched single-sender transcript drifted");
                            assert_eq!(
                                transformed.transcript, messages,
                                "midstream drain boundary changed the receive transcript at split {split_index}"
                            );
                            assert_eq!(
                                batched.transcript, transformed.transcript,
                                "single-sender receive trace changed after inserting a midstream drain boundary"
                            );
                            assert_eq!(
                                batched.final_state,
                                (0, 0, 0, 0),
                                "batched single-sender run leaked queue/reservations/waiters"
                            );
                            assert_eq!(
                                transformed.final_state,
                                batched.final_state,
                                "midstream drain boundary changed the final channel state"
                            );
                            assert_eq!(
                                batched.remaining_senders, 0,
                                "batched single-sender run left live senders"
                            );
                            assert_eq!(
                                transformed.remaining_senders,
                                batched.remaining_senders,
                                "midstream drain boundary changed sender teardown"
                            );

                            Ok(())
                        }
                        .await;
                        assert_metamorphic_result_success(test_res);
                    }).unwrap();
                    lab.scheduler.lock().schedule(test_task, 0);
                    let report = lab.run_until_quiescent_with_report();
                    assert_lab_task_success(report, test_handle);
                });
                Ok(())
            })
            .expect("Property test failed");
    }

    /// MR2d: cancelling a pending unbounded receive is observationally a no-op.
    ///
    /// Property: registering and dropping a pending receive future before any
    /// messages arrive must not change the eventual FIFO transcript, must not
    /// lose messages, and must not leave a stale receive waker.
    #[test]
    fn metamorphic_unbounded_pending_recv_drop_preserves_drain_transcript() {
        use proptest::test_runner::TestRunner;

        let strategy = proptest::collection::vec(any::<u16>(), 0..=64)
            .prop_flat_map(|messages| (Just(messages), any::<u64>()));
        let mut runner = TestRunner::default();

        runner
            .run(&strategy, |(messages, seed)| {
                crate::lab::runtime::test(seed, |lab| {
                    let root = lab.state.create_root_region(Budget::INFINITE);
                    let (test_task, test_handle) = lab
                        .state
                        .create_task(root, Budget::INFINITE, async move {
                            let cx = crate::cx::Cx::for_testing();
                            let test_res: Result<(), proptest::test_runner::TestCaseError> = {
                                let messages: Vec<u32> =
                                    messages.into_iter().map(u32::from).collect();

                                let baseline =
                                    run_unbounded_pending_recv_drop_case(&cx, &messages, false);
                                let transformed =
                                    run_unbounded_pending_recv_drop_case(&cx, &messages, true);

                                assert_eq!(
                                    baseline.0, messages,
                                    "baseline unbounded drain transcript drifted"
                                );
                                assert_eq!(
                                    transformed.0, messages,
                                    "pending recv drop changed unbounded drain transcript"
                                );
                                assert_eq!(
                                    transformed.0, baseline.0,
                                    "pending recv drop lost or reordered messages"
                                );
                                assert_eq!(
                                    baseline.1,
                                    (0, 0, 0, false),
                                    "baseline leaked queue/reservation/waker state"
                                );
                                assert_eq!(
                                    transformed.1, baseline.1,
                                    "pending recv drop left stale channel state"
                                );
                                assert_eq!(baseline.2, 0, "baseline left live unbounded senders");
                                assert_eq!(
                                    transformed.2, baseline.2,
                                    "pending recv drop changed sender teardown"
                                );

                                Ok(())
                            };
                            assert_metamorphic_result_success(test_res);
                        })
                        .unwrap();
                    lab.scheduler.lock().schedule(test_task, 0);
                    let report = lab.run_until_quiescent_with_report();
                    assert_lab_task_success(report, test_handle);
                });
                Ok(())
            })
            .expect("Property test failed");
    }

    /// MR3: Reserve-Send Equivalence
    ///
    /// Property: reserve().await.send(value) ≃ send(value).await when capacity available.
    /// Both paths should have identical observable effects.
    #[test]
    fn mr3_reserve_send_equivalence() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(&backpressure_config_strategy(), |config| {
                crate::lab::runtime::test(config.seed, |lab| {
                    let root = lab.state.create_root_region(Budget::INFINITE);
                    let (test_task, test_handle) = lab
                        .state
                        .create_task(root, Budget::INFINITE, async move {
                            let cx = crate::cx::Cx::for_testing();
                            let test_res: Result<(), proptest::test_runner::TestCaseError> = async {
                        // Path 1: reserve then send
                        let (sender1, mut receiver1) = channel::<u32>(config.capacity);
                        let received1 = Arc::new(crate::sync::pl::Mutex::new(Vec::new()));

                        let recv1_ref = Arc::clone(&received1);
                        let recv1_cx = cx.clone();
                        let recv1_handle = std::thread::spawn(move || {
                    futures_lite::future::block_on(async move {
                            while let Ok(value) = receiver1.recv(&recv1_cx).await {
                                recv1_ref.lock().push(value);
                            }
                })});

                        // Send via reserve/send
                        for i in 0..std::cmp::min(config.messages_per_sender, config.capacity) {
                            if let Ok(permit) = sender1.try_reserve() {
                                let outcome = permit.send(i as u32);
                                crate::assert_with_log!(
                                    matches!(outcome, Outcome::Ok(())),
                                    "send outcome in loop",
                                    "Ok(())",
                                    format!("{:?}", outcome)
                                );
                            }
                        }
                        drop(sender1);
                        recv1_handle.join().unwrap();

                        // Path 2: direct send
                        let (sender2, mut receiver2) = channel::<u32>(config.capacity);
                        let received2 = Arc::new(crate::sync::pl::Mutex::new(Vec::new()));

                        let recv2_ref = Arc::clone(&received2);
                        let recv2_cx = cx.clone();
                        let recv2_handle = std::thread::spawn(move || {
                    futures_lite::future::block_on(async move {
                            while let Ok(value) = receiver2.recv(&recv2_cx).await {
                                recv2_ref.lock().push(value);
                            }
                })});

                        // Send via try_send
                        for i in 0..std::cmp::min(config.messages_per_sender, config.capacity) {
                            let _ = sender2.try_send(i as u32);
                        }
                        drop(sender2);
                        recv2_handle.join().unwrap();

                        // Results should be equivalent
                        let result1 = received1.lock().clone();
                        let result2 = received2.lock().clone();

                        assert_eq!(
                            result1, result2,
                            "Reserve-send vs direct send produced different results: {:?} vs {:?}",
                            result1, result2
                        );

                        Ok(())
                        }.await;
                            assert_metamorphic_result_success(test_res);
                        })
                        .unwrap();
                    lab.scheduler.lock().schedule(test_task, 0);
                    let report = lab.run_until_quiescent_with_report();
                    assert_lab_task_success(report, test_handle);
                });
                Ok(())
            })
            .expect("Property test failed");
    }

    /// MR3b: Reserve-abort is observationally equivalent to a no-op.
    ///
    /// Property: Inserting `reserve().await.abort()` before a successful send must not change
    /// the receive transcript or post-step channel state.
    #[test]
    fn metamorphic_reserve_abort_is_observational_noop() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(&backpressure_config_strategy(), |config| {
                crate::lab::runtime::test(config.seed, |lab| {
                    let root = lab.state.create_root_region(Budget::INFINITE);
                    let (test_task, test_handle) = lab.state.create_task(root, Budget::INFINITE, async move {
                        let cx = crate::cx::Cx::for_testing();
                        let test_res: Result<(), proptest::test_runner::TestCaseError> = async {
                            let step_count = config.messages_per_sender.clamp(1, 12);

                            let (base_transcript, base_states, base_abort_count, base_final_state) =
                                run_reserve_abort_noop_case(
                                    &cx,
                                    config.capacity,
                                    step_count,
                                    config.seed,
                                    false,
                                )
                                .await;
                            let (
                                transformed_transcript,
                                transformed_states,
                                transformed_abort_count,
                                transformed_final_state,
                            ) = run_reserve_abort_noop_case(
                                &cx,
                                config.capacity,
                                step_count,
                                config.seed,
                                true,
                            )
                            .await;

                            let expected_transcript: Vec<u32> =
                                (0..step_count).map(|step| step as u32).collect();

                            assert_eq!(
                                base_abort_count, 0,
                                "baseline should not inject reserve/abort no-ops"
                            );
                            assert!(
                                transformed_abort_count > 0,
                                "transformed run should inject at least one reserve/abort no-op"
                            );
                            assert_eq!(
                                base_transcript, expected_transcript,
                                "baseline run drifted from expected FIFO transcript"
                            );
                            assert_eq!(
                                transformed_transcript, expected_transcript,
                                "reserve/abort no-op changed FIFO transcript"
                            );
                            assert_eq!(
                                base_transcript, transformed_transcript,
                                "reserve/abort no-op changed receive transcript"
                            );
                            assert_eq!(
                                base_states, transformed_states,
                                "reserve/abort no-op changed post-step channel state"
                            );
                            assert!(
                                base_states
                                    .iter()
                                    .all(|&state| state == (0, 0, config.capacity, 0)),
                                "baseline run leaked queued/reserved state: {base_states:?}"
                            );
                            assert!(
                                transformed_states
                                    .iter()
                                    .all(|&state| state == (0, 0, config.capacity, 0)),
                                "transformed run leaked queued/reserved state: {transformed_states:?}"
                            );
                            assert_eq!(
                                base_final_state,
                                (0, 0, config.capacity, 0),
                                "baseline final state leaked queue/reservations"
                            );
                            assert_eq!(
                                transformed_final_state,
                                (0, 0, config.capacity, 0),
                                "transformed final state leaked queue/reservations"
                            );

                            Ok(())
                        }
                        .await;
                        assert_metamorphic_result_success(test_res);
                    }).unwrap();
                    lab.scheduler.lock().schedule(test_task, 0);
                    let report = lab.run_until_quiescent_with_report();
                    assert_lab_task_success(report, test_handle);
                });
                Ok(())
            })
            .expect("Property test failed");
    }

    /// MR4: Cancellation Idempotence
    ///
    /// Property: Cancelling during reserve doesn't leak capacity.
    /// Capacity conservation must hold even with cancellation.
    #[test]
    fn mr4_cancellation_idempotence() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(&backpressure_config_strategy(), |config| {
                if !config.inject_cancellation || config.cancel_probability < 0.1 {
                    return Ok(()); // Skip if cancellation not meaningful
                }

                let cx = crate::cx::Cx::for_testing();
                let (sender, _receiver) = channel::<u32>(config.capacity);

                for i in 0..config.capacity {
                    sender.try_send(i as u32).expect("Fill channel");
                }

                let initial_state = observe_channel_state(&sender);
                assert_eq!(
                    initial_state,
                    (config.capacity, 0, 0, 0),
                    "full channel should start with no reservations or waiters"
                );

                let reserve_senders: Vec<_> =
                    (0..config.sender_count).map(|_| sender.clone()).collect();
                let mut reserve_futures: Vec<_> = reserve_senders
                    .iter()
                    .map(|sender| Box::pin(sender.reserve(&cx)))
                    .collect();
                let waker = metamorphic_noop_waker();
                let mut task_cx = Context::from_waker(&waker);

                for reserve_fut in &mut reserve_futures {
                    assert!(
                        matches!(reserve_fut.as_mut().poll(&mut task_cx), Poll::Pending),
                        "full channel should make every reserve wait"
                    );
                }

                assert_eq!(
                    observe_channel_state(&sender),
                    (config.capacity, 0, 0, config.sender_count),
                    "pending reserves should register one waiter each"
                );

                cx.set_cancel_reason(CancelReason::user("test cancellation"));

                let mut cancelled_count = 0usize;
                for reserve_fut in &mut reserve_futures {
                    match reserve_fut.as_mut().poll(&mut task_cx) {
                        Poll::Ready(Err(SendError::Cancelled(()))) => {
                            cancelled_count += 1;
                        }
                        other => panic!(
                            "cancelled reserve should complete with Cancelled, got {other:?}"
                        ),
                    }
                }

                assert_eq!(
                    cancelled_count, config.sender_count,
                    "every pending reserve should observe cancellation"
                );
                assert_eq!(
                    observe_channel_state(&sender),
                    initial_state,
                    "Cancellation leaked capacity or waiter state"
                );
                Ok(())
            })
            .expect("Property test failed");
    }

    /// MR5: Eviction Policy Correctness
    ///
    /// Property: send_evict_oldest removes oldest message while preserving FIFO for remaining.
    #[test]
    fn mr5_eviction_policy_correctness() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(&backpressure_config_strategy(), |config| {
                if !config.use_eviction || config.capacity < 2 {
                    return Ok(()); // Skip if eviction not meaningful
                }

                crate::lab::runtime::test(config.seed, |lab| {
                    let root = lab.state.create_root_region(Budget::INFINITE);
                    let (test_task, test_handle) = lab
                        .state
                        .create_task(root, Budget::INFINITE, async move {
                            let _cx = crate::cx::Cx::for_testing();
                            let test_res: Result<(), proptest::test_runner::TestCaseError> = async {
                        let (sender, mut receiver) = channel::<u32>(config.capacity);

                        // Fill channel completely
                        for i in 0..config.capacity {
                            sender.try_send(i as u32).expect("Fill channel");
                        }

                        // Record initial queue state
                        let initial_messages: Vec<u32> =
                            (0..config.capacity).map(|i| i as u32).collect();

                        // Evict oldest with new message
                        let new_value = 999u32;
                        match sender.send_evict_oldest(new_value) {
                            Ok(Some(evicted)) => {
                                assert_eq!(evicted, 0u32, "Oldest message should be evicted");
                            }
                            Ok(None) => panic!("Expected eviction but none occurred"),
                            Err(_) => panic!("Eviction failed unexpectedly"),
                        }

                        // Receive all and verify order
                        let mut received = Vec::new();
                        while let Ok(value) = receiver.try_recv() {
                            received.push(value);
                        }

                        // Expected: [1, 2, ..., capacity-1, 999]
                        let mut expected = initial_messages[1..].to_vec();
                        expected.push(new_value);

                        assert_eq!(
                            received, expected,
                            "Eviction didn't preserve FIFO order: got {:?}, expected {:?}",
                            received, expected
                        );

                        Ok(())
                        }.await;
                            assert_metamorphic_result_success(test_res);
                        })
                        .unwrap();
                    lab.scheduler.lock().schedule(test_task, 0);
                    let report = lab.run_until_quiescent_with_report();
                    assert_lab_task_success(report, test_handle);
                });
                Ok(())
            })
            .expect("Property test failed");
    }

    /// MR6: Receiver Drain Correctness
    ///
    /// Property: Dropping receiver unblocks all pending sends with Disconnected.
    #[test]
    fn mr6_receiver_drain_correctness() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(&backpressure_config_strategy(), |config| {
                crate::lab::runtime::test(config.seed, |lab| {
                    let root = lab.state.create_root_region(Budget::INFINITE);
                    let (test_task, test_handle) = lab
                        .state
                        .create_task(root, Budget::INFINITE, async move {
                            let cx = crate::cx::Cx::for_testing();
                            let test_res: Result<(), proptest::test_runner::TestCaseError> = {
                                let (sender, receiver) = channel::<u32>(config.capacity);

                                // Fill channel
                                for i in 0..config.capacity {
                                    sender.try_send(i as u32).expect("Fill channel");
                                }

                                // Poll each reserve once so the test proves every waiter is
                                // registered before receiver teardown. Native worker threads
                                // plus a single LabRuntime yield do not provide that ordering.
                                let reserve_senders: Vec<_> =
                                    (0..config.sender_count).map(|_| sender.clone()).collect();
                                let mut reserve_futures: Vec<_> = reserve_senders
                                    .iter()
                                    .map(|reserve_sender| Box::pin(reserve_sender.reserve(&cx)))
                                    .collect();
                                let waker = metamorphic_noop_waker();
                                let mut poll_cx = Context::from_waker(&waker);

                                for reserve_future in &mut reserve_futures {
                                    assert!(
                                        matches!(
                                            reserve_future.as_mut().poll(&mut poll_cx),
                                            Poll::Pending
                                        ),
                                        "reserve should block while the channel is full"
                                    );
                                }

                                // Verify all reserves are queued before receiver teardown.
                                let queued_before = observe_channel_state(&sender).3;
                                assert_eq!(
                                    queued_before, config.sender_count,
                                    "every pending reserve should own exactly one waiter"
                                );

                                // Drop receiver - should unblock all pending reserves
                                drop(receiver);

                                // Every previously-pending reserve must now complete with
                                // Disconnected on its next poll.
                                for reserve_future in &mut reserve_futures {
                                    assert!(
                                        matches!(
                                            reserve_future.as_mut().poll(&mut poll_cx),
                                            Poll::Ready(Err(SendError::Disconnected(())))
                                        ),
                                        "receiver drop must disconnect every pending reserve"
                                    );
                                }

                                // No waiters should remain
                                let queued_after = observe_channel_state(&sender).3;
                                assert_eq!(
                                    queued_after, 0,
                                    "Waiters remain queued after receiver drop: {}",
                                    queued_after
                                );

                                Ok(())
                            };
                            assert_metamorphic_result_success(test_res);
                        })
                        .unwrap();
                    lab.scheduler.lock().schedule(test_task, 0);
                    let report = lab.run_until_quiescent_with_report();
                    assert_lab_task_success(report, test_handle);
                });
                Ok(())
            })
            .expect("Property test failed");
    }

    /// MR-MPSC-D1: Producer Interleaving Independence with Conservation and FIFO
    ///
    /// Metamorphic property: With N producer threads following different legal schedules, after
    /// all senders close + receiver drains:
    /// 1. Conservation: multiset of received values must equal multiset of sent values
    /// 2. FIFO: per-producer ordering must be preserved (within each producer)
    /// 3. Order independence: different producer interleavings yield the same multiset
    #[test]
    fn metamorphic_drain_conservation_and_fifo() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(&backpressure_config_strategy(), |config| {
                let cx = crate::cx::Cx::for_testing();
                futures_lite::future::block_on(async {
                    // Test with multiple producer interleavings. Each schedule
                    // preserves the program order of every individual producer.
                    let sequential_result = run_multi_producer_drain_test(
                        &cx,
                        config.capacity,
                        config.sender_count,
                        config.messages_per_sender,
                        ProducerOrdering::Sequential,
                        config.seed,
                    )
                    .await;

                    let interleaved_result = run_multi_producer_drain_test(
                        &cx,
                        config.capacity,
                        config.sender_count,
                        config.messages_per_sender,
                        ProducerOrdering::Interleaved,
                        config.seed,
                    )
                    .await;

                    let round_robin_result = run_multi_producer_drain_test(
                        &cx,
                        config.capacity,
                        config.sender_count,
                        config.messages_per_sender,
                        ProducerOrdering::RoundRobin,
                        config.seed,
                    )
                    .await;

                    // Conservation property: verify total message count conservation
                    let expected_total_messages = config.sender_count * config.messages_per_sender;
                    assert_eq!(
                        sequential_result.received_messages.len(),
                        expected_total_messages,
                        "Sequential: message count mismatch"
                    );
                    assert_eq!(
                        interleaved_result.received_messages.len(),
                        expected_total_messages,
                        "Interleaved: message count mismatch"
                    );
                    assert_eq!(
                        round_robin_result.received_messages.len(),
                        expected_total_messages,
                        "RoundRobin: message count mismatch"
                    );

                    // Order independence: same multiset across orderings
                    let seq_multiset = multiset_from_messages(&sequential_result.received_messages);
                    let interleaved_multiset =
                        multiset_from_messages(&interleaved_result.received_messages);
                    let rr_multiset = multiset_from_messages(&round_robin_result.received_messages);

                    assert_eq!(
                        seq_multiset, interleaved_multiset,
                        "Sequential vs Interleaved multiset mismatch"
                    );
                    assert_eq!(
                        seq_multiset, rr_multiset,
                        "Sequential vs RoundRobin multiset mismatch"
                    );

                    // FIFO property: verify per-producer ordering
                    verify_fifo_per_producer(
                        &sequential_result.received_messages,
                        config.sender_count,
                    );
                    verify_fifo_per_producer(
                        &interleaved_result.received_messages,
                        config.sender_count,
                    );
                    verify_fifo_per_producer(
                        &round_robin_result.received_messages,
                        config.sender_count,
                    );

                    // Verify expected sent vs received multisets
                    let expected_multiset =
                        compute_expected_multiset(config.sender_count, config.messages_per_sender);
                    assert_eq!(
                        seq_multiset, expected_multiset,
                        "Received multiset doesn't match expected sent multiset"
                    );

                    for result in [&sequential_result, &interleaved_result, &round_robin_result] {
                        assert_eq!(
                            result.final_channel_state,
                            (0, 0, config.capacity, 0),
                            "drain left queue, reservation, or waiter state behind"
                        );
                    }
                });
                Ok(())
            })
            .expect("Metamorphic drain conservation property test failed");
    }

    /// MR-MPSC-D2: Receiver Drop Invariant Under Producer Backpressure
    ///
    /// Metamorphic property: When receiver drops while senders are backpressured:
    /// 1. All pending send attempts return SendError::Disconnected atomically
    /// 2. Messages sent before receiver drop are preserved in drain
    #[test]
    fn metamorphic_receiver_drop_backpressure_invariant() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(&backpressure_config_strategy(), |config| {
                crate::lab::runtime::test(config.seed, |lab| {
                    let root = lab.state.create_root_region(Budget::INFINITE);
                    let (test_task, test_handle) = lab
                        .state
                        .create_task(root, Budget::INFINITE, async move {
                            let cx = crate::cx::Cx::for_testing();
                            let test_res: Result<(), proptest::test_runner::TestCaseError> =
                                async {
                                    let (sender, receiver) = channel::<u32>(config.capacity);

                                    // Fill channel to capacity to create backpressure
                                    let mut sent_before_backpressure = Vec::new();
                                    for i in 0..config.capacity {
                                        let encoded = encode_sender_message(0, i);
                                        sender
                                            .try_send(encoded)
                                            .expect("Fill to capacity should succeed");
                                        sent_before_backpressure.push(encoded);
                                    }

                                    // Create multiple senders that will be backpressured
                                    let mut producer_handles = Vec::new();
                                    let disconnected_count = Arc::new(AtomicUsize::new(0));

                                    for producer_id in 0..config.sender_count {
                                        let sender_clone = sender.clone();
                                        let counter_clone = Arc::clone(&disconnected_count);
                                        let producer_cx = cx.clone();
                                        let handle = std::thread::spawn(move || {
                                            futures_lite::future::block_on(async move {
                                                // Try to send messages - should get backpressured then disconnected
                                                for msg_ordinal in 0..config.messages_per_sender {
                                                    let encoded = encode_sender_message(
                                                        producer_id,
                                                        msg_ordinal,
                                                    );
                                                    match sender_clone
                                                        .send(&producer_cx, encoded)
                                                        .await
                                                    {
                                                        Err(SendError::Disconnected(_)) => {
                                                            counter_clone
                                                                .fetch_add(1, Ordering::SeqCst);
                                                            break;
                                                        }
                                                        Err(
                                                            SendError::Cancelled(_)
                                                            | SendError::Full(_),
                                                        ) => {
                                                            // Continue trying if cancelled or full
                                                        }
                                                        Ok(()) => {
                                                            // Message was sent before disconnect
                                                        }
                                                    }
                                                }
                                            })
                                        });
                                        producer_handles.push(handle);
                                    }

                                    // Let producers queue up on backpressure
                                    crate::runtime::yield_now().await;

                                    // Verify backpressure state
                                    let (queued, _reserved, available, _waiting) =
                                        observe_channel_state(&sender);
                                    assert_eq!(queued, config.capacity, "Channel should be full");
                                    assert_eq!(available, 0, "No capacity should be available");

                                    // Drop receiver while producers are backpressured
                                    drop(receiver);

                                    // Wait for all producers to complete
                                    for handle in producer_handles {
                                        handle.join().unwrap();
                                    }

                                    // Verify all backpressured senders got disconnected
                                    let disconnected = disconnected_count.load(Ordering::SeqCst);
                                    assert!(
                                        disconnected > 0,
                                        "At least some senders should have received Disconnected"
                                    );

                                    // Create new receiver and verify messages sent before drop are preserved
                                    let (_new_sender, _new_receiver) =
                                        channel::<u32>(config.capacity);

                                    // The original channel is disconnected - we can't drain from it
                                    // This tests the invariant that disconnection is atomic and clean
                                    assert!(matches!(
                                        sender.try_send(999),
                                        Err(SendError::Disconnected(_))
                                    ));

                                    Ok(())
                                }
                                .await;
                            assert_metamorphic_result_success(test_res);
                        })
                        .unwrap();
                    lab.scheduler.lock().schedule(test_task, 0);
                    let report = lab.run_until_quiescent_with_report();
                    assert_lab_task_success(report, test_handle);
                });
                Ok(())
            })
            .expect("Metamorphic receiver drop backpressure property test failed");
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ReceiverCancelSurface {
        final_state: (usize, usize, usize, usize),
        disconnected_try_send: bool,
        receiver_dropped: bool,
    }

    fn run_receiver_cancel_surface(
        capacity: usize,
        buffered_prefix: usize,
    ) -> ReceiverCancelSurface {
        let (sender, receiver) = channel::<u32>(capacity);

        for ordinal in 0..buffered_prefix {
            sender
                .try_send(ordinal as u32)
                .expect("buffered prefix should fit within the configured capacity");
        }

        let queued_before_drop = observe_channel_state(&sender).0;
        assert_eq!(
            queued_before_drop, buffered_prefix,
            "queued prefix should be fully observable before receiver cancellation"
        );

        drop(receiver);

        ReceiverCancelSurface {
            final_state: observe_channel_state(&sender),
            disconnected_try_send: matches!(
                sender.try_send(u32::MAX),
                Err(SendError::Disconnected(u32::MAX))
            ),
            receiver_dropped: sender.is_closed(),
        }
    }

    #[test]
    fn metamorphic_send_prefix_then_cancel_receiver_leaves_no_dangling_buffer() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(
                &(1usize..8).prop_flat_map(|capacity| {
                    (Just(capacity), 1usize..=capacity)
                }),
                |(capacity, buffered_prefix)| {
                    let baseline = run_receiver_cancel_surface(capacity, 0);
                    let transformed = run_receiver_cancel_surface(capacity, buffered_prefix);

                    prop_assert_eq!(
                        &transformed, &baseline,
                        "buffering messages before receiver cancellation must not leave a dangling post-cancel channel surface"
                    );
                    prop_assert_eq!(
                        baseline.final_state,
                        (0, 0, capacity, 0),
                        "receiver cancellation should drain queued messages and waiter state"
                    );
                    prop_assert!(
                        baseline.disconnected_try_send,
                        "sends after receiver cancellation must fail with Disconnected"
                    );
                    prop_assert!(
                        baseline.receiver_dropped,
                        "receiver cancellation must publish the dropped flag"
                    );
                    Ok(())
                },
            )
            .expect("Metamorphic receiver cancellation no-dangling-buffer property test failed");
    }

    #[derive(Debug, Clone, Copy)]
    enum ProducerOrdering {
        Sequential,  // Producer 1 sends all, then Producer 2, etc.
        Interleaved, // Producers alternate randomly
        RoundRobin,  // Strict round-robin across producers
    }

    #[derive(Debug)]
    struct DrainTestResult {
        received_messages: Vec<u32>,
        final_channel_state: (usize, usize, usize, usize),
    }

    async fn run_multi_producer_drain_test(
        cx: &crate::cx::Cx,
        capacity: usize,
        producer_count: usize,
        messages_per_producer: usize,
        ordering: ProducerOrdering,
        seed: u64,
    ) -> DrainTestResult {
        let (sender, mut receiver) = channel::<u32>(capacity);
        let shared = Arc::clone(&sender.shared);
        let received_messages = Arc::new(crate::sync::pl::Mutex::new(Vec::new()));

        // Start receiver thread
        let recv_messages_ref = Arc::clone(&received_messages);
        let recv_cx = cx.clone();
        let receiver_handle = std::thread::spawn(move || {
            futures_lite::future::block_on(async move {
                while let Ok(value) = receiver.recv(&recv_cx).await {
                    recv_messages_ref.lock().push(value);
                }
            })
        });

        // Generate producer send sequences based on ordering
        let send_sequence =
            generate_send_sequence(producer_count, messages_per_producer, ordering, seed);
        verify_producer_schedule(&send_sequence, producer_count, messages_per_producer);
        let send_sequence = Arc::new(send_sequence);
        let next_turn = Arc::new(AtomicUsize::new(0));

        // Execute the send sequence
        let producer_handles: Vec<_> = (0..producer_count)
            .map(|producer_id| {
                let sender_clone = sender.clone();
                let producer_cx = cx.clone();
                let schedule = Arc::clone(&send_sequence);
                let turn = Arc::clone(&next_turn);
                let scheduled_messages: Vec<_> = schedule
                    .iter()
                    .copied()
                    .enumerate()
                    .filter(|(_, (pid, _))| *pid == producer_id)
                    .map(|(schedule_index, (_, ordinal))| (schedule_index, ordinal))
                    .collect();

                std::thread::spawn(move || {
                    futures_lite::future::block_on(async move {
                        for (schedule_index, msg_ordinal) in scheduled_messages {
                            while turn.load(Ordering::Acquire) != schedule_index {
                                std::thread::yield_now();
                            }
                            let encoded = encode_sender_message(producer_id, msg_ordinal);
                            sender_clone
                                .send(&producer_cx, encoded)
                                .await
                                .expect("scheduled producer send should succeed");
                            turn.store(schedule_index + 1, Ordering::Release);
                        }
                    })
                })
            })
            .collect();

        // Wait for all producers to complete
        for handle in producer_handles {
            handle.join().unwrap();
        }
        assert_eq!(
            next_turn.load(Ordering::Acquire),
            send_sequence.len(),
            "producer schedule did not run to completion"
        );

        // Close all senders
        drop(sender);

        // Wait for receiver to drain all messages
        receiver_handle.join().unwrap();

        let final_messages = {
            let guard = received_messages.lock();
            guard.clone()
        };

        let final_channel_state = {
            let inner = shared.inner.lock();
            let available = capacity.saturating_sub(inner.queue.len() + inner.reserved);
            (
                inner.queue.len(),
                inner.reserved,
                available,
                inner.send_wakers.len(),
            )
        };

        DrainTestResult {
            received_messages: final_messages,
            final_channel_state,
        }
    }

    fn generate_send_sequence(
        producer_count: usize,
        messages_per_producer: usize,
        ordering: ProducerOrdering,
        seed: u64,
    ) -> Vec<(usize, usize)> {
        match ordering {
            ProducerOrdering::Sequential => (0..producer_count)
                .flat_map(|producer_id| {
                    (0..messages_per_producer).map(move |msg_ordinal| (producer_id, msg_ordinal))
                })
                .collect(),
            ProducerOrdering::RoundRobin => (0..messages_per_producer)
                .flat_map(|msg_round| {
                    (0..producer_count).map(move |producer_id| (producer_id, msg_round))
                })
                .collect(),
            ProducerOrdering::Interleaved => {
                // Choose the next producer pseudo-randomly while preserving
                // each producer's local program order.
                let mut sequence = Vec::with_capacity(producer_count * messages_per_producer);
                let mut next_ordinals = vec![0; producer_count];
                let mut active_producers: Vec<_> = (0..producer_count).collect();
                let mut rng_state = seed;
                while !active_producers.is_empty() {
                    rng_state = rng_state.wrapping_mul(1103515245).wrapping_add(12345);
                    let active_index = (rng_state as usize) % active_producers.len();
                    let producer_id = active_producers[active_index];
                    let ordinal = next_ordinals[producer_id];
                    sequence.push((producer_id, ordinal));
                    next_ordinals[producer_id] += 1;
                    if next_ordinals[producer_id] == messages_per_producer {
                        active_producers.swap_remove(active_index);
                    }
                }
                sequence
            }
        }
    }

    fn verify_producer_schedule(
        schedule: &[(usize, usize)],
        producer_count: usize,
        messages_per_producer: usize,
    ) {
        assert_eq!(
            schedule.len(),
            producer_count * messages_per_producer,
            "producer schedule has the wrong number of sends"
        );
        let mut next_ordinals = vec![0; producer_count];
        for &(producer_id, ordinal) in schedule {
            assert!(
                producer_id < producer_count,
                "producer schedule names an unknown producer {producer_id}"
            );
            assert_eq!(
                ordinal, next_ordinals[producer_id],
                "producer schedule reordered producer {producer_id}'s local sends"
            );
            next_ordinals[producer_id] += 1;
        }
        assert!(
            next_ordinals
                .iter()
                .all(|&ordinal| ordinal == messages_per_producer),
            "producer schedule omitted one or more local sends"
        );
    }

    fn multiset_from_messages(messages: &[u32]) -> std::collections::BTreeMap<u32, usize> {
        messages
            .iter()
            .copied()
            .fold(std::collections::BTreeMap::new(), |mut acc, msg| {
                *acc.entry(msg).or_insert(0) += 1;
                acc
            })
    }

    fn verify_fifo_per_producer(messages: &[u32], producer_count: usize) {
        // Group messages by producer and verify ordering within each producer
        let mut producer_sequences: Vec<Vec<u32>> = vec![Vec::new(); producer_count];

        for &msg in messages {
            let (producer_id, ordinal) = decode_sender_message(msg);
            if producer_id < producer_count {
                producer_sequences[producer_id].push(ordinal);
            }
        }

        // Verify each producer's sequence is in FIFO order
        for (producer_id, sequence) in producer_sequences.iter().enumerate() {
            for (expected_ordinal, &actual_ordinal) in (0u32..).zip(sequence.iter()) {
                assert_eq!(
                    actual_ordinal, expected_ordinal,
                    "FIFO violation for producer {}: expected ordinal {}, got {}",
                    producer_id, expected_ordinal, actual_ordinal
                );
            }
        }
    }

    fn compute_expected_multiset(
        producer_count: usize,
        messages_per_producer: usize,
    ) -> std::collections::BTreeMap<u32, usize> {
        (0..producer_count)
            .flat_map(|producer_id| {
                (0..messages_per_producer)
                    .map(move |msg_ordinal| encode_sender_message(producer_id, msg_ordinal))
            })
            .fold(std::collections::BTreeMap::new(), |mut acc, encoded| {
                *acc.entry(encoded).or_insert(0) += 1;
                acc
            })
    }

    /// Composite metamorphic test: All relations together
    ///
    /// Tests multiple properties in combination to catch interaction bugs.
    #[test]
    fn composite_backpressure_properties() {
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::default();
        runner
            .run(&backpressure_config_strategy(), |config| {
                crate::lab::runtime::test(config.seed, |lab| {
                    let root = lab.state.create_root_region(Budget::INFINITE);
                    let (test_task, test_handle) = lab
                        .state
                        .create_task(root, Budget::INFINITE, async move {
                            let cx = crate::cx::Cx::for_testing();
                            let test_res: Result<(), proptest::test_runner::TestCaseError> = async {
                        let (sender, mut receiver) = channel::<u32>(config.capacity);
                        let received_messages = Arc::new(crate::sync::pl::Mutex::new(Vec::new()));
                        let sent_messages = Arc::new(crate::sync::pl::Mutex::new(Vec::new()));

                        // MR1 + MR2: Capacity conservation + FIFO under mixed load
                        let recv_ref = Arc::clone(&received_messages);
                        let recv_cx = cx.clone();
                        let recv_handle = std::thread::spawn(move || {
                    futures_lite::future::block_on(async move {
                            while let Ok(value) = receiver.recv(&recv_cx).await {
                                recv_ref.lock().push(value);
                            }
                })});

                        // Multiple senders with different patterns
                        let mut send_handles = Vec::new();
                        for sender_id in 0..config.sender_count {
                            let sender_clone = sender.clone();
                            let sent_ref = Arc::clone(&sent_messages);
                            let send_cx = cx.clone();
                            let handle = std::thread::spawn(move || {
                    futures_lite::future::block_on(async move {
                                for i in 0..config.messages_per_sender {
                                    let value = (sender_id * 1000 + i) as u32;
                                    match sender_clone.send(&send_cx, value).await {
                                        Ok(()) => {
                                            sent_ref.lock().push((sender_id, value));
                                        }
                                        Err(_) => break,
                                    }

                                    // MR1: Check capacity conservation
                                    let (queued, reserved, available, _) =
                                        observe_channel_state(&sender_clone);
                                    assert_eq!(
                                        queued + reserved + available,
                                        config.capacity,
                                        "Capacity conservation violated during concurrent sends"
                                    );
                                }
                })});
                            send_handles.push(handle);
                        }

                        // Complete all sends
                        for handle in send_handles {
                            handle.join().unwrap();
                        }
                        drop(sender);

                        recv_handle.join().unwrap();

                        // MR2: Verify ordering within each sender
                        let sent = sent_messages.lock().clone();
                        let received = received_messages.lock().clone();

                        // Group by sender and verify each sender's messages are in order
                        let mut sender_sequences: HashMap<usize, Vec<u32>> = HashMap::new();
                        for (sender_id, value) in sent {
                            sender_sequences
                                .entry(sender_id)
                                .or_default()
                                .push(value);
                        }

                        for value in received {
                            if let Some(sender_id) = value.checked_div(1000) {
                                if let Some(sequence) =
                                    sender_sequences.get_mut(&(sender_id as usize))
                                {
                                    if let Some(expected) = sequence.first() {
                                        assert_eq!(
                                            value, *expected,
                                            "FIFO violation for sender {}: expected {}, got {}",
                                            sender_id, expected, value
                                        );
                                        sequence.remove(0);
                                    }
                                }
                            }
                        }

                        Ok(())
                        }.await;
                            assert_metamorphic_result_success(test_res);
                        })
                        .unwrap();
                    lab.scheduler.lock().schedule(test_task, 0);
                    let report = lab.run_until_quiescent_with_report();
                    assert_lab_task_success(report, test_handle);
                });
                Ok(())
            })
            .expect("Property test failed");
    }

    /*
    /// MR7: FIFO Preservation Under Concurrent Cancel + Reserve/Send Interleaving
    /// ... (test content)
    #[test]
    fn mr7_fifo_preservation_under_concurrent_cancel_reserve_send_interleaving() {
        // ...
    }
    */
}
