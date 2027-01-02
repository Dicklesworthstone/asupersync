#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::expect_fun_call,
    clippy::map_unwrap_or,
    clippy::cast_possible_wrap,
    clippy::future_not_send
)]
use super::*;
use crate::test_utils::{assert_completes_within, run_test_with_cx};
use serde_json::json;
use socket2::SockRef;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc as std_mpsc;
use std::thread::{self, JoinHandle};

#[cfg(feature = "tls")]
const NATS_TEST_CERT_PEM: &[u8] = include_bytes!("../../tests/fixtures/tls/server.crt");
#[cfg(feature = "tls")]
const NATS_TEST_KEY_PEM: &[u8] = include_bytes!("../../tests/fixtures/tls/server.key");

#[derive(Clone, Copy, Debug)]
enum NativeNatsCancel {
    Owner,
    Driver,
    OwnerDeadline,
    OwnerDeadlineWithoutTime,
}

fn native_parked_read_cancellation(worker_threads: usize, source: NativeNatsCancel) {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind cancellation listener");
    let addr = listener
        .local_addr()
        .expect("cancellation listener address");
    let (release_server, released) = std_mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept cancellation client");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set cancellation peer timeout");
        stream
            .write_all(b"INFO {\"server_id\":\"cancel-owner\",\"max_payload\":1048576}\r\n")
            .expect("send cancellation INFO");
        let mut reader = BufReader::new(stream);
        assert!(read_protocol_line(&mut reader).starts_with("CONNECT "));
        // No more bytes arrive until the assertion side releases us. An
        // erroneous implementation therefore cannot pass on a server wake.
        let _ = released.recv_timeout(Duration::from_secs(8));
        let _ = reader.get_mut().shutdown(std::net::Shutdown::Both);
    });

    let owner_start = crate::time::raw_wall_now() + Duration::from_secs(86_400);
    let owner_clock = Arc::new(VirtualClock::starting_at(owner_start));
    let owner_timer = TimerDriverHandle::with_virtual_clock(owner_clock.clone());
    let owner: Cx = if matches!(
        source,
        NativeNatsCancel::OwnerDeadline | NativeNatsCancel::OwnerDeadlineWithoutTime
    ) {
        Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(1, 0),
            Budget::new().with_deadline(owner_start + Duration::from_millis(100)),
            None,
            None,
            None,
            Some(owner_timer.clone()),
            None,
        )
    } else {
        Cx::for_testing()
    };
    let owner = if matches!(source, NativeNatsCancel::OwnerDeadlineWithoutTime) {
        type IoOnly = crate::cx::cap::CapSet<false, false, false, true, false>;
        let _restricted = owner.restrict::<IoOnly>().set_current_restricted();
        let restricted = Cx::current().expect("TIME-restricted NATS request");
        assert!(restricted.has_timer());
        assert!(restricted.timer_driver().is_none());
        restricted
    } else {
        owner
    };
    let operation_owner = owner.clone();
    let (parked_tx, parked_rx) = std_mpsc::channel();
    let (result_tx, result_rx) = std_mpsc::channel();
    let runtime = crate::runtime::RuntimeBuilder::new()
        .worker_threads(worker_threads)
        .build()
        .expect("build cancellation runtime");
    let task = runtime.handle().spawn(async move {
        let driver = Cx::current().expect("native NATS driver context");
        let config =
            NatsConfig::from_url(&format!("nats://{addr}")).expect("parse cancellation peer URL");
        let mut connection =
            NatsClient::connect_with_policy(&operation_owner, config, NatsConnectPolicy::default())
                .await
                .expect("connect cancellation peer through public API");
        let owner_baseline = operation_owner
            .inner
            .read()
            .cancel_waker_registrations
            .len();
        let driver_baseline = driver.inner.read().cancel_waker_registrations.len();
        let mut parked_tx = Some(parked_tx);
        let result = {
            let read = connection.process(&operation_owner);
            let mut read = std::pin::pin!(read);
            std::future::poll_fn(|task_cx| {
                let result = read.as_mut().poll(task_cx);
                if result.is_pending()
                    && let Some(parked_tx) = parked_tx.take()
                {
                    // This witnesses the real socket returning Pending,
                    // not a scheduling delay or a self-waking substitute.
                    let _ = parked_tx.send(driver.clone());
                }
                result
            })
            .await
        };
        let owner_after = operation_owner
            .inner
            .read()
            .cancel_waker_registrations
            .len();
        let driver_after = driver.inner.read().cancel_waker_registrations.len();
        drop(connection);
        let _ = result_tx.send((
            result,
            owner_baseline == owner_after,
            driver_baseline == driver_after,
        ));
    });

    let parked = parked_rx.recv_timeout(Duration::from_secs(3));
    let deadline_armed = owner_timer.pending_count() > 0;
    if let Ok(driver) = &parked {
        match source {
            NativeNatsCancel::Owner => {
                owner.cancel_with(crate::types::CancelKind::User, Some("NATS caller stop"));
            }
            NativeNatsCancel::Driver => {
                driver.cancel_with(crate::types::CancelKind::Shutdown, Some("NATS driver stop"));
            }
            NativeNatsCancel::OwnerDeadline | NativeNatsCancel::OwnerDeadlineWithoutTime => {
                owner_clock.advance(100_000_000);
                let _ = owner_timer.process_timers();
            }
        }
    }
    let result = result_rx.recv_timeout(Duration::from_secs(2));
    // Release the real peer before assertions, including the old-code-red
    // timeout path, so a failure does not strand a socket or worker.
    let _ = release_server.send(());
    server.join().expect("join cancellation peer");
    drop(task);
    let drained = runtime.shutdown_timeout(Duration::from_secs(3));

    assert!(parked.is_ok(), "native read never parked: {parked:?}");
    assert!(drained, "native cancellation runtime did not drain");
    if matches!(
        source,
        NativeNatsCancel::OwnerDeadline | NativeNatsCancel::OwnerDeadlineWithoutTime
    ) {
        assert!(deadline_armed, "the explicit owner's timer was never armed");
        assert_eq!(owner_timer.pending_count(), 0);
        assert_eq!(
            owner.cancel_reason().unwrap().kind,
            crate::types::CancelKind::Deadline,
        );
    }
    if matches!(source, NativeNatsCancel::OwnerDeadlineWithoutTime) {
        assert!(
            owner.timer_driver().is_none(),
            "TIME must remain restricted"
        );
    }
    match result {
        Ok((Err(NatsError::Cancelled), true, true)) => {}
        other => panic!(
            "NATS_CANCEL_OWNER workers={worker_threads} source={source:?} \
                 parked=true expected=Cancelled,registrations_retired observed={other:?}"
        ),
    }
}

#[test]
fn nats_native_parked_read_observes_noncurrent_owner_and_retires_registrations() {
    for workers in [1, 2] {
        native_parked_read_cancellation(workers, NativeNatsCancel::Owner);
    }
}

#[test]
fn nats_native_parked_read_still_observes_supervisor_shutdown() {
    for workers in [1, 2] {
        native_parked_read_cancellation(workers, NativeNatsCancel::Driver);
    }
}

#[test]
fn nats_native_parked_read_wakes_at_a_foreign_owner_deadline() {
    for workers in [1, 2] {
        native_parked_read_cancellation(workers, NativeNatsCancel::OwnerDeadline);
    }
}

#[test]
fn nats_native_parked_read_honors_budget_without_time_capability() {
    for workers in [1, 2] {
        native_parked_read_cancellation(workers, NativeNatsCancel::OwnerDeadlineWithoutTime);
    }
}

#[test]
fn nats_io_keeps_restricted_budget_clocks_armed_through_masked_expiry() {
    use crate::cx::cap::CapSet;
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, CancelKind, RegionId, TaskId};

    type IoOnly = CapSet<false, false, false, true, false>;
    struct CountWakes(AtomicU64);
    impl std::task::Wake for CountWakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let owner_epoch = Time::from_secs(10_000);
    let driver_epoch = Time::from_secs(100_000);
    let owner_clock = Arc::new(VirtualClock::starting_at(owner_epoch));
    let driver_clock = Arc::new(VirtualClock::starting_at(driver_epoch));
    let owner_timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&owner_clock));
    let driver_timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&driver_clock));
    let restricted = |task, timer, deadline| {
        let full: Cx = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(task, 0),
            Budget::INFINITE.with_deadline(deadline),
            None,
            None,
            None,
            Some(timer),
            None,
        );
        let _restriction = full.restrict::<IoOnly>().set_current_restricted();
        Cx::current().expect("restricted context retains internal budget driver")
    };
    let owner = restricted(
        1,
        owner_timer.clone(),
        owner_epoch + Duration::from_millis(300),
    );
    let driver = restricted(
        2,
        driver_timer.clone(),
        driver_epoch + Duration::from_millis(100),
    );
    let _current = Cx::set_current(Some(driver.clone()));
    let silent_transport = std::future::poll_fn(|_| {
        assert_eq!(Cx::current().unwrap().task_id(), driver.task_id());
        assert!(Cx::current().unwrap().timer_driver().is_none());
        Poll::<Result<(), NatsError>>::Pending
    });
    let mut call = Box::pin(crate::combinator::bracket::commit_section(
        &driver,
        u32::MAX,
        nats_io(&owner, silent_transport),
    ));
    let wakes = Arc::new(CountWakes(AtomicU64::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut task = std::task::Context::from_waker(&waker);
    assert!(call.as_mut().poll(&mut task).is_pending());
    assert_eq!(owner_timer.pending_count(), 1);
    assert_eq!(driver_timer.pending_count(), 1);

    driver_clock.advance(100_000_000);
    assert_eq!(driver_timer.process_timers(), 1);
    assert!(wakes.0.load(Ordering::SeqCst) > 0);
    assert!(call.as_mut().poll(&mut task).is_pending());
    assert!(driver_timer.is_empty());
    assert_eq!(owner_timer.pending_count(), 1);
    assert!(!owner.is_cancel_requested());

    let before = wakes.0.load(Ordering::SeqCst);
    owner_clock.advance(300_000_000);
    assert_eq!(owner_timer.process_timers(), 1);
    assert!(wakes.0.load(Ordering::SeqCst) > before);
    assert!(matches!(
        call.as_mut().poll(&mut task),
        Poll::Ready(Err(NatsError::Cancelled))
    ));
    assert_eq!(owner.cancel_reason().unwrap().kind, CancelKind::Deadline);
    assert_eq!(Cx::current().unwrap().task_id(), driver.task_id());
    assert!(owner.timer_driver().is_none());
    assert!(driver.timer_driver().is_none());
    drop(call);
    assert!(owner_timer.is_empty());
    assert!(driver_timer.is_empty());
    assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    assert!(driver.inner.read().cancel_waker_registrations.is_empty());
}

#[test]
fn nats_io_observes_cancellation_published_while_retiring_waker() {
    struct CancelOnRetirement(Cx);
    // Not a no-op waker: retiring it (its Drop) is the cancellation under test.
    #[allow(clippy::manual_noop_waker)]
    impl std::task::Wake for CancelOnRetirement {
        fn wake(self: Arc<Self>) {}
    }
    impl Drop for CancelOnRetirement {
        fn drop(&mut self) {
            self.0.cancel_with(
                crate::types::CancelKind::User,
                Some("cancel during NATS Waker replacement"),
            );
        }
    }

    let owner: Cx = Cx::for_testing();
    let driver: Cx = Cx::for_testing();
    let _current = Cx::set_current(Some(driver.clone()));
    let first = Waker::from(Arc::new(CancelOnRetirement(owner.clone())));
    let mut operation = Box::pin(nats_io(
        &owner,
        std::future::pending::<Result<(), NatsError>>(),
    ));
    {
        let mut task_cx = std::task::Context::from_waker(&first);
        assert!(operation.as_mut().poll(&mut task_cx).is_pending());
    }
    drop(first);
    assert!(!owner.is_cancel_requested());

    // Replacing the two registrations retires the last old Waker outside
    // their locks; its safe Drop callback publishes cancellation while the
    // registration phase is still running. The same poll must observe it.
    let mut task_cx = std::task::Context::from_waker(Waker::noop());
    assert!(matches!(
        operation.as_mut().poll(&mut task_cx),
        Poll::Ready(Err(NatsError::Cancelled))
    ));
    assert!(!driver.is_cancel_requested());
    assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    assert!(driver.inner.read().cancel_waker_registrations.is_empty());
}

/// Has room for some bytes and cancels its caller with the last one.
struct NarrowSocket {
    room: usize,
    sent: Vec<u8>,
    caller: Cx,
}

impl AsyncWrite for NarrowSocket {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let size = bytes.len().min(this.room);
        if size == 0 {
            return Poll::Pending;
        }
        this.sent.extend_from_slice(&bytes[..size]);
        this.room -= size;
        if this.room == 0 {
            this.caller
                .cancel_with(crate::types::CancelKind::User, None);
        }
        Poll::Ready(Ok(size))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn a_cancellation_costs_the_connection_only_when_it_cuts_a_frame_off() {
    const FRAME: &[u8] = b"PUB svc 5\r\nhello\r\n";
    // Room in the socket, whether the connection was usable, whether the frame counts as sent, and
    // whether the connection is usable afterwards.
    for (room, usable, sent, afterwards) in [
        (FRAME.len(), true, true, true),
        (0, true, false, true),
        (4, true, false, false),
        // During the handshake the connection is not usable yet.
        (FRAME.len(), false, true, false),
    ] {
        let caller: Cx = Cx::for_testing();
        if room == 0 {
            caller.cancel_with(crate::types::CancelKind::User, None);
        }
        let mut socket = NarrowSocket {
            room,
            sent: Vec::new(),
            caller: caller.clone(),
        };
        let mut connected = usable;
        let result = {
            let mut send = std::pin::pin!(send_frame(&caller, &mut socket, &mut connected, FRAME));
            let mut task = std::task::Context::from_waker(Waker::noop());
            match send.as_mut().poll(&mut task) {
                // The socket is full. The cancellation wakes the task.
                Poll::Pending => send.as_mut().poll(&mut task),
                ready => ready,
            }
        };
        let seen = match result {
            Poll::Ready(Ok(())) => true,
            Poll::Ready(Err(NatsError::Cancelled)) => false,
            other => panic!("{room} bytes: {other:?}"),
        };
        assert_eq!((seen, connected), (sent, afterwards), "{room} bytes");
        assert_eq!(socket.sent, FRAME[..room], "{room} bytes");
        assert!(caller.is_cancel_requested(), "{room} bytes");
    }
}

#[test]
fn a_plain_socket_has_nothing_to_flush_for_a_cancelled_task() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("port of the test");
    let address = listener.local_addr().expect("address of the test");
    let socket = std::net::TcpStream::connect(address).expect("connect to the test");
    let mut stream = NatsStream::Plain(TcpStream::from_std(socket).expect("socket of the client"));
    let task: Cx = Cx::for_testing();
    task.cancel_with(crate::types::CancelKind::User, None);
    let _current = Cx::set_current(Some(task));
    let mut task_cx = std::task::Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut task_cx),
        Poll::Ready(Ok(()))
    ));
}

/// The task that drives a call can be cancelled although the `Cx` of the call is not. The call then
/// ends after its first checkpoint and before its first byte.
#[test]
fn a_call_that_ends_before_its_first_byte_keeps_the_connection() {
    let caller: Cx = Cx::for_testing();
    let driver: Cx = Cx::for_testing();
    driver.cancel_with(crate::types::CancelKind::User, None);
    let _current = Cx::set_current(Some(driver));
    let mut task = std::task::Context::from_waker(Waker::noop());
    // With a queued UNSUB the call ends there. The next command has to send what is in the queue.
    for queued in [Vec::new(), vec![7]] {
        for call in ["PUB", "SUB", "UNSUB", "PING"] {
            let (mut connection, _subscription) = subscription_event_fixture(1);
            let state = Arc::clone(&connection.state);
            state.connected.store(true, Ordering::Release);
            state.dropped_sids.lock().clone_from(&queued);
            let error = {
                let connection = &mut connection;
                let caller = &caller;
                let mut running = Box::pin(async move {
                    match call {
                        "PUB" => connection.publish_request(caller, "svc", "me", b"x").await,
                        "SUB" => connection.subscribe(caller, "svc").await.map(drop),
                        "UNSUB" => connection.unsubscribe(caller, 1).await,
                        _ => connection.ping(caller).await,
                    }
                });
                running.as_mut().poll(&mut task)
            };
            let case = format!("{call} with {queued:?} in the queue");
            assert!(
                matches!(error, Poll::Ready(Err(NatsError::Cancelled))),
                "{case}: {error:?}"
            );
            assert!(connection.connected, "{case} lost the connection");
            assert!(state.connected.load(Ordering::Acquire), "{case}");
            let mut expected = queued.clone();
            expected.extend((call == "UNSUB").then_some(1));
            assert_eq!(*state.dropped_sids.lock(), expected, "{case}");
        }
    }
}

/// A budget deadline must wake work parked on a silent server; a
/// checkpoint alone notices an expired deadline only when something
/// polls. With two deadlines, an earlier one that does not end the call
/// (here the driving task's checkpoints are masked) must not leave the
/// later one unarmed.
#[test]
fn nats_io_wakes_a_parked_call_at_each_budget_deadline() {
    use crate::sync::atomic::{AtomicUsize, Ordering};
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId, Time};

    struct CountWakes(AtomicUsize);
    impl std::task::Wake for CountWakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let clock = Arc::new(VirtualClock::starting_at(Time::ZERO));
    let timer = TimerDriverHandle::with_virtual_clock(clock.clone());
    let cx_with_deadline = |task: u32, deadline_ms: u64| {
        Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(task, 0),
            Budget::new().with_deadline(Time::from_millis(deadline_ms)),
            None,
            None,
            None,
            Some(timer.clone()),
            None,
        )
    };
    let owner = cx_with_deadline(1, 300);
    let driver = cx_with_deadline(2, 100);
    let _current = Cx::set_current(Some(driver.clone()));
    let silent_server = std::future::pending::<Result<(), NatsError>>();
    let mut call = std::pin::pin!(crate::combinator::bracket::commit_section(
        &driver,
        u32::MAX,
        nats_io(&owner, silent_server),
    ));
    let wakes = Arc::new(CountWakes(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut task_cx = std::task::Context::from_waker(&waker);
    assert!(call.as_mut().poll(&mut task_cx).is_pending());

    // The driver's deadline wakes the call, which stays pending because
    // the driver's checkpoints are masked.
    clock.advance(150_000_000);
    let _fired = timer.process_timers();
    assert!(
        wakes.0.load(Ordering::SeqCst) > 0,
        "the driver's deadline must wake the parked call"
    );
    assert!(
        call.as_mut().poll(&mut task_cx).is_pending(),
        "the masked driver does not end the call"
    );

    // Only a timer for the owner's later deadline can wake it now.
    let before = wakes.0.load(Ordering::SeqCst);
    clock.advance(200_000_000);
    let _fired = timer.process_timers();
    assert!(
        wakes.0.load(Ordering::SeqCst) > before,
        "the owner's deadline must wake the parked call"
    );
    assert!(matches!(
        call.as_mut().poll(&mut task_cx),
        Poll::Ready(Err(NatsError::Cancelled))
    ));
}

#[test]
fn nats_io_keeps_distinct_budget_clocks_armed_after_a_masked_deadline() {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, CancelKind, RegionId, TaskId};

    struct CountWakes(AtomicU64);
    impl std::task::Wake for CountWakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    // Both numeric orderings matter: sorting these absolute deadlines
    // either prematurely consumes the owner's timer or delays its wake.
    for (owner_epoch, driver_epoch) in [(100, 10_000), (10_000, 100)] {
        let owner_clock = Arc::new(VirtualClock::starting_at(Time::from_secs(owner_epoch)));
        let owner_timer = TimerDriverHandle::with_virtual_clock(owner_clock.clone());
        let driver_clock = Arc::new(VirtualClock::starting_at(Time::from_secs(driver_epoch)));
        let driver_timer = TimerDriverHandle::with_virtual_clock(driver_clock.clone());
        let make_cx = |task, timer, deadline| {
            Cx::new_with_drivers(
                RegionId::new_for_test(0, 1),
                TaskId::new_for_test(task, 0),
                Budget::new().with_deadline(deadline),
                None,
                None,
                None,
                Some(timer),
                None,
            )
        };
        let owner = make_cx(
            1,
            owner_timer.clone(),
            Time::from_secs(owner_epoch) + Duration::from_millis(300),
        );
        let driver = make_cx(
            2,
            driver_timer.clone(),
            Time::from_secs(driver_epoch) + Duration::from_millis(100),
        );
        let _current = Cx::set_current(Some(driver.clone()));
        let mut call = Box::pin(crate::combinator::bracket::commit_section(
            &driver,
            u32::MAX,
            nats_io(&owner, std::future::pending::<Result<(), NatsError>>()),
        ));
        let wakes = Arc::new(CountWakes(AtomicU64::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut task_cx = std::task::Context::from_waker(&waker);
        assert!(call.as_mut().poll(&mut task_cx).is_pending());
        assert_eq!(owner_timer.pending_count(), 1, "owner timer was not armed");
        assert_eq!(
            driver_timer.pending_count(),
            1,
            "driver timer was not armed"
        );

        driver_clock.advance(100_000_000);
        let _ = driver_timer.process_timers();
        assert!(wakes.0.load(Ordering::SeqCst) > 0);
        assert!(call.as_mut().poll(&mut task_cx).is_pending());
        assert_eq!(driver_timer.pending_count(), 0);
        assert_eq!(owner_timer.pending_count(), 1);
        assert!(!owner.is_cancel_requested());

        let before = wakes.0.load(Ordering::SeqCst);
        owner_clock.advance(300_000_000);
        let _ = owner_timer.process_timers();
        assert!(
            wakes.0.load(Ordering::SeqCst) > before,
            "a masked foreign deadline must not strand the owner"
        );
        assert!(matches!(
            call.as_mut().poll(&mut task_cx),
            Poll::Ready(Err(NatsError::Cancelled))
        ));
        assert_eq!(owner.cancel_reason().unwrap().kind, CancelKind::Deadline);
        drop(call);
        assert_eq!(owner_timer.pending_count(), 0);
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        assert!(driver.inner.read().cancel_waker_registrations.is_empty());
    }
}

#[test]
fn nats_io_driverless_owner_preserves_its_clock_and_the_polling_context() {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, CancelKind, RegionId, TaskId};

    let owner = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(1, 0),
        Budget::new().with_deadline(crate::time::raw_wall_now() + Duration::from_secs(3_600)),
        None,
        None,
        None,
        None,
        None,
    );
    let foreign_clock = Arc::new(VirtualClock::starting_at(
        crate::time::raw_wall_now() + Duration::from_secs(86_400),
    ));
    let foreign_timer = TimerDriverHandle::with_virtual_clock(foreign_clock);
    let driver = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(2, 0),
        Budget::new(),
        None,
        None,
        None,
        Some(foreign_timer.clone()),
        None,
    );
    let _current = Cx::set_current(Some(driver.clone()));
    let mut call = Box::pin(nats_io(
        &owner,
        std::future::poll_fn(|_| {
            // Owner-only checkpointing must restore the task that owns
            // reactor/capability access before polling transport work.
            assert_eq!(Cx::current().unwrap().task_id(), driver.task_id());
            Poll::<Result<(), NatsError>>::Pending
        }),
    ));
    let mut task_cx = std::task::Context::from_waker(Waker::noop());
    assert!(call.as_mut().poll(&mut task_cx).is_pending());
    assert!(!owner.is_cancel_requested());
    assert_eq!(foreign_timer.pending_count(), 0);
    owner.cancel_with(CancelKind::User, Some("stop driverless NATS owner"));
    assert!(matches!(
        call.as_mut().poll(&mut task_cx),
        Poll::Ready(Err(NatsError::Cancelled))
    ));
    assert_eq!(owner.cancel_reason().unwrap().kind, CancelKind::User);
    assert!(!driver.is_cancel_requested());
    assert_eq!(Cx::current().unwrap().task_id(), driver.task_id());
    drop(call);
    assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    assert!(driver.inner.read().cancel_waker_registrations.is_empty());
}

#[test]
fn nats_timeout_keeps_request_bounds_and_boundary_semantics_on_owner_clock() {
    use crate::sync::atomic::AtomicBool;
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    let owner_clock = Arc::new(VirtualClock::starting_at(Time::from_secs(100)));
    let owner_timer = TimerDriverHandle::with_virtual_clock(owner_clock.clone());
    let foreign_clock = Arc::new(VirtualClock::starting_at(Time::from_secs(10_000)));
    let foreign_timer = TimerDriverHandle::with_virtual_clock(foreign_clock.clone());
    let make_cx = |task, timer| {
        Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(task, 0),
            Budget::new(),
            None,
            None,
            None,
            Some(timer),
            None,
        )
    };
    let owner = make_cx(1, owner_timer.clone());
    let driver = make_cx(2, foreign_timer.clone());
    let _current = Cx::set_current(Some(driver));
    let deadline = Time::from_secs(100) + Duration::from_millis(100);
    let mut call = nats_timeout_at(
        &owner,
        deadline,
        request_timeout_error,
        std::future::pending::<Result<(), NatsError>>(),
    );
    let mut task_cx = std::task::Context::from_waker(Waker::noop());
    assert!(call.as_mut().poll(&mut task_cx).is_pending());
    assert_eq!(owner_timer.pending_count(), 1);
    assert_eq!(foreign_timer.pending_count(), 0);
    foreign_clock.advance(1_000_000_000);
    let _ = foreign_timer.process_timers();
    assert!(call.as_mut().poll(&mut task_cx).is_pending());
    owner_clock.advance(100_000_000);
    let _ = owner_timer.process_timers();
    let Poll::Ready(Err(error)) = call.as_mut().poll(&mut task_cx) else {
        panic!("request deadline must expire on its owner clock");
    };
    assert!(error.is_timeout());
    drop(call);
    assert_eq!(owner_timer.pending_count(), 0);

    let mut ready = nats_timeout_at(
        &owner,
        deadline,
        request_timeout_error,
        std::future::ready(Ok(42)),
    );
    assert!(matches!(
        ready.as_mut().poll(&mut task_cx),
        Poll::Ready(Ok(42))
    ));
    let attempted = AtomicBool::new(false);
    owner_clock.advance(1);
    let mut late = nats_timeout_at(&owner, deadline, request_timeout_error, async {
        attempted.store(true, Ordering::SeqCst);
        Ok(())
    });
    assert!(matches!(
        late.as_mut().poll(&mut task_cx),
        Poll::Ready(Err(_))
    ));
    assert!(!attempted.load(Ordering::SeqCst));

    owner.cancel_with(
        crate::types::CancelKind::User,
        Some("cancel expired request"),
    );
    let mut cancelled = nats_timeout_at(
        &owner,
        deadline,
        request_timeout_error,
        std::future::pending::<Result<(), NatsError>>(),
    );
    assert!(matches!(
        cancelled.as_mut().poll(&mut task_cx),
        Poll::Ready(Err(NatsError::Cancelled))
    ));
}

#[test]
fn nats_server_pool_bounds_and_redacts_endpoint_configuration() {
    let empty = NatsServerPool::new();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    for url in [
        "nats://user:password-secret@host:4222",
        "wrong://token-secret@host",
        "nats://",
        "nats://:4222",
        "nats://host:0",
        "nats://host/path",
        "nats://host?secret",
        "nats://host#secret",
        "nats://host\r\nCONNECT {}",
        "nats://::1",
        "nats://[not-ipv6]:4222",
    ] {
        let error = NatsServerPool::new().with_server(url).unwrap_err();
        assert!(matches!(error, NatsError::InvalidUrl(_)));
        assert!(!format!("{error:?}").contains("secret"));
        assert!(!error.to_string().contains(url));
    }
    assert!(
        NatsServerPool::new()
            .with_server(&format!("nats://{}", "a".repeat(254)))
            .is_err()
    );
    assert!(
        NatsServerPool::new()
            .with_server(&format!("nats://{}", "a".repeat(1025)))
            .is_err()
    );
    let mut pool = NatsServerPool::new();
    for port in 1..NatsServerPool::MAX_SERVERS {
        pool = pool
            .with_server(&format!("nats://127.0.0.1:{port}"))
            .expect("bounded fallback");
    }
    assert_eq!(pool.len(), NatsServerPool::MAX_SERVERS - 1);
    assert!(pool.with_server("nats://127.0.0.1:4222").is_err());
}

#[test]
fn nats_server_pool_rotation_preserves_credentials_and_tls_floor() {
    let mut config = NatsConfig {
        host: "primary".to_string(),
        port: 4222,
        token: Some("shared-secret".to_string()),
        ..NatsConfig::default()
    };
    let pool = NatsServerPool::new()
        .with_server("tls://[::1]:4333")
        .expect("IPv6 TLS fallback")
        .with_server("nats://last:4444")
        .expect("last fallback");
    assert!(!format!("{pool:?}").contains("shared-secret"));
    let mut rotation = NatsServerRotation::new(&config, pool);
    let mut tls_floor = false;
    for (host, port, tls_required) in [
        ("primary", 4222, false),
        ("[::1]", 4333, true),
        ("last", 4444, true),
        ("primary", 4222, true),
    ] {
        rotation.select_next(&mut config, &mut tls_floor);
        assert_eq!(config.host, host);
        assert_eq!(config.port, port);
        assert_eq!(tls_floor, tls_required);
        assert_eq!(config.token.as_deref(), Some("shared-secret"));
    }
}

#[test]
fn nats_connect_policy_defaults_and_zero_timeout_pm29wb() {
    use crate::sync::atomic::AtomicBool;

    let default = NatsConnectPolicy::default();
    assert_eq!(default.timeout(), None);
    assert!(!default.confirms_connect());
    assert_eq!(default.keepalive(), NatsKeepalive::default());

    let owner = Cx::for_testing();
    let attempted = AtomicBool::new(false);
    let mut call = nats_connect_attempt(&owner, Some(Duration::ZERO), async {
        attempted.store(true, Ordering::SeqCst);
        Ok(())
    });
    let mut task_cx = std::task::Context::from_waker(Waker::noop());
    let Poll::Ready(Err(error)) = call.as_mut().poll(&mut task_cx) else {
        panic!("zero timeout must refuse the connection before polling transport work");
    };
    assert!(error.is_timeout(), "{error:?}");
    assert!(!attempted.load(Ordering::SeqCst));
}

#[test]
fn nats_connect_attempt_driverless_timeout_wakes_without_advancing_the_poller() {
    use crate::sync::atomic::AtomicBool;
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    struct WakeChannel(std_mpsc::Sender<()>);
    impl std::task::Wake for WakeChannel {
        fn wake(self: Arc<Self>) {
            let _ = self.0.send(());
        }
    }
    struct ReleaseOnDrop(Arc<AtomicBool>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let owner = Cx::for_testing();
    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(86_400)));
    let foreign_timer = TimerDriverHandle::with_virtual_clock(clock);
    let driver = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(2, 0),
        Budget::new(),
        None,
        None,
        None,
        Some(foreign_timer.clone()),
        None,
    );
    let _current = Cx::set_current(Some(driver));
    let released = Arc::new(AtomicBool::new(false));
    let release_on_drop = ReleaseOnDrop(Arc::clone(&released));
    let attempt = async move {
        let _release = release_on_drop;
        std::future::pending::<Result<(), NatsError>>().await
    };
    let mut call = nats_connect_attempt(&owner, Some(Duration::from_millis(200)), attempt);
    let (wake_tx, wake_rx) = std_mpsc::channel();
    let waker = Waker::from(Arc::new(WakeChannel(wake_tx)));
    let mut task_cx = std::task::Context::from_waker(&waker);
    assert!(call.as_mut().poll(&mut task_cx).is_pending());
    assert_eq!(foreign_timer.pending_count(), 0);
    assert!(!released.load(Ordering::SeqCst));
    // The foreign virtual clock never advances and there is no transport
    // wake. Only the owner's process-clock deadline can wake this poll.
    wake_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("driverless connection timeout must wake on the process clock");
    let Poll::Ready(Err(error)) = call.as_mut().poll(&mut task_cx) else {
        panic!("the owner's timeout wake must complete the attempt");
    };
    assert!(error.is_timeout(), "{error:?}");
    assert!(released.load(Ordering::SeqCst));
    assert_eq!(foreign_timer.pending_count(), 0);
}

#[test]
fn nats_connect_attempt_keeps_one_deadline_on_the_owner_clock_pm29wb() {
    use crate::sync::atomic::{AtomicBool, AtomicUsize};
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    struct CountWakes(AtomicUsize);
    impl std::task::Wake for CountWakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    struct ReleaseOnDrop(Arc<AtomicBool>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let owner_clock = Arc::new(VirtualClock::starting_at(Time::from_secs(100)));
    let owner_timer = TimerDriverHandle::with_virtual_clock(owner_clock.clone());
    let driver_clock = Arc::new(VirtualClock::starting_at(Time::from_secs(10_000)));
    let driver_timer = TimerDriverHandle::with_virtual_clock(driver_clock.clone());
    let make_cx = |task, timer| {
        Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(task, 0),
            Budget::new(),
            None,
            None,
            None,
            Some(timer),
            None,
        )
    };
    let owner = make_cx(1, owner_timer.clone());
    let driver = make_cx(2, driver_timer.clone());
    let _current = Cx::set_current(Some(driver));
    let first_stage_done = Arc::new(AtomicBool::new(false));
    let second_stage_started = Arc::new(AtomicBool::new(false));
    let released = Arc::new(AtomicBool::new(false));
    let attempt = {
        let first = Arc::clone(&first_stage_done);
        let second = Arc::clone(&second_stage_started);
        let released = Arc::clone(&released);
        async move {
            let _release = ReleaseOnDrop(released);
            std::future::poll_fn(|_| {
                if first.load(Ordering::SeqCst) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            second.store(true, Ordering::SeqCst);
            std::future::pending::<Result<(), NatsError>>().await
        }
    };
    let mut call = nats_connect_attempt(&owner, Some(Duration::from_millis(100)), attempt);
    let wakes = Arc::new(CountWakes(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut task_cx = std::task::Context::from_waker(&waker);
    assert!(call.as_mut().poll(&mut task_cx).is_pending());
    assert!(!second_stage_started.load(Ordering::SeqCst));

    driver_clock.advance(1_000_000_000);
    let _ = driver_timer.process_timers();
    assert!(call.as_mut().poll(&mut task_cx).is_pending());
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);

    owner_clock.advance(60_000_000);
    let _ = owner_timer.process_timers();
    first_stage_done.store(true, Ordering::SeqCst);
    assert!(call.as_mut().poll(&mut task_cx).is_pending());
    assert!(second_stage_started.load(Ordering::SeqCst));

    owner_clock.advance(40_000_000);
    let _ = owner_timer.process_timers();
    assert!(wakes.0.load(Ordering::SeqCst) > 0);
    let Poll::Ready(Err(error)) = call.as_mut().poll(&mut task_cx) else {
        panic!("the second stage received a new timeout instead of the remaining 40 ms");
    };
    assert!(error.is_timeout(), "{error:?}");
    assert!(released.load(Ordering::SeqCst));
    assert_eq!(owner_timer.pending_count(), 0);
}

#[test]
fn nats_connect_attempt_cancellation_wins_an_expired_timeout_pm29wb() {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, CancelKind, RegionId, TaskId};

    for cancel_driver in [false, true] {
        let clock = Arc::new(VirtualClock::starting_at(Time::ZERO));
        let timer = TimerDriverHandle::with_virtual_clock(clock.clone());
        let owner = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(1, 0),
            Budget::new(),
            None,
            None,
            None,
            Some(timer.clone()),
            None,
        );
        let driver = Cx::for_testing();
        let _current = Cx::set_current(Some(driver.clone()));
        let mut call = nats_connect_attempt(
            &owner,
            Some(Duration::from_millis(100)),
            std::future::pending::<Result<(), NatsError>>(),
        );
        let mut task_cx = std::task::Context::from_waker(Waker::noop());
        assert!(call.as_mut().poll(&mut task_cx).is_pending());
        let cancelled = if cancel_driver { &driver } else { &owner };
        cancelled.cancel_with(CancelKind::User, Some("cancel NATS connection attempt"));
        clock.advance(100_000_000);
        let _ = timer.process_timers();
        assert!(matches!(
            call.as_mut().poll(&mut task_cx),
            Poll::Ready(Err(NatsError::Cancelled))
        ));
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        assert!(driver.inner.read().cancel_waker_registrations.is_empty());
        assert_eq!(timer.pending_count(), 0);
    }
}

#[test]
fn nats_native_reconnect_timeout_and_backoff_keep_the_explicit_owner_clock() {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, CancelKind, RegionId, TaskId};

    fn accept_within(listener: &TcpListener) -> Option<std::net::TcpStream> {
        listener
            .set_nonblocking(true)
            .expect("poll reconnect listener");
        let until = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream
                        .set_nonblocking(false)
                        .expect("blocking reconnect peer");
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .expect("bound reconnect peer reads");
                    return Some(stream);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= until {
                        return None;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("accept reconnect peer: {error}"),
            }
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind reconnect clock listener");
    let addr = listener.local_addr().expect("reconnect clock address");
    let (accepted_tx, accepted_rx) = std_mpsc::channel();
    let (closed_tx, closed_rx) = std_mpsc::channel();
    let server = thread::spawn(move || {
        let Some(mut first) = accept_within(&listener) else {
            return false;
        };
        first
            .write_all(b"INFO {")
            .expect("send incomplete reconnect INFO");
        let _ = accepted_tx.send(());
        let mut byte = [0];
        let first_closed = matches!(first.read(&mut byte), Ok(0));
        let _ = closed_tx.send(first_closed);
        drop(first);

        let Some(mut second) = accept_within(&listener) else {
            return false;
        };
        second
            .write_all(b"INFO {\"server_id\":\"recovered\",\"max_payload\":1048576}\r\n")
            .expect("send successful retry INFO");
        let mut reader = BufReader::new(second);
        read_protocol_line(&mut reader).starts_with("CONNECT ")
    });

    let start = crate::time::raw_wall_now() + Duration::from_secs(86_400);
    let owner_clock = Arc::new(VirtualClock::starting_at(start));
    let owner_timer = TimerDriverHandle::with_virtual_clock(owner_clock.clone());
    let owner = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(1, 0),
        Budget::new(),
        None,
        None,
        None,
        Some(owner_timer.clone()),
        None,
    );
    let operation_owner = owner.clone();
    let operation_timer = owner_timer.clone();
    let (backoff_tx, backoff_rx) = std_mpsc::channel();
    let (done_tx, done_rx) = std_mpsc::channel();
    let runtime = crate::runtime::RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("build reconnect clock runtime");
    let task = runtime.handle().spawn(async move {
        let config = NatsConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            auto_reconnect: true,
            max_reconnect_attempts: 2,
            reconnect_delay: Duration::from_millis(200),
            max_reconnect_delay: Duration::from_millis(200),
            ..Default::default()
        };
        let mut connection = NatsConnection {
            read_buf: NatsReadBuffer::with_limit(config.max_read_buffer),
            config,
            connect_policy: NatsConnectPolicy::new().with_timeout(Duration::from_millis(100)),
            server_pool: None,
            stream: NatsStream::Closed,
            state: Arc::new(SharedState::new()),
            next_sid: AtomicU64::new(1),
            connected: false,
            tls_required_on_connect: false,
        };
        let mut streak = ReconnectStreak::default();
        let mut backoff_tx = Some(backoff_tx);
        let result = {
            let reconnect = connection.try_reconnect(&operation_owner, &mut streak, false);
            let mut reconnect = std::pin::pin!(reconnect);
            std::future::poll_fn(|task_cx| {
                let result = reconnect.as_mut().poll(task_cx);
                if result.is_pending()
                    && operation_timer.next_deadline() == Some(start + Duration::from_millis(300))
                    && let Some(backoff_tx) = backoff_tx.take()
                {
                    let _ = backoff_tx.send(());
                }
                result
            })
            .await
        };
        let connected = connection.connected;
        drop(connection);
        let retired = operation_owner
            .inner
            .read()
            .cancel_waker_registrations
            .is_empty();
        let _ = done_tx.send((result, connected, retired));
    });

    let accepted = accepted_rx.recv_timeout(Duration::from_secs(3));
    if accepted.is_ok() {
        owner_clock.advance(100_000_000);
        let _ = owner_timer.process_timers();
    }
    let first_closed = closed_rx.recv_timeout(Duration::from_secs(2));
    let backoff = backoff_rx.recv_timeout(Duration::from_secs(2));
    if backoff.is_ok() {
        // No real-time delay or server byte can complete this retry
        // wait: only advancing its explicit owner's clock permits it.
        owner_clock.advance(200_000_000);
        let _ = owner_timer.process_timers();
    }
    let completed = done_rx.recv_timeout(Duration::from_secs(2));
    owner.cancel_with(CancelKind::User, Some("reconnect clock test cleanup"));
    drop(task);
    let drained = runtime.shutdown_timeout(Duration::from_secs(3));
    let second_connected = server.join().expect("join reconnect clock peer");

    assert!(accepted.is_ok(), "first reconnect never reached the peer");
    assert!(
        matches!(first_closed, Ok(true)),
        "timed-out socket was retained"
    );
    assert!(
        backoff.is_ok(),
        "retry backoff was not armed on the owner's clock"
    );
    assert!(
        matches!(completed, Ok((Ok(()), true, true))),
        "{completed:?}"
    );
    assert!(second_connected, "retry did not complete a fresh handshake");
    assert!(drained, "reconnect clock runtime did not drain");
    assert_eq!(owner_timer.pending_count(), 0);
}

#[test]
fn nats_io_drop_retires_both_owners_without_stale_wakes() {
    struct WakeCount(AtomicU64);
    impl std::task::Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let owner: Cx = Cx::for_testing();
    let driver: Cx = Cx::for_testing();
    let _current = Cx::set_current(Some(driver.clone()));
    let wakes = Arc::new(WakeCount(AtomicU64::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut task_cx = std::task::Context::from_waker(&waker);
    let mut operation = Box::pin(nats_io(
        &owner,
        std::future::pending::<Result<(), NatsError>>(),
    ));
    assert!(operation.as_mut().poll(&mut task_cx).is_pending());
    assert_eq!(owner.inner.read().cancel_waker_registrations.len(), 1);
    assert_eq!(driver.inner.read().cancel_waker_registrations.len(), 1);
    drop(operation);
    assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    assert!(driver.inner.read().cancel_waker_registrations.is_empty());
    owner.cancel_with(crate::types::CancelKind::User, Some("after wait drop"));
    driver.cancel_with(crate::types::CancelKind::Shutdown, Some("after wait drop"));
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
}

fn scrub_reply_subject(reply_to: Option<&str>) -> Option<&str> {
    let value = reply_to?;
    Some(if value.starts_with("_INBOX.") {
        "_INBOX.[SCRUBBED]"
    } else {
        value
    })
}

fn message_event_snapshot(message: &Message) -> serde_json::Value {
    json!({
        "subject": message.subject,
        "sid": message.sid,
        "reply_to": scrub_reply_subject(message.reply_to.as_deref()),
        "payload_utf8": String::from_utf8_lossy(&message.payload),
        "payload_len": message.payload.len(),
    })
}

fn read_protocol_line(reader: &mut BufReader<std::net::TcpStream>) -> String {
    let mut line = String::new();
    let bytes = reader.read_line(&mut line).expect("read protocol line");
    assert!(bytes > 0, "peer closed before sending a full protocol line");
    line
}

fn parse_pub_payload_len(header: &str) -> usize {
    let parts: Vec<_> = header.split_whitespace().collect();
    assert_eq!(parts.first().copied(), Some("PUB"));
    assert_eq!(parts.len(), 4, "request publish must include reply-to");
    parts[3].parse().expect("parse PUB payload length")
}

#[test]
fn encode_nats_headers_rejects_oversize_block_before_allocation_uu9ayc() {
    let err = encode_nats_headers(&[("Nats-Msg-Id", b"1234567890")], 16)
        .expect_err("oversize header block must fail closed");
    match err {
        NatsError::Protocol(msg) => {
            assert_eq!(msg, "NATS header block too large: 37 > 16");
        }
        other => panic!("expected Protocol error, got {other:?}"),
    }
}

#[test]
fn encode_nats_headers_rejects_empty_block_when_base_exceeds_cap() {
    let err = encode_nats_headers(&[], 0)
        .expect_err("mandatory empty header block must respect max_header_bytes");
    match err {
        NatsError::Protocol(msg) => {
            assert_eq!(msg, "NATS header block too large: 12 > 0");
        }
        other => panic!("expected Protocol error, got {other:?}"),
    }
}

fn read_optional_protocol_line(reader: &mut BufReader<std::net::TcpStream>) -> Option<String> {
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => None,
        Ok(_) => Some(line),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            None
        }
        Err(err) => panic!("read protocol line: {err}"),
    }
}

fn trim_protocol_line(line: String) -> String {
    line.trim_end_matches(['\r', '\n']).to_string()
}

fn parse_connect_json(connect_line: &str) -> serde_json::Value {
    let connect_json = connect_line
        .strip_prefix("CONNECT ")
        .expect("CONNECT prefix");
    serde_json::from_str(connect_json).expect("CONNECT JSON")
}

fn spawn_connect_recorder(
    info_json: &str,
    post_connect_line: Option<&str>,
) -> (SocketAddr, JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind connect test listener");
    let addr = listener.local_addr().expect("listener addr");
    let info_line = format!("INFO {info_json}\r\n");
    let post_connect_line = post_connect_line.map(|line| format!("{line}\r\n"));
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept connect client");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");
        stream
            .write_all(info_line.as_bytes())
            .expect("write INFO line");
        stream.flush().expect("flush INFO line");

        let mut reader = BufReader::new(stream);
        let connect_line = trim_protocol_line(read_protocol_line(&mut reader));
        if let Some(post_connect_line) = post_connect_line {
            let stream = reader.get_mut();
            stream
                .write_all(post_connect_line.as_bytes())
                .expect("write post-CONNECT response");
            stream.flush().expect("flush post-CONNECT response");
        }
        connect_line
    });
    (addr, server)
}

#[test]
fn the_first_connection_and_a_reconnect_send_without_nagle() {
    const INFO: &str = r#"{"server_id":"id","max_payload":1048576}"#;
    let (first, first_server) = spawn_connect_recorder(INFO, None);
    let (second, second_server) = spawn_connect_recorder(INFO, None);
    run_test_with_cx(|cx| async move {
        let config = NatsConfig {
            host: first.ip().to_string(),
            port: first.port(),
            auto_reconnect: true,
            reconnect_delay: Duration::from_millis(1),
            ..Default::default()
        };
        let policy = NatsConnectPolicy::default();
        let mut connection = NatsConnection::connect_with_policy(&cx, config, policy, &mut false)
            .await
            .expect("connect");
        assert!(matches!(&connection.stream, NatsStream::Plain(stream) if stream.sends_at_once()));

        connection.config.port = second.port();
        connection.stream = NatsStream::Closed;
        connection
            .try_reconnect(&cx, &mut ReconnectStreak::default(), false)
            .await
            .expect("reconnect");
        assert!(matches!(&connection.stream, NatsStream::Plain(stream) if stream.sends_at_once()));
    });
    for server in [first_server, second_server] {
        assert!(server.join().expect("join server").starts_with("CONNECT "));
    }
}

#[test]
fn a_publish_leaves_in_one_write() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind publish listener");
    let addr = listener.local_addr().expect("listener addr");
    let (seen, reads) = std_mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept publisher");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        stream
            .write_all(b"INFO {\"server_id\":\"id\",\"max_payload\":1048576,\"headers\":true}\r\n")
            .expect("write INFO");
        let mut buffer = [0; 1024];
        for _ in 0..4 {
            let read = stream.read(&mut buffer).expect("read from the publisher");
            let text = String::from_utf8_lossy(&buffer[..read]).into_owned();
            seen.send(text).expect("report the read");
        }
    });
    run_test_with_cx(|cx| async move {
        let next = || {
            reads
                .recv_timeout(Duration::from_secs(5))
                .expect("a read of the server")
        };
        let config = NatsConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            ..Default::default()
        };
        let policy = NatsConnectPolicy::default();
        let mut connection = NatsConnection::connect_with_policy(&cx, config, policy, &mut false)
            .await
            .expect("connect");
        assert!(next().starts_with("CONNECT "));

        connection
            .publish(&cx, "a", b"hello")
            .await
            .expect("publish");
        assert_eq!(next(), "PUB a 5\r\nhello\r\n");
        connection
            .publish_request(&cx, "a", "b", b"hello")
            .await
            .expect("publish with a reply subject");
        assert_eq!(next(), "PUB a b 5\r\nhello\r\n");
        connection
            .publish_request_with_headers(&cx, "a", "b", &[("K", b"v")], b"hello")
            .await
            .expect("publish with headers");
        assert_eq!(
            next(),
            "HPUB a b 18 23\r\nNATS/1.0\r\nK: v\r\n\r\nhello\r\n"
        );
    });
    server.join().expect("join server");
}

/// Messages the burst server sends ahead of its PONG.
const BURST: usize = 300;

/// Answers the client's first PING with `BURST` messages for the client's
/// subscription, then the PONG, so every message is dispatched before
/// `ping` returns and none is received in between.
fn spawn_burst_server(queue_group: Option<&str>) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind burst listener");
    let addr = listener.local_addr().expect("listener addr");
    let queue_group = queue_group.map(str::to_owned);
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept burst client");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        stream
            .write_all(b"INFO {\"server_id\":\"burst\",\"max_payload\":1048576}\r\n")
            .expect("write INFO line");
        let mut reader = BufReader::new(stream);
        assert!(read_protocol_line(&mut reader).starts_with("CONNECT "));
        let subscribe = read_protocol_line(&mut reader);
        let parts: Vec<_> = subscribe.split_whitespace().collect();
        assert_eq!(&parts[..2], &["SUB", "burst"]);
        if let Some(queue_group) = queue_group {
            assert_eq!(parts.len(), 4);
            assert_eq!(parts[2], queue_group);
        } else {
            assert_eq!(parts.len(), 3);
        }
        let sid = parts.last().expect("SUB sid");
        assert_eq!(trim_protocol_line(read_protocol_line(&mut reader)), "PING");
        let mut burst = String::new();
        for index in 0..BURST {
            burst.push_str(&format!("MSG burst {sid} 4\r\n{index:04}\r\n"));
        }
        burst.push_str("PONG\r\n");
        let stream = reader.get_mut();
        stream.write_all(burst.as_bytes()).expect("write burst");
        stream.flush().expect("flush burst");
        let mut byte = [0_u8; 1];
        assert_eq!(stream.read(&mut byte).expect("observe client close"), 0);
    });
    (addr, server)
}

#[test]
fn a_subscription_sized_for_a_burst_keeps_every_message() {
    // Frames that arrive while the subscriber is not receiving (here, all
    // of them before the PONG) are dispatched into its buffer, and the
    // buffer used to hold 256 whatever the burst.
    let (addr, server) = spawn_burst_server(None);
    run_test_with_cx(|cx| async move {
        let config = NatsConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            ..Default::default()
        };
        let mut client = NatsClient::connect_with_config(&cx, config)
            .await
            .expect("connect burst server");
        let mut sub = client
            .subscribe_with_capacity(&cx, "burst", BURST)
            .await
            .expect("subscribe");
        client.ping(&cx).await.expect("ping");
        let mut received = Vec::new();
        while let Some(msg) = sub.try_next() {
            received.push(msg.payload);
        }
        assert_eq!(received.len(), BURST, "every burst message is kept");
        assert_eq!(received[BURST - 1], b"0299".to_vec());
    });
    server.join().expect("join burst server");
}

#[test]
fn nats_subscription_events_report_wire_overflow_without_consuming_messages() {
    let (addr, server) = spawn_burst_server(None);
    run_test_with_cx(|cx| async move {
        let config = NatsConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            ..Default::default()
        };
        let mut client = NatsClient::connect_with_config(&cx, config)
            .await
            .expect("connect burst server");
        let mut sub = client.subscribe(&cx, "burst").await.expect("subscribe");
        // The PONG follows every MSG, so this is an exact dispatch witness.
        client
            .ping(&cx)
            .await
            .expect("all burst messages dispatched");
        let dropped = (BURST - DEFAULT_SUBSCRIPTION_CAPACITY) as u64;
        assert_eq!(sub.dropped_messages(), dropped);
        assert!(matches!(
            sub.next_event(&cx).await.expect("loss event"),
            Some(SubscriptionEvent::Lagged { dropped: count }) if count == dropped
        ));
        for index in 0..DEFAULT_SUBSCRIPTION_CAPACITY {
            let Some(SubscriptionEvent::Message(message)) = sub.try_next_event() else {
                panic!("buffered message {index} was hidden or a loss was reported twice");
            };
            assert_eq!(message.payload, format!("{index:04}").as_bytes());
        }
        assert!(sub.try_next_event().is_none());
        assert_eq!(sub.dropped_messages(), dropped);
    });
    server.join().expect("join burst server");
}

#[test]
fn nats_queue_subscription_capacity_preserves_a_full_wire_burst() {
    let (addr, server) = spawn_burst_server(Some("workers"));
    let runtime = crate::runtime::RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("build native subscription runtime");
    runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("native subscription context");
        let config = NatsConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            ..Default::default()
        };
        let mut client = NatsClient::connect_with_config(&cx, config)
            .await
            .expect("connect burst server");
        assert!(matches!(&client.mode, NatsClientMode::Supervised(_)));
        let mut sub = client
            .queue_subscribe_with_capacity(&cx, "burst", "workers", BURST)
            .await
            .expect("queue subscription");
        client
            .ping(&cx)
            .await
            .expect("all burst messages dispatched");
        for index in 0..BURST {
            let Some(SubscriptionEvent::Message(message)) = sub.try_next_event() else {
                panic!("queue subscription lost message {index}");
            };
            assert_eq!(message.payload, format!("{index:04}").as_bytes());
        }
        assert!(sub.try_next_event().is_none());
        assert_eq!(sub.dropped_messages(), 0);
        client.close(&cx).await.expect("close supervised client");
    }));
    server.join().expect("join burst server");
}

#[test]
fn nats_native_drain_fences_publishes_and_preserves_inflight_subscription_queues() {
    for worker_threads in [1, 2] {
        for supervised in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind drain peer");
            let addr = listener.local_addr().expect("drain peer address");
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept drain client");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("bound drain peer reads");
                stream
                    .write_all(b"INFO {\"server_id\":\"drain\",\"max_payload\":1048576}\r\n")
                    .expect("write drain INFO");
                let mut reader = BufReader::new(stream);
                assert!(read_protocol_line(&mut reader).starts_with("CONNECT "));
                let plain = trim_protocol_line(read_protocol_line(&mut reader));
                let plain: Vec<_> = plain.split_whitespace().collect();
                assert_eq!(&plain[..2], &["SUB", "drain.events"]);
                let plain_sid = plain[2].to_string();
                let queue = trim_protocol_line(read_protocol_line(&mut reader));
                let queue: Vec<_> = queue.split_whitespace().collect();
                assert_eq!(&queue[..3], &["SUB", "drain.jobs", "workers"]);
                let queue_sid = queue[3].to_string();
                assert_eq!(
                    trim_protocol_line(read_protocol_line(&mut reader)),
                    "PUB drain.sent 4"
                );
                assert_eq!(trim_protocol_line(read_protocol_line(&mut reader)), "sent");
                if !supervised {
                    assert_eq!(trim_protocol_line(read_protocol_line(&mut reader)), "PING");
                    reader
                        .get_mut()
                        .write_all(b"PONG\r\n")
                        .expect("acknowledge the earlier keepalive only");
                }
                assert_eq!(
                    trim_protocol_line(read_protocol_line(&mut reader)),
                    format!("UNSUB {plain_sid}")
                );
                assert_eq!(
                    trim_protocol_line(read_protocol_line(&mut reader)),
                    format!("UNSUB {queue_sid}")
                );
                assert_eq!(trim_protocol_line(read_protocol_line(&mut reader)), "PING");

                // These deliveries were already in flight when the server
                // accepted UNSUB. Both local senders must survive until the
                // matching PONG, including ordinary overflow accounting.
                let messages = format!(
                    "MSG drain.events {plain_sid} 3\r\none\r\n\
                     MSG drain.events {plain_sid} 3\r\ntwo\r\n\
                     MSG drain.jobs {queue_sid} 1\r\na\r\n\
                     MSG drain.jobs {queue_sid} 1\r\nb\r\nPING\r\n"
                );
                reader
                    .get_mut()
                    .write_all(messages.as_bytes())
                    .expect("send deliveries before drain barrier");
                assert_eq!(trim_protocol_line(read_protocol_line(&mut reader)), "PONG");
                reader
                    .get_mut()
                    .write_all(b"PONG\r\n")
                    .expect("acknowledge drain barrier");
                assert_eq!(reader.read(&mut [0]).expect("observe drained close"), 0);
            });

            let runtime = crate::runtime::RuntimeBuilder::new()
                .worker_threads(worker_threads)
                .build()
                .expect("build native drain runtime");
            runtime.block_on(runtime.handle().spawn(async move {
                let cx = if supervised {
                    Cx::current().expect("supervised drain owner")
                } else {
                    Cx::for_testing()
                };
                let mut client = NatsClient::connect_with_keepalive(
                    &cx,
                    NatsConfig {
                        host: addr.ip().to_string(),
                        port: addr.port(),
                        ..Default::default()
                    },
                    NatsKeepalive::disabled(),
                )
                .await
                .expect("connect drain peer");
                assert_eq!(
                    matches!(&client.mode, NatsClientMode::Supervised(_)),
                    supervised
                );
                let state = Arc::clone(&client.state);
                let mut plain = client
                    .subscribe_with_capacity(&cx, "drain.events", 2)
                    .await
                    .expect("subscribe to drain events");
                let mut queue = client
                    .queue_subscribe_with_capacity(&cx, "drain.jobs", "workers", 1)
                    .await
                    .expect("subscribe to drain queue");
                client
                    .publish(&cx, "drain.sent", b"sent")
                    .await
                    .expect("publish before drain");
                if let NatsClientMode::Direct(connection) = &mut client.mode {
                    connection
                        .send_keepalive_ping(&cx)
                        .await
                        .expect("leave an earlier PONG outstanding before drain");
                }
                client
                    .drain(&cx, Duration::from_secs(2))
                    .await
                    .expect("complete drain barrier and supervisor retirement");
                assert!(state.closed.load(Ordering::Acquire));
                assert!(!state.connected.load(Ordering::Acquire));
                assert!(state.subscriptions.lock().is_empty());
                for payload in [b"one", b"two"] {
                    assert_eq!(
                        plain
                            .next(&cx)
                            .await
                            .expect("receive drained event")
                            .expect("event retained until consumption")
                            .payload,
                        payload
                    );
                }
                assert!(plain.next(&cx).await.expect("plain drain complete").is_none());
                assert!(matches!(
                    queue.next_event(&cx).await.expect("retained overflow report"),
                    Some(SubscriptionEvent::Lagged { dropped: 1 })
                ));
                let Some(SubscriptionEvent::Message(message)) =
                    queue.next_event(&cx).await.expect("retained queue message")
                else {
                    panic!("drain discarded an accepted queue message");
                };
                assert_eq!(message.payload, b"a");
                assert!(queue.next_event(&cx).await.expect("queue drain complete").is_none());
            }));
            server.join().expect("join drain peer");
        }
    }
}

#[test]
fn nats_native_unpolled_or_zero_timeout_drain_closes_without_sending_commands() {
    for supervised in [false, true] {
        for unpolled in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind preflight drain peer");
            let addr = listener.local_addr().expect("preflight drain peer address");
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept preflight drain client");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("bound preflight drain peer reads");
                stream
                    .write_all(
                        b"INFO {\"server_id\":\"drain-preflight\",\"max_payload\":1048576}\r\n",
                    )
                    .expect("write preflight drain INFO");
                let mut reader = BufReader::new(stream);
                assert!(read_protocol_line(&mut reader).starts_with("CONNECT "));
                assert!(read_protocol_line(&mut reader).starts_with("SUB drain.events "));
                assert_eq!(
                    reader.read(&mut [0]).expect("observe preflight close"),
                    0,
                    "unpolled and zero-timeout drains must send no UNSUB or PING"
                );
            });
            let runtime = crate::runtime::RuntimeBuilder::new()
                .worker_threads(1)
                .build()
                .expect("build preflight drain runtime");
            runtime.block_on(runtime.handle().spawn(async move {
                let cx = if supervised {
                    Cx::current().expect("supervised preflight owner")
                } else {
                    Cx::for_testing()
                };
                let mut client = NatsClient::connect_with_keepalive(
                    &cx,
                    NatsConfig {
                        host: addr.ip().to_string(),
                        port: addr.port(),
                        ..Default::default()
                    },
                    NatsKeepalive::disabled(),
                )
                .await
                .expect("connect preflight drain peer");
                let state = Arc::clone(&client.state);
                let mut subscription = client
                    .subscribe(&cx, "drain.events")
                    .await
                    .expect("subscribe before preflight drain");
                if unpolled {
                    drop(client.drain(&cx, Duration::from_secs(2)));
                } else {
                    assert!(
                        client
                            .drain(&cx, Duration::ZERO)
                            .await
                            .expect_err("zero timeout")
                            .is_timeout()
                    );
                }
                assert!(state.closed.load(Ordering::Acquire));
                assert!(state.subscriptions.lock().is_empty());
                assert!(subscription.next(&cx).await.expect("closed inbox").is_none());
            }));
            server.join().expect("join preflight drain peer");
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum NativeDrainStop {
    Timeout,
    Cancel,
    Drop,
}

fn native_interrupted_drain(
    worker_threads: usize,
    supervised: bool,
    queued: bool,
    stop: NativeDrainStop,
) {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind interrupted drain peer");
    let addr = listener.local_addr().expect("interrupted drain peer address");
    let (ping_tx, ping_rx) = std_mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept interrupted drain client");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("bound interrupted drain peer reads");
        stream
            .write_all(b"INFO {\"server_id\":\"drain-stop\",\"max_payload\":1048576}\r\n")
            .expect("write interrupted drain INFO");
        let mut reader = BufReader::new(stream);
        assert!(read_protocol_line(&mut reader).starts_with("CONNECT "));
        let subscription = trim_protocol_line(read_protocol_line(&mut reader));
        let parts: Vec<_> = subscription.split_whitespace().collect();
        assert_eq!(&parts[..2], &["SUB", "drain.events"]);
        if !queued {
            assert_eq!(
                trim_protocol_line(read_protocol_line(&mut reader)),
                format!("UNSUB {}", parts[2])
            );
        }
        assert_eq!(trim_protocol_line(read_protocol_line(&mut reader)), "PING");
        ping_tx.send(()).expect("report withheld PONG");
        // A queued drain is behind an earlier live PING; a running drain
        // is awaiting its own PONG. Neither gets a server wake to finish it.
        assert_eq!(reader.read(&mut [0]).expect("observe interrupted close"), 0);
        listener
            .set_nonblocking(true)
            .expect("inspect reconnect admission");
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
            "interrupted drain attempted to reconnect"
        );
    });

    let clock = Arc::new(VirtualClock::starting_at(
        crate::time::raw_wall_now() + Duration::from_secs(86_400),
    ));
    let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let owner = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(1, 0),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(timer.clone()),
        None,
    );
    let operation_owner = owner.clone();
    let drop_requested = Arc::new(AtomicU64::new(0));
    let drop_watch = Arc::clone(&drop_requested);
    let (parked_tx, parked_rx) = std_mpsc::channel();
    let (result_tx, result_rx) = std_mpsc::channel();
    let runtime = crate::runtime::RuntimeBuilder::new()
        .worker_threads(worker_threads)
        .build()
        .expect("build interrupted drain runtime");
    let task = runtime.handle().spawn(async move {
        let driver = Cx::current().expect("interrupted drain driver");
        let connect_owner = if supervised {
            driver.clone()
        } else {
            operation_owner.clone()
        };
        let mut client = NatsClient::connect_with_keepalive(
            &connect_owner,
            NatsConfig {
                host: addr.ip().to_string(),
                port: addr.port(),
                auto_reconnect: true,
                reconnect_delay: Duration::from_millis(1),
                ..Default::default()
            },
            NatsKeepalive::disabled(),
        )
        .await
        .expect("connect interrupted drain peer");
        let mut subscription = client
            .subscribe(&connect_owner, "drain.events")
            .await
            .expect("subscribe before interrupted drain");
        let state = Arc::clone(&client.state);
        let _prior_response = if queued {
            let NatsClientMode::Supervised(supervisor) = &client.mode else {
                panic!("queued drain needs a real supervisor");
            };
            let (reply, response) = oneshot::channel();
            assert!(
                supervisor
                    .commands
                    .try_send(NatsSupervisorCommand::Ping { cx: driver, reply })
                    .is_ok()
            );
            Some(response)
        } else {
            None
        };

        let mut drain = Some(Box::pin(
            client.drain(&operation_owner, Duration::from_millis(100)),
        ));
        let mut parked_tx = Some(parked_tx);
        let result = std::future::poll_fn(|task_cx| {
            if drop_watch.load(Ordering::Acquire) != 0 {
                drop(drain.take());
                return Poll::Ready(None);
            }
            let result = drain
                .as_mut()
                .expect("owned drain future")
                .as_mut()
                .poll(task_cx);
            if result.is_pending()
                && let Some(parked_tx) = parked_tx.take()
            {
                let _ = parked_tx.send(task_cx.waker().clone());
            }
            result.map(Some)
        })
        .await;
        drop(drain);
        assert!(
            subscription
                .next(&Cx::for_testing())
                .await
                .expect("receive after interrupted drain")
                .is_none()
        );
        let _ = result_tx.send((result, state));
    });

    let parked = parked_rx.recv_timeout(Duration::from_secs(3));
    let peer_waiting = ping_rx.recv_timeout(Duration::from_secs(3));
    let timer_armed = timer.pending_count() > 0;
    if let (Ok(waker), Ok(())) = (&parked, &peer_waiting) {
        match stop {
            NativeDrainStop::Timeout => {
                clock.advance(100_000_000);
                let _ = timer.process_timers();
            }
            NativeDrainStop::Cancel => {
                owner.cancel_with(crate::types::CancelKind::User, Some("stop drain owner"));
            }
            NativeDrainStop::Drop => {
                drop_requested.store(1, Ordering::Release);
                waker.wake_by_ref();
            }
        }
    } else {
        owner.cancel_with(
            crate::types::CancelKind::User,
            Some("clean up failed drain witness"),
        );
    }
    let observed = result_rx.recv_timeout(Duration::from_secs(3));
    if observed.is_err() {
        owner.cancel_with(crate::types::CancelKind::User, Some("clean up stuck drain"));
    }
    let peer_closed = server.join();
    drop(task);
    let retired = runtime.shutdown_timeout(Duration::from_secs(3));

    assert!(parked.is_ok(), "drain did not park: {parked:?}");
    assert!(
        peer_waiting.is_ok(),
        "peer did not withhold PONG: {peer_waiting:?}"
    );
    assert!(
        peer_closed.is_ok(),
        "drain did not close its original transport"
    );
    assert!(retired, "interrupted drain supervisor failed to retire");
    assert!(timer_armed, "explicit drain owner's deadline was not armed");
    assert_eq!(
        timer.pending_count(),
        0,
        "drain left an owner timer registered"
    );
    assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    let (result, state) = observed.expect("bounded drain result");
    assert!(state.closed.load(Ordering::Acquire));
    assert!(!state.connected.load(Ordering::Acquire));
    assert!(state.subscriptions.lock().is_empty());
    match (stop, result) {
        (NativeDrainStop::Timeout, Some(Err(error))) if error.is_timeout() => {}
        (NativeDrainStop::Cancel, Some(Err(NatsError::Cancelled)))
        | (NativeDrainStop::Drop, None) => {}
        (_, result) => panic!(
            "NATS_DRAIN_STOP workers={worker_threads} supervised={supervised} \
             queued={queued} source={stop:?} observed={result:?}"
        ),
    }
}

#[test]
fn nats_native_drain_timeout_cancellation_and_drop_close_queued_and_running_operations() {
    for worker_threads in [1, 2] {
        for (supervised, queued) in [(false, false), (true, false), (true, true)] {
            for stop in [
                NativeDrainStop::Timeout,
                NativeDrainStop::Cancel,
                NativeDrainStop::Drop,
            ] {
                native_interrupted_drain(worker_threads, supervised, queued, stop);
            }
        }
    }
}

fn native_supervisor_progress_during_ready_reads(worker_threads: usize, keepalive_tick: bool) {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    const FRAMES: usize = 6_000;
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ready-read peer");
    let addr = listener.local_addr().expect("ready-read peer address");
    let (commands, mut receiver) = mpsc::channel(4);
    let (state_tx, state_rx) = std_mpsc::channel::<Arc<SharedState>>();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept ready-read client");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("bound ready-read peer reads");
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .expect("bound ready-read peer writes");
        stream
            .write_all(b"INFO {\"server_id\":\"ready-read\",\"max_payload\":1048576}\r\n")
            .expect("write ready-read INFO");
        let mut reader = BufReader::new(stream);
        assert!(read_protocol_line(&mut reader).starts_with("CONNECT "));
        let _state = state_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("supervisor state witness");
        let frame = if keepalive_tick {
            b"PONG\r\n".as_slice()
        } else {
            b"+OK\r\n".as_slice()
        };
        reader
            .get_mut()
            .write_all(&frame.repeat(FRAMES))
            .expect("fill client receive queue");

        let mut byte = [0];
        match reader.read(&mut byte) {
            Ok(0) => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            result => panic!("expected client teardown after progress checks: {result:?}"),
        }
    });

    let runtime = crate::runtime::RuntimeBuilder::new()
        .worker_threads(worker_threads)
        .build()
        .expect("build ready-read runtime");
    runtime.block_on(runtime.handle().spawn(async move {
        let clock = Arc::new(VirtualClock::starting_at(crate::time::raw_wall_now()));
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let owner = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(1, 0),
            Budget::INFINITE,
            None,
            None,
            None,
            Some(timer),
            None,
        );
        let config = NatsConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            auto_reconnect: false,
            ..Default::default()
        };
        let mut tls_floor = false;
        let mut connection = NatsConnection::connect_with_policy(
            &owner,
            config,
            NatsConnectPolicy::default(),
            &mut tls_floor,
        )
        .await
        .expect("establish real ready-read transport");
        let state = Arc::clone(&connection.state);
        state_tx.send(Arc::clone(&state)).expect("send state witness");

        // Prove the complete burst is already readable before admitting the
        // supervisor. No sleep or sender scheduling assumption substitutes
        // for this kernel receive-queue witness, and peek consumes no bytes.
        let NatsStream::Plain(stream) = &mut connection.stream else {
            panic!("test requires the real TCP transport");
        };
        let mut readable = vec![0; FRAMES * if keepalive_tick { 6 } else { 5 }];
        let bound = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match stream
                .try_as_std()
                .expect("native TCP stream")
                .peek(&mut readable)
            {
                Ok(size) if size == readable.len() => break,
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("peek ready-read witness: {error}"),
            }
            assert!(
                std::time::Instant::now() < bound,
                "receive queue did not fill"
            );
            crate::runtime::yield_now().await;
        }
        assert_eq!(state.processed_epoch.load(Ordering::Acquire), 0);

        if !keepalive_tick {
            let (reply, mut response) = oneshot::channel();
            assert!(
                commands
                    .try_send(NatsSupervisorCommand::Close {
                        cx: owner.clone(),
                        reply,
                    })
                    .is_ok()
            );
            run_nats_supervisor(&owner, connection, receiver, NatsKeepalive::disabled()).await;
            response
                .recv(&owner)
                .await
                .expect("close command receipt")
                .expect("close ready-read connection");
            // Close stops the real supervisor loop. Its epoch is now frozen,
            // so this witness does not depend on when the test is scheduled.
            assert!(
                state.processed_epoch.load(Ordering::Acquire) < FRAMES as u64,
                "queued close starved behind the complete readable burst"
            );
            assert!(state.closed.load(Ordering::Acquire));
            assert!(!state.connected.load(Ordering::Acquire));
            return;
        }

        let mut keepalive = KeepaliveClock::new(
            &owner,
            NatsKeepalive::new(Duration::from_millis(10), 1),
        )
        .expect("enabled keepalive clock");
        let deadline = keepalive.next_ping;
        let mut ping_timer = Some((deadline, Box::pin(nats_deadline_timer(&owner, deadline))));
        let mut tick_pending = false;
        let mut command_first = true;
        assert!(matches!(
            next_supervisor_event(
                &owner,
                &mut connection,
                &mut receiver,
                &mut ping_timer,
                &mut tick_pending,
                &mut command_first,
            )
            .await,
            Ok(Either::Left(Either::Left(Ok(()))))
        ));
        let mut processed = drain_supervisor_frames(&owner, &mut connection)
            .await
            .expect("dispatch first ready batch");
        state.pings_sent.store(
            state.pongs.load(Ordering::Acquire) + 1,
            Ordering::Release,
        );
        assert_eq!(connection.unanswered_pings(), 1);
        clock.advance(20_000_000);
        assert!(matches!(
            next_supervisor_event(
                &owner,
                &mut connection,
                &mut receiver,
                &mut ping_timer,
                &mut tick_pending,
                &mut command_first,
            )
            .await,
            Ok(Either::Left(Either::Left(Ok(()))))
        ));
        assert!(tick_pending, "due keepalive survives the final ready read");
        processed += drain_supervisor_frames(&owner, &mut connection)
            .await
            .expect("dispatch final ready batch before keepalive");
        assert_eq!(connection.unanswered_pings(), 0);
        let (reply, _response) = oneshot::channel();
        assert!(
            commands
                .try_send(NatsSupervisorCommand::Process {
                    after_epoch: 0,
                    reply,
                })
                .is_ok()
        );
        assert!(matches!(
            next_supervisor_event(
                &owner,
                &mut connection,
                &mut receiver,
                &mut ping_timer,
                &mut tick_pending,
                &mut command_first,
            )
            .await,
            Ok(Either::Right(Ok(NatsSupervisorCommand::Process { .. })))
        ));
        assert!(matches!(
            next_supervisor_event(
                &owner,
                &mut connection,
                &mut receiver,
                &mut ping_timer,
                &mut tick_pending,
                &mut command_first,
            )
            .await,
            Ok(Either::Left(Either::Right(())))
        ));
        assert!(matches!(
            keepalive.tick(&owner, connection.unanswered_pings()),
            KeepaliveTick::Ping(_)
        ));
        assert!(
            processed > 0 && processed < FRAMES as u64,
            "NATS_SUPERVISOR_PROGRESS workers={worker_threads} keepalive={keepalive_tick} \
             kernel_ready_frames={FRAMES} processed_before_control={processed}"
        );
        connection
            .close(&owner)
            .await
            .expect("close ready-read connection");
        assert!(state.closed.load(Ordering::Acquire));
        assert!(!state.connected.load(Ordering::Acquire));
    }));
    server.join().expect("join ready-read peer");
}

#[test]
fn nats_native_supervisor_commands_progress_before_ready_input_is_exhausted() {
    for worker_threads in [1, 2] {
        native_supervisor_progress_during_ready_reads(worker_threads, false);
    }
}

#[test]
fn nats_native_supervisor_keepalive_progresses_before_ready_input_is_exhausted() {
    for worker_threads in [1, 2] {
        native_supervisor_progress_during_ready_reads(worker_threads, true);
    }
}

#[cfg(unix)]
#[test]
fn direct_subscription_receive_finishes_backpressured_pongs_before_returning_data() {
    const PINGS: usize = 8192;
    const FILL_LIMIT: usize = 256 * 1024;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind PONG backpressure peer");
    SockRef::from(&listener)
        .set_recv_buffer_size(4096)
        .expect("bound peer receive window before connect");
    let addr = listener.local_addr().expect("PONG backpressure address");
    let (release_tx, release_rx) = std_mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept PONG backpressure client");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("bound PONG peer reads");
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .expect("bound PONG peer writes");
        stream
            .write_all(b"INFO {\"server_id\":\"pong-pressure\",\"max_payload\":1048576}\r\n")
            .expect("send PONG pressure INFO");
        let mut reader = BufReader::new(stream);
        assert!(read_protocol_line(&mut reader).starts_with("CONNECT "));
        let subscribe = read_protocol_line(&mut reader);
        let parts: Vec<_> = subscribe.split_whitespace().collect();
        assert_eq!(parts.len(), 3, "{subscribe}");
        assert_eq!(parts[0], "SUB");
        assert_eq!(parts[1], "push.pressure");
        let sid = parts[2];
        let mut inbound = format!("MSG push.pressure {sid} 1\r\nx\r\n").into_bytes();
        for _ in 0..PINGS {
            inbound.extend_from_slice(b"PING\r\n");
        }
        reader.get_mut().write_all(&inbound).expect("send data then PINGs");

        // Do not drain any client bytes before two actual Pending polls.
        // Socket pressure is in-memory fixture data, distinct from the
        // following protocol PONGs whose exact bytes are checked.
        let pressure_bytes = release_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("release only after backpressured PONG witness");
        assert!(pressure_bytes <= FILL_LIMIT);
        let mut pressure = vec![0; pressure_bytes];
        reader.read_exact(&mut pressure).expect("drain pressure bytes");
        assert!(pressure.iter().all(|byte| *byte == b'x'));
        let mut pongs = vec![0; PINGS * 6];
        reader.read_exact(&mut pongs).expect("all queued PONGs completed");
        assert!(pongs.chunks_exact(6).all(|pong| pong == b"PONG\r\n"));
        assert_eq!(read_protocol_line(&mut reader), format!("UNSUB {sid}\r\n"));
        let mut byte = [0; 1];
        assert_eq!(reader.read(&mut byte).expect("PONG client close"), 0);
    });

    run_test_with_cx(|cx| async move {
        let mut client = NatsClient::connect_with_config(
            &cx,
            NatsConfig {
                host: addr.ip().to_string(),
                port: addr.port(),
                ..Default::default()
            },
        )
        .await
        .expect("connect direct PONG client");
        let mut subscription = client
            .subscribe_with_capacity(&cx, "push.pressure", 1)
            .await
            .expect("subscribe direct PONG inbox");
        let sid = subscription.sid();
        let dispatch = client
            .state
            .subscriptions
            .lock()
            .get(&sid)
            .expect("registered PONG subscription")
            .sender
            .clone();
        let NatsClientMode::Direct(connection) = &mut client.mode else {
            panic!("fixture must use the direct driver");
        };
        let expected = format!("MSG push.pressure {sid} 1\r\nx\r\n").len() + PINGS * 6;
        while connection.read_buf.available().len() < expected {
            connection.read_more(&cx).await.expect("buffer real peer frames");
        }
        assert_eq!(connection.read_buf.available().len(), expected);
        let NatsStream::Plain(socket) = &connection.stream else {
            panic!("fixture must use a plain TCP stream");
        };
        SockRef::from(socket)
            .set_send_buffer_size(4096)
            .expect("bound PONG sender buffer");
        let pressure = [b'x'; 4096];
        let mut written = 0usize;
        let mut blocked = false;
        while written < FILL_LIMIT {
            match socket.try_write(&pressure[..pressure.len().min(FILL_LIMIT - written)]) {
                Ok(0) => panic!("pressure write unexpectedly closed"),
                Ok(count) => written += count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    blocked = true;
                    break;
                }
                Err(error) => panic!("pressure write failed: {error}"),
            }
        }
        assert!(blocked, "socket must actually reach WouldBlock within the bound");

        let mut receive = Box::pin(client.next_subscription_event(&cx, &mut subscription));
        {
            let mut task_cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(receive.as_mut().poll(&mut task_cx).is_pending());
            assert_eq!(dispatch.debug_counts().0, 1, "data is already dispatched");
            // The previous receive/process race returned this queued data on
            // its second poll and abandoned a partially written PONG.
            assert!(
                receive.as_mut().poll(&mut task_cx).is_pending(),
                "data must wait for the in-progress protocol write"
            );
            assert_eq!(dispatch.debug_counts().0, 1, "data remains unconsumed");
        }
        release_tx.send(written).expect("let peer drain the real socket");
        let event = receive.await.expect("finish PONGs before delivering data");
        let Some(SubscriptionEvent::Message(message)) = event else {
            panic!("expected the buffered data event");
        };
        assert_eq!(message.payload, b"x");
        let NatsClientMode::Direct(connection) = &client.mode else {
            unreachable!("direct client cannot change mode");
        };
        assert!(connection.connected, "PONG completion leaves transport reusable");
        client.unsubscribe(&cx, sid).await.expect("unsubscribe after PONGs");
        drop(dispatch);
        assert!(
            client
                .next_subscription_event(&cx, &mut subscription)
                .await
                .expect("closed inbox")
                .is_none(),
            "a closed and drained direct inbox must not wait for more socket bytes"
        );
        client.close(&cx).await.expect("close PONG client");
    });
    server.join().expect("PONG pressure peer joined");
}

/// The other side of a kept connection: an `UNSUB` whose write has begun and cannot end closes it,
/// because the next command would be read as the rest of that frame. The caller is alive here. Its
/// request has timed out, and the socket takes nothing more.
#[cfg(unix)]
#[test]
fn a_timed_out_request_with_a_stuck_unsub_closes_its_connection() {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    const FILL_LIMIT: usize = 4 * 1024 * 1024;
    /// The socket counts as full when it has refused this often in a row, 2 ms apart.
    const REFUSALS: u32 = 25;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the peer");
    SockRef::from(&listener)
        .set_recv_buffer_size(4096)
        .expect("bound the peer's receive window before the connect");
    let addr = listener.local_addr().expect("address of the peer");
    let (requested_tx, requested_rx) = std_mpsc::channel();
    let (release_tx, release_rx) = std_mpsc::channel::<usize>();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept the client");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("bound the peer's reads");
        stream
            .write_all(b"INFO {\"server_id\":\"stuck\",\"max_payload\":1048576}\r\n")
            .expect("send INFO");
        let mut reader = BufReader::new(stream);
        assert!(read_protocol_line(&mut reader).starts_with("CONNECT "));
        assert!(read_protocol_line(&mut reader).starts_with("SUB "));
        assert!(read_protocol_line(&mut reader).starts_with("PUB svc.silent "));
        assert_eq!(read_protocol_line(&mut reader), "ping\r\n");
        requested_tx.send(()).expect("report the request");
        // Nothing is read until the client has given its connection up.
        let filled = release_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("wait for the client");
        let mut rest = Vec::new();
        reader
            .read_to_end(&mut rest)
            .expect("read up to the end of the connection");
        assert_eq!(rest.len(), filled, "no byte of a later command");
        assert!(rest.iter().all(|byte| *byte == b'x'));
    });

    run_test_with_cx(|cx| async move {
        let mut client = NatsClient::connect_with_config(
            &cx,
            NatsConfig {
                host: addr.ip().to_string(),
                port: addr.port(),
                request_timeout: Duration::from_millis(100),
                ..Default::default()
            },
        )
        .await
        .expect("connect the direct client");
        let NatsClientMode::Direct(connection) = &client.mode else {
            panic!("the client must have no supervisor");
        };
        let NatsStream::Plain(socket) = &connection.stream else {
            panic!("the client must use a plain TCP stream");
        };
        // A second handle of the same socket fills it while the request holds the client.
        let mut same_socket = SockRef::from(socket).try_clone().expect("clone the socket");
        same_socket
            .set_send_buffer_size(4096)
            .expect("bound the client's send buffer");

        let clock = Arc::new(VirtualClock::starting_at(Time::ZERO));
        let timer = TimerDriverHandle::with_virtual_clock(clock.clone());
        let caller = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(1, 0),
            Budget::new(),
            None,
            None,
            None,
            Some(timer.clone()),
            None,
        );
        let mut request = Box::pin(client.request(&caller, "svc.silent", b"ping"));
        std::future::poll_fn(|task_cx| {
            assert!(request.as_mut().poll(task_cx).is_pending());
            if requested_rx.try_recv().is_ok() {
                return Poll::Ready(());
            }
            task_cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await;

        let pressure = [b'x'; 4096];
        let (mut filled, mut refusals) = (0_usize, 0);
        while refusals < REFUSALS {
            match same_socket.write(&pressure) {
                Ok(count) => {
                    filled += count;
                    refusals = 0;
                    assert!(filled < FILL_LIMIT, "the socket never fills up");
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    refusals += 1;
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("filling the socket failed: {error}"),
            }
        }

        clock.advance(100_000_000);
        assert!(timer.process_timers() > 0, "the request has a deadline");
        let error = request.await.expect_err("nobody has answered");
        assert!(error.is_timeout(), "{error:?}");
        assert!(!caller.is_cancel_requested());
        let next = client.request(&cx, "svc.next", b"ping").await;
        assert!(matches!(next, Err(NatsError::NotConnected)), "{next:?}");
        release_tx.send(filled).expect("let the peer read");
    });
    server.join().expect("the peer has seen the end");
}

fn subscription_event_fixture(capacity: usize) -> (NatsConnection, Subscription) {
    let state = Arc::new(SharedState::new());
    let loss = Arc::new(SubscriptionLoss::default());
    let (sender, rx) = mpsc::channel(capacity);
    state.subscriptions.lock().insert(
        1,
        SubscriptionState {
            subject: "events".to_string(),
            queue_group: None,
            sender,
            loss: Arc::clone(&loss),
        },
    );
    let connection = NatsConnection {
        config: NatsConfig::default(),
        connect_policy: NatsConnectPolicy::default(),
        server_pool: None,
        stream: NatsStream::Closed,
        read_buf: NatsReadBuffer::new(),
        state: Arc::clone(&state),
        next_sid: AtomicU64::new(2),
        connected: true,
        tls_required_on_connect: false,
    };
    let subscription = Subscription {
        sid: 1,
        subject: "events".to_string(),
        rx,
        state,
        loss,
        reported_dropped_messages: 0,
    };
    (connection, subscription)
}

fn subscription_event_message(value: u8) -> Message {
    Message {
        subject: "events".to_string(),
        sid: 1,
        reply_to: None,
        headers: None,
        payload: vec![value],
    }
}

fn driverless_nats_owner_and_foreign_driver() -> (Cx, Cx, crate::time::TimerDriverHandle) {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    let owner = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(1, 0),
        Budget::new().with_deadline(crate::time::raw_wall_now() + Duration::from_secs(3_600)),
        None,
        None,
        None,
        None,
        None,
    );
    let clock = Arc::new(VirtualClock::starting_at(
        crate::time::raw_wall_now() + Duration::from_secs(86_400),
    ));
    let timer = TimerDriverHandle::with_virtual_clock(clock);
    let driver = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(2, 0),
        Budget::new(),
        None,
        None,
        None,
        Some(timer.clone()),
        None,
    );
    (owner, driver, timer)
}

#[test]
fn nats_public_subscription_waits_keep_driverless_owner_clock_and_driver_cancellation() {
    async fn receive(
        sub: &mut Subscription,
        cx: &Cx,
        events: bool,
    ) -> Result<Option<Message>, NatsError> {
        if events {
            match sub.next_event(cx).await? {
                Some(SubscriptionEvent::Message(message)) => Ok(Some(message)),
                Some(SubscriptionEvent::Lagged { .. }) => panic!("unexpected subscription loss"),
                None => Ok(None),
            }
        } else {
            sub.next(cx).await
        }
    }

    struct CountWakes(AtomicU64);
    impl std::task::Wake for CountWakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    for events in [false, true] {
        let (owner, driver, foreign_timer) = driverless_nats_owner_and_foreign_driver();
        let _current = Cx::set_current(Some(driver.clone()));
        let (connection, mut sub) = subscription_event_fixture(1);
        let wakes = Arc::new(CountWakes(AtomicU64::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut task_cx = std::task::Context::from_waker(&waker);
        let mut waiting = Box::pin(receive(&mut sub, &owner, events));
        assert!(waiting.as_mut().poll(&mut task_cx).is_pending());
        assert!(!owner.is_cancel_requested());
        assert_eq!(foreign_timer.pending_count(), 0);
        assert_eq!(Cx::current().unwrap().task_id(), driver.task_id());

        connection.dispatch_message(subscription_event_message(7));
        assert!(wakes.0.load(Ordering::SeqCst) > 0);
        let Poll::Ready(Ok(Some(message))) = waiting.as_mut().poll(&mut task_cx) else {
            panic!("public subscription receive must deliver under a foreign clock");
        };
        assert_eq!(message.payload, vec![7]);
        drop(waiting);

        let mut waiting = Box::pin(receive(&mut sub, &owner, events));
        assert!(waiting.as_mut().poll(&mut task_cx).is_pending());
        let before = wakes.0.load(Ordering::SeqCst);
        driver.cancel_with(
            crate::types::CancelKind::Shutdown,
            Some("stop NATS subscription poller"),
        );
        assert!(wakes.0.load(Ordering::SeqCst) > before);
        assert!(matches!(
            waiting.as_mut().poll(&mut task_cx),
            Poll::Ready(Err(NatsError::Cancelled))
        ));
        drop(waiting);
        assert!(!owner.is_cancel_requested());
        assert_eq!(Cx::current().unwrap().task_id(), driver.task_id());
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        assert!(driver.inner.read().cancel_waker_registrations.is_empty());
        connection.dispatch_message(subscription_event_message(8));
        assert_eq!(
            sub.try_next()
                .expect("message after cancelled wait")
                .payload,
            vec![8]
        );
    }
}

#[test]
fn nats_public_supervised_ping_preserves_driverless_channel_clock_and_committed_reply() {
    for committed_reply in [false, true] {
        let (owner, driver, foreign_timer) = driverless_nats_owner_and_foreign_driver();
        let _current = Cx::set_current(Some(driver.clone()));
        let (commands, mut queued) = mpsc::channel(1);
        let (prior_reply, _prior_response) = oneshot::channel();
        assert!(
            commands
                .try_send(NatsSupervisorCommand::Ping {
                    cx: owner.clone(),
                    reply: prior_reply,
                })
                .is_ok()
        );
        let mut client = NatsClient {
            config: NatsConfig::default(),
            state: Arc::new(SharedState::new()),
            mode: NatsClientMode::Supervised(NatsSupervisor {
                commands,
                task: None,
            }),
        };
        let mut ping = Box::pin(client.ping(&owner));
        let mut task_cx = std::task::Context::from_waker(Waker::noop());
        // First park on real command-channel capacity, then on the real
        // oneshot response. Either unguarded checkpoint used to cancel
        // this owner against the foreign clock's much later epoch.
        assert!(ping.as_mut().poll(&mut task_cx).is_pending());
        assert!(!owner.is_cancel_requested());
        drop(queued.try_recv().expect("release prior command capacity"));
        assert!(ping.as_mut().poll(&mut task_cx).is_pending());
        let NatsSupervisorCommand::Ping { cx, reply } =
            queued.try_recv().expect("supervisor receives current ping")
        else {
            panic!("unexpected supervisor command");
        };
        assert_eq!(cx.task_id(), owner.task_id());
        assert_eq!(foreign_timer.pending_count(), 0);

        if committed_reply {
            reply
                .send_blocking(Ok(()))
                .expect("commit successful ping reply");
            owner.cancel_with(
                crate::types::CancelKind::User,
                Some("cancel after reply commit"),
            );
            assert!(matches!(
                ping.as_mut().poll(&mut task_cx),
                Poll::Ready(Ok(()))
            ));
        } else {
            driver.cancel_with(
                crate::types::CancelKind::Shutdown,
                Some("stop NATS command poller"),
            );
            assert!(matches!(
                ping.as_mut().poll(&mut task_cx),
                Poll::Ready(Err(NatsError::Cancelled))
            ));
            assert!(reply.is_closed());
            assert!(!owner.is_cancel_requested());
        }
        drop(ping);
        assert_eq!(Cx::current().unwrap().task_id(), driver.task_id());
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        assert!(driver.inner.read().cancel_waker_registrations.is_empty());
    }
}

#[test]
fn nats_request_deadline_covers_supervisor_admission_on_the_owner_clock() {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    for headers in [false, true] {
        let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(100)));
        let timer = TimerDriverHandle::with_virtual_clock(clock.clone());
        let foreign_clock = Arc::new(VirtualClock::starting_at(Time::from_secs(10_000)));
        let foreign_timer = TimerDriverHandle::with_virtual_clock(foreign_clock.clone());
        let make_cx = |task, driver| {
            Cx::new_with_drivers(
                RegionId::new_for_test(0, 1),
                TaskId::new_for_test(task, 0),
                Budget::new(),
                None,
                None,
                None,
                Some(driver),
                None,
            )
        };
        let owner = make_cx(1, timer.clone());
        let driver = make_cx(2, foreign_timer.clone());
        let _current = Cx::set_current(Some(driver.clone()));
        let (commands, mut queued) = mpsc::channel(1);
        let (prior_reply, _prior_response) = oneshot::channel();
        assert!(
            commands
                .try_send(NatsSupervisorCommand::Ping {
                    cx: owner.clone(),
                    reply: prior_reply,
                })
                .is_ok()
        );
        let mut client = NatsClient {
            config: NatsConfig {
                request_timeout: Duration::from_millis(100),
                ..NatsConfig::default()
            },
            state: Arc::new(SharedState::new()),
            mode: NatsClientMode::Supervised(NatsSupervisor {
                commands,
                task: None,
            }),
        };
        let mut request = Box::pin(async {
            if headers {
                client
                    .request_with_headers(&owner, "service.echo", &[], b"body")
                    .await
            } else {
                client.request(&owner, "service.echo", b"body").await
            }
        });
        let mut task_cx = std::task::Context::from_waker(Waker::noop());
        assert!(request.as_mut().poll(&mut task_cx).is_pending());
        assert_eq!(timer.pending_count(), 1);
        assert_eq!(foreign_timer.pending_count(), 0);
        foreign_clock.advance(1_000_000_000);
        let _ = foreign_timer.process_timers();
        assert!(request.as_mut().poll(&mut task_cx).is_pending());

        clock.advance(100_000_000);
        let _ = timer.process_timers();
        let Poll::Ready(Err(NatsError::Io(error))) = request.as_mut().poll(&mut task_cx) else {
            panic!("a full supervisor queue must consume the request deadline");
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), REQUEST_TIMEOUT_MESSAGE);
        drop(request);
        assert!(matches!(
            queued.try_recv(),
            Ok(NatsSupervisorCommand::Ping { .. })
        ));
        assert!(matches!(queued.try_recv(), Err(mpsc::RecvError::Empty)));
        assert!(!owner.is_cancel_requested());
        assert!(!driver.is_cancel_requested());
        assert_eq!(timer.pending_count(), 0);
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        assert!(driver.inner.read().cancel_waker_registrations.is_empty());
    }
}

#[test]
fn nats_request_deadline_survives_queueing_and_preserves_committed_replies() {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    for headers in [false, true] {
        for commit_reply in [false, true] {
            let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(100)));
            let timer = TimerDriverHandle::with_virtual_clock(clock.clone());
            let owner = Cx::new_with_drivers(
                RegionId::new_for_test(0, 1),
                TaskId::new_for_test(1, 0),
                Budget::new(),
                None,
                None,
                None,
                Some(timer.clone()),
                None,
            );
            let _current = Cx::set_current(Some(owner.clone()));
            let (commands, mut queued) = mpsc::channel(1);
            let (prior_reply, _prior_response) = oneshot::channel();
            assert!(
                commands
                    .try_send(NatsSupervisorCommand::Ping {
                        cx: owner.clone(),
                        reply: prior_reply,
                    })
                    .is_ok()
            );
            let mut client = NatsClient {
                config: NatsConfig {
                    request_timeout: Duration::from_millis(100),
                    ..NatsConfig::default()
                },
                state: Arc::new(SharedState::new()),
                mode: NatsClientMode::Supervised(NatsSupervisor {
                    commands,
                    task: None,
                }),
            };
            let mut request = Box::pin(async {
                if headers {
                    client
                        .request_with_headers(&owner, "service.echo", &[], b"body")
                        .await
                } else {
                    client.request(&owner, "service.echo", b"body").await
                }
            });
            let mut task_cx = std::task::Context::from_waker(Waker::noop());
            assert!(request.as_mut().poll(&mut task_cx).is_pending());
            clock.advance(75_000_000);
            drop(queued.try_recv().expect("release prior command capacity"));
            assert!(request.as_mut().poll(&mut task_cx).is_pending());
            let command = queued
                .try_recv()
                .expect("request admitted after queue wait");
            let (deadline, reply) = match command {
                NatsSupervisorCommand::Request {
                    deadline, reply, ..
                }
                | NatsSupervisorCommand::RequestWithHeaders {
                    deadline, reply, ..
                } => (deadline, reply),
                _ => panic!("unexpected supervisor command"),
            };
            assert_eq!(
                deadline.at,
                Time::from_secs(100) + Duration::from_millis(100)
            );
            assert_eq!(timer.pending_count(), 1);

            clock.advance(25_000_001);
            let _ = timer.process_timers();
            if commit_reply {
                reply
                    .send_blocking(Ok(subscription_event_message(42)))
                    .expect("commit request reply before caller resumes");
                owner.cancel_with(crate::types::CancelKind::User, Some("after reply commit"));
                let Poll::Ready(Ok(message)) = request.as_mut().poll(&mut task_cx) else {
                    panic!("a committed reply must survive deadline and cancellation");
                };
                assert_eq!(message.payload, vec![42]);
            } else {
                let Poll::Ready(Err(NatsError::Io(error))) = request.as_mut().poll(&mut task_cx)
                else {
                    panic!("reply wait must use the original request deadline");
                };
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                assert_eq!(error.to_string(), REQUEST_TIMEOUT_MESSAGE);
                assert!(reply.is_closed());
                assert!(
                    !deadline.try_start(),
                    "expired commands cannot begin wire I/O"
                );
                assert!(!owner.is_cancel_requested());
            }
            drop(request);
            assert_eq!(timer.pending_count(), 0);
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        }
    }
}

#[test]
fn nats_cancelled_request_cleanup_defers_only_an_unmodified_supervised_transport() {
    for supervised in [false, true] {
        for connected in [false, true] {
            let (mut connection, subscription) = subscription_event_fixture(1);
            let state = Arc::clone(&connection.state);
            state.supervised.store(supervised, Ordering::Release);
            state.connected.store(connected, Ordering::Release);
            connection.connected = connected;
            let owner: Cx = Cx::for_testing();
            owner.cancel_with(
                crate::types::CancelKind::User,
                Some("request owner stopped"),
            );

            // Drive cleanup directly so receiver abandonment cannot drop
            // the operation first. This forces the scheduler ordering that
            // previously closed a healthy socket before any UNSUB write.
            let sid = subscription.sid();
            let deadline = timeout_now(&owner) + Duration::from_secs(60);
            {
                let mut cleanup =
                    std::pin::pin!(connection.cleanup_request_subscription(&owner, sid, deadline));
                let mut task_cx = std::task::Context::from_waker(Waker::noop());
                assert!(matches!(
                    cleanup.as_mut().poll(&mut task_cx),
                    Poll::Ready(())
                ));
            }
            assert!(state.subscriptions.lock().is_empty());
            // Both direct and supervised transports keep a healthy connection
            // open and queue the untouched SID when entry-checkpoint
            // cancellation refuses UNSUB before any wire byte is written; an
            // already-disconnected transport stays closed and queues nothing.
            let can_defer = connected;
            assert_eq!(connection.connected, can_defer);
            assert_eq!(state.connected.load(Ordering::Acquire), can_defer);
            let expected_sids = if can_defer { vec![sid] } else { Vec::new() };
            assert_eq!(
                state.dropped_sids.lock().as_slice(),
                expected_sids.as_slice(),
                "untouched entry-checkpoint refusal must queue UNSUB iff connected"
            );
            drop(subscription);
            assert_eq!(
                state.dropped_sids.lock().len(),
                usize::from(can_defer),
                "dropping the request must not duplicate the queued UNSUB"
            );
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        }
    }
}

#[test]
fn nats_running_request_preserves_parsed_reply_when_cleanup_reaches_deadline() {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    struct CountWakes(AtomicU64);
    impl std::task::Wake for CountWakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    for with_headers in [false, true] {
        for no_responders in [false, true] {
            let clock = Arc::new(VirtualClock::starting_at(Time::ZERO));
            let timer = TimerDriverHandle::with_virtual_clock(clock.clone());
            let owner = Cx::new_with_drivers(
                RegionId::new_for_test(0, 1),
                TaskId::new_for_test(1, 0),
                Budget::new(),
                None,
                None,
                None,
                Some(timer.clone()),
                None,
            );
            let driver = Cx::for_testing();
            let _current = Cx::set_current(Some(driver.clone()));
            let (mut connection, subscription) = subscription_event_fixture(1);
            let state = Arc::clone(&connection.state);
            state.supervised.store(true, Ordering::Release);
            state.connected.store(true, Ordering::Release);
            let (commands, mut queued) = mpsc::channel(1);
            let mut client = NatsClient {
                config: NatsConfig {
                    request_timeout: Duration::from_millis(100),
                    ..NatsConfig::default()
                },
                state: Arc::clone(&state),
                mode: NatsClientMode::Supervised(NatsSupervisor {
                    commands,
                    task: None,
                }),
            };
            let mut call = Box::pin(async {
                if with_headers {
                    client
                        .request_with_headers(&owner, "service.reply", &[], b"ping")
                        .await
                } else {
                    client.request(&owner, "service.reply", b"ping").await
                }
            });
            let mut caller_cx = std::task::Context::from_waker(Waker::noop());
            assert!(call.as_mut().poll(&mut caller_cx).is_pending());
            let (command_cx, deadline, reply) = match queued.try_recv().expect("admitted request") {
                NatsSupervisorCommand::Request {
                    cx,
                    deadline,
                    reply,
                    ..
                } if !with_headers => (cx, deadline, reply),
                NatsSupervisorCommand::RequestWithHeaders {
                    cx,
                    deadline,
                    reply,
                    ..
                } if with_headers => (cx, deadline, reply),
                _ => panic!("unexpected supervisor command"),
            };
            assert_eq!(command_cx.task_id(), owner.task_id());
            assert_eq!(deadline.at, Time::ZERO + Duration::from_millis(100));
            assert!(deadline.try_start());
            assert!(deadline.is_running());

            if no_responders {
                let headers = b"NATS/1.0 503\r\n\r\n";
                let frame = format!("HMSG events 1 {} {}\r\n", headers.len(), headers.len());
                connection
                    .read_buf
                    .extend(frame.as_bytes())
                    .expect("buffer HMSG");
                connection.read_buf.extend(headers).expect("buffer status");
                connection
                    .read_buf
                    .extend(b"\r\n")
                    .expect("buffer terminator");
            } else {
                connection
                    .read_buf
                    .extend(b"MSG events 1 9\r\ncompleted\r\n")
                    .expect("buffer reply");
            }
            let NatsMessage::Msg(parsed_reply) = connection
                .try_parse_message()
                .expect("parse reply")
                .expect("complete reply")
            else {
                panic!("expected parsed request reply");
            };
            let sid = subscription.sid();
            // Model an UNSUB cleanup write parked until its original wire
            // deadline. The reply is already parsed; only its delivery is
            // held. After the barrier, use the real finalizer on the existing
            // Closed transport fixture, whose cleanup fails immediately.
            let mut complete = Box::pin(complete_supervisor_command(reply, async {
                let mut cleanup_deadline =
                    std::pin::pin!(nats_deadline_timer(&command_cx, deadline.at));
                std::future::poll_fn(|task_cx| cleanup_deadline.as_mut().poll_deadline(task_cx))
                    .await;
                connection
                    .finalize_request_reply(&command_cx, sid, parsed_reply, deadline.at)
                    .await
            }));
            let cleanup_wakes = Arc::new(CountWakes(AtomicU64::new(0)));
            let cleanup_waker = Waker::from(Arc::clone(&cleanup_wakes));
            let mut supervisor_cx = std::task::Context::from_waker(&cleanup_waker);
            assert!(complete.as_mut().poll(&mut supervisor_cx).is_pending());
            assert!(
                timer.pending_count() > 0,
                "wire cleanup deadline must be armed"
            );
            let wakes_before = cleanup_wakes.0.load(Ordering::SeqCst);
            clock.advance(100_000_001);
            assert_eq!(timeout_now(&owner), deadline.at + Duration::from_nanos(1));
            let _ = timer.process_timers();
            assert!(cleanup_wakes.0.load(Ordering::SeqCst) > wakes_before);

            // The caller deliberately runs before the awakened supervisor.
            // Its admission timer must not discard an already running reply.
            assert!(call.as_mut().poll(&mut caller_cx).is_pending());
            assert!(deadline.is_running());
            assert!(matches!(
                complete.as_mut().poll(&mut supervisor_cx),
                Poll::Ready(())
            ));
            drop(complete);
            let Poll::Ready(result) = call.as_mut().poll(&mut caller_cx) else {
                panic!("completed supervisor reply must wake the caller");
            };
            if no_responders {
                match result {
                    Err(NatsError::Server(message)) => {
                        assert_eq!(message, "status 503: No Responders");
                    }
                    other => panic!("parsed status must survive cleanup expiry: {other:?}"),
                }
            } else {
                let message = result.expect("parsed success must survive cleanup expiry");
                assert_eq!(message.payload, b"completed");
                assert_eq!(message.subject, "events");
                assert_eq!(message.sid, sid);
            }
            drop(call);
            assert!(state.subscriptions.lock().is_empty());
            assert!(!connection.connected);
            drop(subscription);
            assert!(state.dropped_sids.lock().is_empty());
            assert!(!owner.is_cancel_requested());
            assert!(!driver.is_cancel_requested());
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
            assert!(driver.inner.read().cancel_waker_registrations.is_empty());
            assert_eq!(timer.pending_count(), 0);
        }
    }
}

#[test]
fn nats_channel_wait_rechecks_a_reply_committed_during_cancellation_handoff() {
    for cancel_owner in [false, true] {
        let (owner, driver, _) = driverless_nats_owner_and_foreign_driver();
        let _current = Cx::set_current(Some(driver.clone()));
        let (reply, mut response) = oneshot::channel();
        let mut reply = Some(reply);
        let mut receive = std::pin::pin!(response.recv(&owner));
        let mut polls = 0;
        let mut call = Box::pin(nats_channel_wait(
            &owner,
            std::future::poll_fn(|task_cx| {
                polls += 1;
                let result = receive.as_mut().poll(task_cx).map_err(|error| match error {
                    oneshot::RecvError::Cancelled => NatsError::Cancelled,
                    oneshot::RecvError::Closed | oneshot::RecvError::PolledAfterCompletion => {
                        NatsError::Closed
                    }
                });
                if result.is_pending()
                    && let Some(reply) = reply.take()
                {
                    // The real receiver has already returned Pending.
                    // Publish both events before its enclosing waiter can
                    // inspect cancellation, without a second scheduler poll.
                    reply
                        .send_blocking(7_u8)
                        .expect("commit reply during handoff");
                    let cancelled = if cancel_owner { &owner } else { &driver };
                    cancelled.cancel_with(
                        crate::types::CancelKind::User,
                        Some("cancel during channel handoff"),
                    );
                }
                result
            }),
        ));
        let mut task_cx = std::task::Context::from_waker(Waker::noop());
        assert!(matches!(
            call.as_mut().poll(&mut task_cx),
            Poll::Ready(Ok(7))
        ));
        drop(call);
        assert_eq!(polls, 2, "cancellation must recheck the real channel");
        assert_eq!(Cx::current().unwrap().task_id(), driver.task_id());
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        assert!(driver.inner.read().cancel_waker_registrations.is_empty());
    }
}

#[test]
fn nats_subscription_loss_survives_legacy_receive_unsubscribe_and_close() {
    run_test_with_cx(|cx| async move {
        let (mut connection, mut sub) = subscription_event_fixture(1);
        connection.dispatch_message(subscription_event_message(1));
        connection.dispatch_message(subscription_event_message(2));
        assert_eq!(sub.try_next().expect("legacy message").payload, vec![1]);
        connection.dispatch_message(subscription_event_message(3));
        connection.dispatch_message(subscription_event_message(4));
        assert_eq!(sub.dropped_messages(), 2);
        connection.remove_local_subscription(sub.sid());
        connection.dispatch_message(subscription_event_message(5));
        connection.close(&cx).await.expect("close connection");
        assert!(matches!(
            sub.next_event(&cx).await.expect("loss survives close"),
            Some(SubscriptionEvent::Lagged { dropped: 2 })
        ));
        let Some(SubscriptionEvent::Message(message)) =
            sub.next_event(&cx).await.expect("message survives close")
        else {
            panic!("close discarded the accepted message");
        };
        assert_eq!(message.payload, vec![3]);
        assert!(sub.next_event(&cx).await.expect("closed").is_none());
        assert_eq!(sub.dropped_messages(), 2, "removed SID is not counted");
    });
}

#[test]
fn nats_subscription_loss_wakes_without_a_buffered_message() {
    let (connection, mut sub) = subscription_event_fixture(1);
    let cx: Cx = Cx::for_testing();
    connection.dispatch_message(subscription_event_message(1));
    let (sender, loss) = {
        let subscriptions = connection.state.subscriptions.lock();
        let state = subscriptions.get(&1).expect("registered subscription");
        (state.sender.clone(), Arc::clone(&state.loss))
    };
    // Split the real dispatch steps at the formerly vulnerable boundary:
    // Full is known, but its loss count has not yet been published.
    assert!(matches!(
        sender.try_send(subscription_event_message(2)),
        Err(mpsc::SendError::Full(_))
    ));
    assert_eq!(
        sub.try_next().expect("last buffered message").payload,
        vec![1]
    );

    struct WakeCount(AtomicU64);
    impl std::task::Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let wake_count = Arc::new(WakeCount(AtomicU64::new(0)));
    let waker = Waker::from(Arc::clone(&wake_count));
    let mut task_cx = std::task::Context::from_waker(&waker);
    let mut receive = Box::pin(sub.next_event(&cx));
    assert!(receive.as_mut().poll(&mut task_cx).is_pending());
    loss.record_drop();
    assert!(wake_count.0.load(Ordering::Relaxed) > 0);
    assert!(matches!(
        receive.as_mut().poll(&mut task_cx),
        Poll::Ready(Ok(Some(SubscriptionEvent::Lagged { dropped: 1 })))
    ));
}

#[test]
fn nats_subscription_cancelled_and_dropped_waits_preserve_loss() {
    let (connection, mut sub) = subscription_event_fixture(1);
    let cancelled: Cx = Cx::for_testing();
    let live: Cx = Cx::for_testing();
    let mut task_cx = std::task::Context::from_waker(Waker::noop());
    {
        let mut receive = Box::pin(sub.next_event(&cancelled));
        assert!(receive.as_mut().poll(&mut task_cx).is_pending());
    }
    connection.dispatch_message(subscription_event_message(1));
    connection.dispatch_message(subscription_event_message(2));
    cancelled.cancel_with(crate::types::CancelKind::User, Some("cancel receive"));
    {
        let mut receive = Box::pin(sub.next_event(&cancelled));
        assert!(matches!(
            receive.as_mut().poll(&mut task_cx),
            Poll::Ready(Err(NatsError::Cancelled))
        ));
    }
    {
        let mut receive = Box::pin(sub.next_event(&live));
        assert!(matches!(
            receive.as_mut().poll(&mut task_cx),
            Poll::Ready(Ok(Some(SubscriptionEvent::Lagged { dropped: 1 })))
        ));
    }
    assert_eq!(sub.try_next().expect("message remains").payload, vec![1]);
    {
        // A completed loss notification must not invent another Lagged.
        let mut receive = Box::pin(sub.next_event(&live));
        assert!(receive.as_mut().poll(&mut task_cx).is_pending());
    }
    connection.dispatch_message(subscription_event_message(3));
    connection.dispatch_message(subscription_event_message(4));
    assert!(matches!(
        sub.try_next_event(),
        Some(SubscriptionEvent::Lagged { dropped: 1 })
    ));
    assert_eq!(sub.dropped_messages(), 2);
    assert_eq!(
        sub.try_next().expect("next accepted message").payload,
        vec![3]
    );
}

#[test]
fn nats_subscription_drop_count_saturates() {
    let (connection, mut sub) = subscription_event_fixture(1);
    sub.loss.count.store(u64::MAX - 1, Ordering::Release);
    sub.reported_dropped_messages = u64::MAX - 1;
    connection.dispatch_message(subscription_event_message(1));
    connection.dispatch_message(subscription_event_message(2));
    connection.dispatch_message(subscription_event_message(3));
    assert_eq!(sub.dropped_messages(), u64::MAX);
    assert!(matches!(
        sub.try_next_event(),
        Some(SubscriptionEvent::Lagged { dropped: 1 })
    ));
    assert_eq!(sub.try_next().expect("retained message").payload, vec![1]);
    assert!(sub.try_next_event().is_none());
}

#[test]
fn nats_subscription_dispatch_wakes_outside_the_subscription_lock() {
    struct ReentrantWake {
        state: Arc<SharedState>,
        wakes: AtomicU64,
    }
    impl std::task::Wake for ReentrantWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            assert!(
                self.state.subscriptions.try_lock().is_some(),
                "message and loss wake callbacks must permit reentry"
            );
            self.wakes.fetch_add(1, Ordering::Relaxed);
        }
    }

    let (connection, mut sub) = subscription_event_fixture(1);
    let cx: Cx = Cx::for_testing();
    let callback = Arc::new(ReentrantWake {
        state: Arc::clone(&connection.state),
        wakes: AtomicU64::new(0),
    });
    let waker = Waker::from(Arc::clone(&callback));
    let mut task_cx = std::task::Context::from_waker(&waker);
    {
        let mut receive = Box::pin(sub.next_event(&cx));
        assert!(receive.as_mut().poll(&mut task_cx).is_pending());
        connection.dispatch_message(subscription_event_message(1));
        connection.dispatch_message(subscription_event_message(2));
        assert_eq!(callback.wakes.load(Ordering::Relaxed), 2);
        assert!(matches!(
            receive.as_mut().poll(&mut task_cx),
            Poll::Ready(Ok(Some(SubscriptionEvent::Lagged { dropped: 1 })))
        ));
    }
    assert_eq!(sub.try_next().expect("buffered message").payload, vec![1]);
}

#[test]
fn nats_subscription_close_waits_for_an_admitted_dispatch_loss() {
    let (connection, mut sub) = subscription_event_fixture(1);
    let cx: Cx = Cx::for_testing();
    connection.dispatch_message(subscription_event_message(1));
    let (sender, loss) = {
        let subscriptions = connection.state.subscriptions.lock();
        let state = subscriptions.get(&1).expect("registered subscription");
        (state.sender.clone(), Arc::clone(&state.loss))
    };
    assert!(matches!(
        sender.try_send(subscription_event_message(2)),
        Err(mpsc::SendError::Full(_))
    ));
    assert!(sub.try_next().is_some());
    drop(connection);
    let mut task_cx = std::task::Context::from_waker(Waker::noop());
    {
        let mut receive = Box::pin(sub.next_event(&cx));
        assert!(receive.as_mut().poll(&mut task_cx).is_pending());
        loss.record_drop();
        drop(sender);
        assert!(matches!(
            receive.as_mut().poll(&mut task_cx),
            Poll::Ready(Ok(Some(SubscriptionEvent::Lagged { dropped: 1 })))
        ));
    }
    let mut receive = Box::pin(sub.next_event(&cx));
    assert!(matches!(
        receive.as_mut().poll(&mut task_cx),
        Poll::Ready(Ok(None))
    ));
}

#[test]
fn nats_subscription_legacy_receive_drains_a_dispatch_admitted_before_close() {
    let (connection, mut sub) = subscription_event_fixture(1);
    let cx: Cx = Cx::for_testing();
    // Capture the same temporary sender dispatch_message obtains while
    // the subscription is registered, then close before it sends.
    let sender = connection
        .state
        .subscriptions
        .lock()
        .get(&sub.sid())
        .expect("registered subscription")
        .sender
        .clone();
    drop(connection);
    assert!(sub.state.closed.load(Ordering::Acquire));
    assert!(sub.state.subscriptions.lock().is_empty());
    let mut task_cx = std::task::Context::from_waker(Waker::noop());
    {
        let mut receive = Box::pin(sub.next(&cx));
        assert!(
            receive.as_mut().poll(&mut task_cx).is_pending(),
            "global closure must not hide an admitted dispatch"
        );
        sender
            .try_send(subscription_event_message(7))
            .expect("complete admitted dispatch");
        drop(sender);
        let Poll::Ready(Ok(Some(message))) = receive.as_mut().poll(&mut task_cx) else {
            panic!("legacy receive discarded the final accepted message");
        };
        assert_eq!(message.payload, vec![7]);
    }
    let mut receive = Box::pin(sub.next(&cx));
    assert!(matches!(
        receive.as_mut().poll(&mut task_cx),
        Poll::Ready(Ok(None))
    ));
}

fn deterministic_user_seed(byte: u8) -> String {
    KeyPair::new_from_raw(KeyPairType::User, [byte; 32])
        .expect("deterministic user seed")
        .seed()
        .expect("seed encoding")
}

#[test]
fn validate_nonce_accepts_real_stock_server_nonce_length() {
    // A stock nats-server nonce is 11 random bytes base64url-encoded to 15
    // chars. The prior `< 16` floor rejected this and broke all real auth.
    let fifteen_char_nonce = "AbCd012EfGh345_"; // 15 base64url chars
    assert_eq!(fifteen_char_nonce.len(), 15);
    validate_nonce_quality(fifteen_char_nonce)
        .expect("a realistic 15-char server nonce must validate");
}

#[test]
fn validate_nonce_rejects_truncated_handshake() {
    assert!(validate_nonce_quality("").is_err());
    assert!(validate_nonce_quality("abc").is_err());
}

fn deterministic_cluster_seed(byte: u8) -> String {
    KeyPair::new_from_raw(KeyPairType::Cluster, [byte; 32])
        .expect("deterministic cluster seed")
        .seed()
        .expect("seed encoding")
}

fn deterministic_valid_nonce(suffix: &str) -> String {
    format!("authNonceValid-{suffix}")
}

fn deterministic_operator_key(label: &str) -> KeyPair {
    let mut raw = [0u8; 32];
    for (index, byte) in label.bytes().enumerate() {
        let slot = index % raw.len();
        let offset = u8::try_from(index % 251).expect("bounded offset");
        raw[slot] = raw[slot].wrapping_add(byte).wrapping_add(offset);
    }
    if label.is_empty() {
        raw[0] = 1;
    }
    KeyPair::new_from_raw(KeyPairType::Operator, raw).expect("deterministic operator key")
}

fn test_user_jwt_for_seed(seed: &str, issuer: &str, name: &str) -> String {
    let public_key = KeyPair::from_seed(seed).expect("seed").public_key();
    let issuer_key = deterministic_operator_key(issuer);
    let issuer_public_key = issuer_key.public_key();
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ed25519-nkey","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "sub": public_key,
            "iss": issuer_public_key,
            "name": name,
            "exp": 4_102_444_800_u64,
        })
        .to_string()
        .as_bytes(),
    );
    let signed_data = format!("{header}.{payload}");
    let signature = issuer_key
        .sign(signed_data.as_bytes())
        .expect("sign deterministic user JWT");
    let signature = URL_SAFE_NO_PAD.encode(signature);
    format!("{signed_data}.{signature}")
}

fn test_creds_document(jwt: &str, seed: &str) -> String {
    format!(
        "{jwt_begin}\n{jwt}\n{jwt_end}\n\n************************* IMPORTANT *************************\nNKEY Seed printed below can be used to sign and prove identity.\nNKEYs are sensitive and should be treated as secrets.\n\n{seed_begin}\n{seed}\n{seed_end}\n",
        jwt_begin = NATS_CREDS_JWT_BEGIN,
        jwt_end = NATS_CREDS_JWT_END,
        seed_begin = NATS_CREDS_SEED_BEGIN,
        seed_end = NATS_CREDS_SEED_END,
    )
}

fn spawn_reconnect_replay_recorder(
    expected_sub_count: usize,
) -> (SocketAddr, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind reconnect test listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept reconnect client");
        stream
            .set_read_timeout(Some(Duration::from_millis(250)))
            .expect("set read timeout");
        stream
                .write_all(
                    b"INFO {\"server_id\":\"id\",\"server_name\":\"test\",\"version\":\"2.10.0\",\"proto\":1,\"max_payload\":1048576}\r\n",
                )
                .expect("write INFO");
        stream.flush().expect("flush INFO");

        let mut reader = BufReader::new(stream);
        let mut lines = Vec::with_capacity(expected_sub_count + 1);
        lines.push(trim_protocol_line(read_protocol_line(&mut reader)));
        for _ in 0..expected_sub_count {
            lines.push(trim_protocol_line(read_protocol_line(&mut reader)));
        }
        if let Some(extra) = read_optional_protocol_line(&mut reader) {
            lines.push(format!("EXTRA:{}", trim_protocol_line(extra)));
        }
        lines
    });
    (addr, server)
}

fn insert_replay_subscription(
    state: &Arc<SharedState>,
    sid: u64,
    subject: &str,
    queue_group: Option<&str>,
) {
    let (tx, _rx) = mpsc::channel(8);
    state.subscriptions.lock().insert(
        sid,
        SubscriptionState {
            subject: subject.to_string(),
            queue_group: queue_group.map(str::to_string),
            sender: tx,
            loss: Arc::new(SubscriptionLoss::default()),
        },
    );
}

#[test]
fn reconnect_replay_zero_subscriptions_sends_no_sub_commands_jh9g1j() {
    let (addr, server) = spawn_reconnect_replay_recorder(0);

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect reconnect client");
        let state = Arc::new(SharedState::new());
        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::clone(&state),
            next_sid: AtomicU64::new(1),
            connected: false,
            tls_required_on_connect: false,
        };

        client
            .complete_reconnect_handshake(&cx)
            .await
            .expect("zero-subscription reconnect must succeed");
        assert!(client.connected, "client should be connected after replay");
    });

    let lines = server.join().expect("server join");
    assert_eq!(lines.len(), 1, "zero replay must only send CONNECT");
    assert!(
        lines[0].starts_with("CONNECT "),
        "unexpected CONNECT line: {:?}",
        lines[0]
    );
    println!(
        "NATS_RECONNECT_REPLAY scenario=zero subscriptions=0 replay_count=0 exact_rch_command='rch exec -- env CARGO_TARGET_DIR=${{TMPDIR:-/tmp}}/rch_target_asupersync_jh9g1j_nats cargo test -p asupersync --lib reconnect_replay --features test-internals -- --nocapture' verdict=pass"
    );
}

#[test]
fn reconnect_replays_existing_subscriptions_sorted_with_queue_groups_jh9g1j() {
    let (addr, server) = spawn_reconnect_replay_recorder(3);

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect reconnect client");
        let state = Arc::new(SharedState::new());
        insert_replay_subscription(&state, 7, "metrics.cpu", None);
        insert_replay_subscription(&state, 2, "orders.*", Some("workers"));
        insert_replay_subscription(&state, 5, "events.>", None);

        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state,
            next_sid: AtomicU64::new(8),
            connected: false,
            tls_required_on_connect: false,
        };

        client
            .complete_reconnect_handshake(&cx)
            .await
            .expect("subscription replay must succeed");
        assert!(client.connected, "client should be connected after replay");
    });

    let lines = server.join().expect("server join");
    assert!(
        lines[0].starts_with("CONNECT "),
        "unexpected CONNECT line: {:?}",
        lines[0]
    );
    assert_eq!(
        &lines[1..],
        &[
            "SUB orders.* workers 2".to_string(),
            "SUB events.> 5".to_string(),
            "SUB metrics.cpu 7".to_string(),
        ],
        "subscriptions must replay once in deterministic SID order"
    );
    println!(
        "NATS_RECONNECT_REPLAY scenario=many_queue_wildcard subscription_ids=[2,5,7] queue_groups=1 replay_count=3 failure_point=none cancellation_state=active verdict=pass"
    );
}

#[test]
fn repeated_reconnect_replays_each_subscription_once_per_connection_jh9g1j() {
    let (first_addr, first_server) = spawn_reconnect_replay_recorder(2);
    let (second_addr, second_server) = spawn_reconnect_replay_recorder(2);

    run_test_with_cx(|cx| async move {
        let state = Arc::new(SharedState::new());
        insert_replay_subscription(&state, 11, "alpha", None);
        insert_replay_subscription(&state, 12, "beta", Some("queue"));

        let first_stream = TcpStream::connect(format!("{first_addr}"))
            .await
            .expect("connect first reconnect client");
        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: first_stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::clone(&state),
            next_sid: AtomicU64::new(13),
            connected: false,
            tls_required_on_connect: false,
        };

        client
            .complete_reconnect_handshake(&cx)
            .await
            .expect("first replay must succeed");

        client.stream = TcpStream::connect(format!("{second_addr}"))
            .await
            .expect("connect second reconnect client")
            .into();
        client.read_buf = NatsReadBuffer::new();
        client.connected = false;

        client
            .complete_reconnect_handshake(&cx)
            .await
            .expect("second replay must succeed");
    });

    for (label, server) in [("first", first_server), ("second", second_server)] {
        let lines = server.join().expect("server join");
        assert_eq!(
            &lines[1..],
            &["SUB alpha 11".to_string(), "SUB beta queue 12".to_string()],
            "{label} reconnect must replay each active subscription exactly once"
        );
    }
    println!(
        "NATS_RECONNECT_REPLAY scenario=repeated subscription_ids=[11,12] replay_count_per_connection=2 duplicate_sub_commands=0 verdict=pass"
    );
}

#[test]
fn reconnect_replay_failure_keeps_subscription_state_and_disconnects_jh9g1j() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind replay failure listener");
    let addr = listener.local_addr().expect("listener addr");
    let (accepted_tx, accepted_rx) = std_mpsc::channel();
    let (close_now_tx, close_now_rx) = std_mpsc::channel();
    let (closed_tx, closed_rx) = std_mpsc::channel();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept replay failure client");
        accepted_tx.send(()).expect("accepted ack");
        close_now_rx.recv().expect("close command");
        SockRef::from(&stream)
            .set_linger(Some(Duration::ZERO))
            .expect("force reset on close");
        drop(stream);
        closed_tx.send(()).expect("closed ack");
    });

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect replay failure client");
        accepted_rx.recv().expect("server accepted");
        close_now_tx.send(()).expect("request reset");
        closed_rx.recv().expect("server closed");

        let state = Arc::new(SharedState::new());
        insert_replay_subscription(&state, 42, "svc.echo", None);
        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::clone(&state),
            next_sid: AtomicU64::new(43),
            connected: true,
            tls_required_on_connect: false,
        };

        let err = client
            .replay_subscriptions_after_reconnect(&cx)
            .await
            .expect_err("replay write to reset peer must fail");
        assert!(
            matches!(err, NatsError::Io(_)),
            "expected I/O replay failure, got {err:?}"
        );
        assert!(
            !client.connected,
            "failed replay must leave connection marked unusable"
        );
        assert!(
            state.subscriptions.lock().contains_key(&42),
            "local subscription must survive failed replay for next reconnect"
        );
    });

    server.join().expect("server join");
    println!(
        "NATS_RECONNECT_REPLAY scenario=replay_failure subscription_ids=[42] replay_count=0 failure_point=write cancellation_state=active local_state_preserved=true verdict=pass"
    );
}

#[test]
fn test_config_from_url_simple() {
    let config = NatsConfig::from_url("nats://localhost:4222").unwrap();
    assert_eq!(config.host, "localhost");
    assert_eq!(config.port, 4222);
    assert!(config.user.is_none());
    assert!(config.password.is_none());
}

#[test]
fn test_config_from_url_with_auth() {
    let config = NatsConfig::from_url("nats://user:pass@localhost:4222").unwrap();
    assert_eq!(config.host, "localhost");
    assert_eq!(config.port, 4222);
    assert_eq!(config.user, Some("user".to_string()));
    assert_eq!(config.password, Some("pass".to_string()));
}

// br-asupersync-5in552: NatsConfig's Debug output MUST NOT
// contain cleartext credentials. The manual Debug impl
// substitutes "<redacted>" for any present user / password /
// token. This test pins the redaction so a future refactor
// that re-derives Debug (or adds a new credential field
// without updating the manual impl) is caught immediately.
#[test]
fn test_natsconfig_debug_redacts_credentials_5in552() {
    let config = NatsConfig::from_url("nats://alice:supersecret123@nats.internal:4222").unwrap();
    let debug_output = format!("{config:?}");

    // Cleartext credential strings MUST NOT appear anywhere in
    // the Debug output.
    assert!(
        !debug_output.contains("supersecret123"),
        "Debug output leaked password: {debug_output}"
    );
    assert!(
        !debug_output.contains("alice"),
        "Debug output leaked username: {debug_output}"
    );

    // The redaction sentinel SHOULD appear for the present fields
    // so operators reading logs can see that credentials WERE
    // configured (not silently absent).
    assert!(
        debug_output.contains("<redacted>"),
        "Debug output should mark redacted credentials with sentinel: {debug_output}"
    );

    // Non-sensitive fields (host, port) are still visible.
    assert!(debug_output.contains("nats.internal"));
    assert!(debug_output.contains("4222"));
}

#[test]
fn test_natsconfig_debug_redacts_token_5in552() {
    let mut config = NatsConfig::default();
    config.token = Some("eyJhbGciOiJIUzI1NiJ9.payload.signature".to_string());
    let debug_output = format!("{config:?}");

    assert!(
        !debug_output.contains("eyJhbGciOiJIUzI1NiJ9"),
        "Debug output leaked token: {debug_output}"
    );
    assert!(
        !debug_output.contains("signature"),
        "Debug output leaked token tail: {debug_output}"
    );
    assert!(
        debug_output.contains("<redacted>"),
        "Debug output should mark redacted token: {debug_output}"
    );
}

#[test]
fn test_natsconfig_debug_redacts_jwt_and_nkey_seed_h1gf40() {
    let seed = deterministic_user_seed(7);
    let jwt = test_user_jwt_for_seed(&seed, "issuer", "operator");
    let mut config = NatsConfig::default();
    config.user_jwt = Some(jwt.clone());
    config.nkey_seed = Some(seed.clone());
    let debug_output = format!("{config:?}");

    assert!(
        !debug_output.contains(&jwt),
        "Debug output leaked JWT: {debug_output}"
    );
    assert!(
        !debug_output.contains(&seed),
        "Debug output leaked seed: {debug_output}"
    );
    assert!(
        debug_output.contains("user_jwt: Some(\"<redacted>\")"),
        "JWT field must be redacted: {debug_output}"
    );
    assert!(
        debug_output.contains("nkey_seed: Some(\"<redacted>\")"),
        "seed field must be redacted: {debug_output}"
    );
}

#[test]
fn test_natsconfig_debug_unset_credentials_show_none_5in552() {
    let config = NatsConfig::default();
    let debug_output = format!("{config:?}");

    // Default config has None for user/password/token. Debug
    // output should show None for those fields, NOT <redacted>
    // (so operators can distinguish 'no credential configured'
    // from 'credential configured but redacted').
    assert!(
        !debug_output.contains("<redacted>"),
        "Default config should not show <redacted>; got: {debug_output}"
    );
    // The fields must still appear in the output as None for
    // diagnostic clarity.
    assert!(debug_output.contains("user: None"));
    assert!(debug_output.contains("password: None"));
    assert!(debug_output.contains("token: None"));
    assert!(debug_output.contains("user_jwt: None"));
    assert!(debug_output.contains("nkey_seed: None"));
}

#[test]
fn nats_config_apply_creds_extracts_jwt_and_seed_h1gf40() {
    let seed = deterministic_user_seed(5);
    let jwt = test_user_jwt_for_seed(&seed, "issuer-A", "operator-A");
    let creds = test_creds_document(&jwt, &seed);
    let mut config = NatsConfig::default();
    config.apply_creds(&creds).expect("parse creds");

    assert_eq!(config.user_jwt.as_deref(), Some(jwt.as_str()));
    assert_eq!(config.nkey_seed.as_deref(), Some(seed.as_str()));
}

#[test]
fn nats_config_apply_creds_rejects_missing_seed_block_h1gf40() {
    let seed = deterministic_user_seed(6);
    let jwt = test_user_jwt_for_seed(&seed, "issuer-B", "operator-B");
    let creds = format!("{NATS_CREDS_JWT_BEGIN}\n{jwt}\n{NATS_CREDS_JWT_END}\n");
    let mut config = NatsConfig::default();
    let err = config
        .apply_creds(&creds)
        .expect_err("missing seed block must fail closed");

    assert!(
        matches!(err, NatsError::InvalidAuth(ref msg) if msg.contains("USER NKEY SEED")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn resolve_connect_auth_rejects_jwt_without_seed_h1gf40() {
    let mut config = NatsConfig::default();
    config.user_jwt = Some("a.b.c".to_string());
    let err = config
        .resolve_connect_auth(Some(&ServerInfo {
            nonce: Some(deterministic_valid_nonce("jwt-no-seed")),
            ..ServerInfo::default()
        }))
        .expect_err("JWT without seed must fail closed");
    assert!(
        matches!(err, NatsError::InvalidAuth(ref msg) if msg.contains("requires an nkey_seed")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn resolve_connect_auth_rejects_non_user_seed_h1gf40() {
    let mut config = NatsConfig::default();
    config.nkey_seed = Some(deterministic_cluster_seed(4));
    let err = config
        .resolve_connect_auth(Some(&ServerInfo {
            nonce: Some(deterministic_valid_nonce("cluster-seed")),
            ..ServerInfo::default()
        }))
        .expect_err("non-user seed must fail closed");
    assert!(
        matches!(err, NatsError::InvalidAuth(ref msg) if msg.contains("USER seed")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn resolve_connect_auth_rejects_malformed_seed_h1gf40() {
    let mut config = NatsConfig::default();
    config.nkey_seed = Some("not-a-valid-seed".to_string());
    let err = config
        .resolve_connect_auth(Some(&ServerInfo {
            nonce: Some(deterministic_valid_nonce("malformed-seed")),
            ..ServerInfo::default()
        }))
        .expect_err("malformed seed must fail closed");
    assert!(
        matches!(err, NatsError::InvalidAuth(ref msg) if msg.contains("invalid NKey seed")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn resolve_connect_auth_rejects_malformed_jwt_h1gf40() {
    let mut config = NatsConfig::default();
    config.user_jwt = Some("not-a-jwt".to_string());
    config.nkey_seed = Some(deterministic_user_seed(12));
    let err = config
        .resolve_connect_auth(Some(&ServerInfo {
            nonce: Some(deterministic_valid_nonce("malformed-jwt")),
            ..ServerInfo::default()
        }))
        .expect_err("malformed JWT must fail closed");
    assert!(
        matches!(err, NatsError::InvalidAuth(ref msg) if msg.contains("compact JWT")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn connect_user_password_auth_fields_unchanged_h1gf40() {
    let (addr, server) = spawn_connect_recorder(
        r#"{"server_id":"id","server_name":"test","version":"2.10.0","proto":1,"max_payload":1048576}"#,
        None,
    );

    run_test_with_cx(|cx| async move {
        let config = NatsConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            user: Some("alice".into()),
            password: Some("secret".into()),
            ..Default::default()
        };
        let _client = NatsClient::connect_with_config(&cx, config)
            .await
            .expect("legacy user/password connect should still succeed");
    });

    let connect_line = server.join().expect("server join");
    let connect = parse_connect_json(&connect_line);
    assert_eq!(connect["user"], "alice");
    assert_eq!(connect["pass"], "secret");
    assert!(connect.get("jwt").is_none());
    assert!(connect.get("nkey").is_none());
    assert!(connect.get("sig").is_none());
}

#[test]
fn connect_nkey_auth_emits_signed_nonce_fields_h1gf40() {
    let seed = deterministic_user_seed(9);
    let nonce = "nkey-challenge-12345";
    let (addr, server) = spawn_connect_recorder(
        &format!(
            r#"{{"server_id":"id","server_name":"test","version":"2.10.0","proto":1,"max_payload":1048576,"nonce":"{nonce}"}}"#
        ),
        None,
    );
    let seed_for_client = seed.clone();

    run_test_with_cx(|cx| async move {
        let config = NatsConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            nkey_seed: Some(seed_for_client),
            ..Default::default()
        };
        let _client = NatsClient::connect_with_config(&cx, config)
            .await
            .expect("nkey auth connect should succeed");
    });

    let connect_line = server.join().expect("server join");
    let connect = parse_connect_json(&connect_line);
    let public_key = KeyPair::from_seed(&seed).expect("seed").public_key();
    let sig = connect["sig"].as_str().expect("sig field");
    let sig = decode_base64_url(sig, "CONNECT sig").expect("decode sig");
    KeyPair::from_public_key(&public_key)
        .expect("public key")
        .verify(nonce.as_bytes(), &sig)
        .expect("signature verification");
    assert_eq!(connect["nkey"], public_key);
    assert!(connect.get("jwt").is_none());
    assert!(connect.get("auth_token").is_none());
    println!(
        "NATS_AUTH_HANDSHAKE scenario=nkey_connect mode=nkey nonce_len={} signature_verified=true jwt_claims=none server_response=connect_ok reconnect_behavior=not_exercised verdict=pass",
        nonce.len()
    );
}

#[test]
fn connect_jwt_auth_signs_nonce_and_maps_auth_error_h1gf40() {
    let seed = deterministic_user_seed(11);
    let jwt = test_user_jwt_for_seed(&seed, "issuer-C", "operator-C");
    let nonce = "jwt-challenge-abcdef";
    let (addr, server) = spawn_connect_recorder(
        &format!(
            r#"{{"server_id":"id","server_name":"test","version":"2.10.0","proto":1,"max_payload":1048576,"nonce":"{nonce}"}}"#
        ),
        Some("-ERR 'Authorization Violation'"),
    );
    let seed_for_client = seed.clone();
    let jwt_for_client = jwt.clone();

    run_test_with_cx(|cx| async move {
        let config = NatsConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            user_jwt: Some(jwt_for_client),
            nkey_seed: Some(seed_for_client),
            verbose: true,
            ..Default::default()
        };
        let err = NatsClient::connect_with_config(&cx, config)
            .await
            .expect_err("server auth violation must map to NatsError::Server");
        assert!(
            matches!(err, NatsError::Server(ref msg) if msg.contains("Authorization Violation")),
            "unexpected error: {err:?}"
        );
    });

    let connect_line = server.join().expect("server join");
    let connect = parse_connect_json(&connect_line);
    let claims = parse_nats_jwt_claims(&jwt).expect("claims summary");
    let public_key = KeyPair::from_seed(&seed).expect("seed").public_key();
    let sig = connect["sig"].as_str().expect("sig field");
    let sig = decode_base64_url(sig, "CONNECT sig").expect("decode sig");
    KeyPair::from_public_key(&public_key)
        .expect("public key")
        .verify(nonce.as_bytes(), &sig)
        .expect("signature verification");
    assert_eq!(connect["jwt"], jwt);
    assert!(connect.get("nkey").is_none());
    println!(
        "NATS_AUTH_HANDSHAKE scenario=jwt_connect mode=jwt nonce_len={} signature_verified=true jwt_claims=\"{}\" server_response=authorization_violation reconnect_behavior=not_exercised verdict=pass",
        nonce.len(),
        claims.log_summary()
    );
}

#[test]
fn test_config_from_url_with_token() {
    let config = NatsConfig::from_url("nats://mytoken@localhost:4222").unwrap();
    assert_eq!(config.host, "localhost");
    assert_eq!(config.port, 4222);
    assert_eq!(config.token, Some("mytoken".to_string()));
}

#[test]
fn test_config_from_url_default_port() {
    let config = NatsConfig::from_url("nats://localhost").unwrap();
    assert_eq!(config.host, "localhost");
    assert_eq!(config.port, 4222); // Default port
}

#[test]
fn test_config_from_tls_url_sets_require_tls() {
    let config = NatsConfig::from_url("tls://localhost:4222").unwrap();
    assert_eq!(config.host, "localhost");
    assert_eq!(config.port, 4222);
    assert!(config.require_tls);
}

#[test]
fn test_config_from_url_ipv6() {
    let config = NatsConfig::from_url("nats://[::1]:4333").unwrap();
    assert_eq!(config.host, "[::1]");
    assert_eq!(config.port, 4333);
}

#[test]
fn test_config_from_url_password_with_at_sign() {
    let config = NatsConfig::from_url("nats://user:pa@ss@localhost:4222").unwrap();
    assert_eq!(config.user.as_deref(), Some("user"));
    assert_eq!(config.password.as_deref(), Some("pa@ss"));
    assert_eq!(config.host, "localhost");
    assert_eq!(config.port, 4222);
}

/// br-asupersync-2kmc12: when the server's INFO frame advertises
/// `tls_required = true`, NatsClient::connect_with_config MUST
/// upgrade to TLS BEFORE sending the CONNECT command. In builds
/// that cannot construct TLS, it must still fail closed before
/// plaintext CONNECT. This is the credential-leak defense: the
/// previous implementation read tls_required into ServerInfo but
/// never consulted it, sending CONNECT (with user/pass/token in
/// cleartext) to a server that claimed to require TLS.
///
/// The test server scripts the wire exchange:
///   1. Accept the TCP connection.
///   2. Write an INFO frame with tls_required = true.
///   3. Read whatever the client sends. Plaintext CONNECT is
///      forbidden; TLS ClientHello bytes are acceptable in TLS
///      builds and prove the upgrade happens before credentials.
#[test]
fn connect_aborts_without_sending_connect_when_server_requires_tls() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");

    let server = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut stream, _) = listener.accept().expect("accept test client");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");

        // 1. Send INFO with tls_required=true.
        let info = b"INFO {\"server_id\":\"test\",\"server_name\":\"test\",\"version\":\"2.9.0\",\"proto\":1,\"max_payload\":1048576,\"tls_required\":true}\r\n";
        stream.write_all(info).expect("write INFO");
        stream.flush().expect("flush INFO");

        // 2. Read whatever the client sends. The client MUST NOT
        //    send plaintext CONNECT. TLS-enabled builds may send a
        //    ClientHello here; this plaintext test server then
        //    closes and the client surfaces a handshake error.
        let mut buf = [0u8; 1024];
        match stream.read(&mut buf) {
            Ok(0) => {
                // Clean EOF — TLS unavailable/configured fail-closed.
            }
            Ok(n) => {
                let leaked = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    !leaked.starts_with("CONNECT "),
                    "br-asupersync-2kmc12 REGRESSION: plaintext CONNECT \
                         sent after server INFO advertised tls_required=true; \
                         payload starts with: {leaked:?}"
                );
                assert!(
                    !leaked.contains("secret"),
                    "br-asupersync-2kmc12 REGRESSION: credentials leaked \
                         before TLS handshake; payload starts with: {leaked:?}"
                );
                // Non-CONNECT bytes are expected TLS handshake bytes.
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                panic!(
                    "client neither closed nor attempted TLS after server \
                         signalled tls_required"
                );
            }
            Err(_) => {
                // Connection-reset / broken pipe — also acceptable;
                // the client closed its side, OS reports the reset.
            }
        }
    });

    run_test_with_cx(|cx| async move {
        let config = NatsConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            user: Some("alice".into()),
            password: Some("secret".into()),
            ..Default::default()
        };
        let result = NatsClient::connect_with_config(&cx, config).await;
        result.expect_err(
                "plaintext test server cannot complete TLS, but client must never send plaintext CONNECT",
            );
    });

    server.join().expect("server thread join");
}

/// br-asupersync-2kmc12: when the client config sets require_tls =
/// true, the same pre-CONNECT TLS gate fires regardless of what
/// the server advertises.
#[test]
fn connect_aborts_without_sending_connect_when_client_requires_tls() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");

    let server = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut stream, _) = listener.accept().expect("accept test client");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");

        // Server advertises tls_required=false (legacy plaintext NATS).
        // Client config still mandates TLS so the gate must fire.
        let info = b"INFO {\"server_id\":\"test\",\"server_name\":\"test\",\"version\":\"2.9.0\",\"proto\":1,\"max_payload\":1048576,\"tls_required\":false}\r\n";
        stream.write_all(info).expect("write INFO");
        stream.flush().expect("flush INFO");

        let mut buf = [0u8; 1024];
        if let Ok(n) = stream.read(&mut buf) {
            if n > 0 {
                let leaked = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    !leaked.starts_with("CONNECT "),
                    "br-asupersync-2kmc12 REGRESSION: plaintext CONNECT \
                         sent despite client require_tls=true; payload: {leaked:?}"
                );
                assert!(
                    !leaked.contains("secret"),
                    "br-asupersync-2kmc12 REGRESSION: credentials leaked \
                         before TLS handshake; payload: {leaked:?}"
                );
            }
        }
    });

    run_test_with_cx(|cx| async move {
        let config = NatsConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            user: Some("alice".into()),
            password: Some("secret".into()),
            require_tls: true,
            ..Default::default()
        };
        let result = NatsClient::connect_with_config(&cx, config).await;
        result.expect_err(
                "plaintext test server cannot complete TLS, but client must never send plaintext CONNECT",
            );
    });

    server.join().expect("server thread join");
}

#[cfg(feature = "tls")]
#[test]
fn connect_upgrades_to_tls_before_connect_when_server_requires_tls() {
    use crate::io::AsyncReadExt;
    use crate::tls::{Certificate, CertificateChain, PrivateKey, TlsAcceptorBuilder};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS test listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept TLS client");
        stream
                .write_all(
                    b"INFO {\"server_id\":\"test\",\"server_name\":\"test\",\"version\":\"2.10.0\",\"proto\":1,\"max_payload\":1048576,\"tls_required\":true}\r\n",
                )
                .expect("write INFO");
        stream.flush().expect("flush INFO");

        let async_stream = TcpStream::from_std(stream).expect("wrap accepted TCP stream");
        let chain = CertificateChain::from_pem(NATS_TEST_CERT_PEM).expect("test cert chain");
        let key = PrivateKey::from_pem(NATS_TEST_KEY_PEM).expect("test private key");
        let acceptor = TlsAcceptorBuilder::new(chain, key)
            .build()
            .expect("build test acceptor");

        futures_lite::future::block_on(async move {
            let mut tls_stream = acceptor.accept(async_stream).await.expect("accept TLS");
            let mut buf = [0_u8; 4096];
            let n = tls_stream.read(&mut buf).await.expect("read TLS CONNECT");
            assert!(n > 0, "client must send CONNECT over TLS");
            let connect = String::from_utf8_lossy(&buf[..n]);
            assert!(
                connect.starts_with("CONNECT "),
                "expected CONNECT over TLS, got {connect:?}"
            );
            assert!(
                connect.contains("\"tls_required\":true"),
                "CONNECT should advertise TLS requirement, got {connect:?}"
            );
            assert!(
                connect.contains("\"user\":\"alice\"") && connect.contains("\"pass\":\"secret\""),
                "credentials should be present only inside TLS, got {connect:?}"
            );
        });
    });

    run_test_with_cx(|cx| async move {
        let certs = Certificate::from_pem(NATS_TEST_CERT_PEM).expect("parse test cert");
        let connector = TlsConnectorBuilder::new()
            .insecure_add_root_certificate(&certs[0])
            .handshake_timeout(Duration::from_secs(2))
            .build()
            .expect("build test connector");
        let config = NatsConfig {
            host: "localhost".to_string(),
            port: addr.port(),
            user: Some("alice".into()),
            password: Some("secret".into()),
            tls_connector: Some(connector),
            ..Default::default()
        };

        let client = NatsClient::connect_with_config(&cx, config)
            .await
            .expect("TLS NATS handshake should succeed");
        assert!(
            matches!(
                &client.mode,
                NatsClientMode::Direct(connection) if connection.tls_required_on_connect
            ),
            "TLS requirement must be preserved on the direct connection for reconnect downgrade defense"
        );
    });

    server.join().expect("TLS server thread join");
}

#[test]
fn test_server_info_parse() {
    let json = r#"{"server_id":"id123","server_name":"test","version":"2.9.0","proto":1,"max_payload":1048576,"tls_required":false,"nonce":"abc123"}"#;
    let info = ServerInfo::parse(json).expect("valid INFO JSON");
    assert_eq!(info.server_id, "id123");
    assert_eq!(info.server_name, "test");
    assert_eq!(info.version, "2.9.0");
    assert_eq!(info.proto, 1);
    assert_eq!(info.max_payload, 1_048_576);
    assert!(!info.tls_required);
    assert_eq!(info.nonce.as_deref(), Some("abc123"));
}

#[test]
fn server_info_reads_top_level_fields_whatever_the_json_spacing() {
    // br-asupersync-pm29wb: fields were found by the text `"key":`, so
    // valid JSON with a space before the colon read tls_required as false
    // (the TLS upgrade was skipped) and a nested key shadowed the real one.
    let info = ServerInfo::parse(
        r#"{"cluster": {"tls_required": false, "max_payload": 7},
                "tls_required" : true, "max_payload" : 1048576,
                "server_id" : "S1", "proto" : 1, "headers" : true}"#,
    )
    .expect("valid INFO");
    assert!(info.tls_required);
    assert_eq!(info.max_payload, 1_048_576);
    assert_eq!(info.server_id, "S1");
    assert_eq!(info.proto, 1);
    assert!(info.headers);
}

#[test]
fn test_config_invalid_url() {
    let result = NatsConfig::from_url("http://localhost:4222");
    assert!(matches!(result, Err(NatsError::InvalidUrl(_))));
}

#[test]
fn an_invalid_url_error_hides_the_credentials() {
    for (url, shown) in [
        ("alice:tulip@nats.internal:4222", "***@nats.internal:4222"),
        ("tulip@nats.internal:4222", "***@nats.internal:4222"),
        (
            "http://alice:tulip@nats.internal",
            "http://***@nats.internal",
        ),
    ] {
        let error = NatsConfig::from_url(url).expect_err("the scheme is not nats:// or tls://");
        assert_eq!(error.to_string(), format!("Invalid NATS URL: {shown}"));
        assert!(!format!("{error:?}").contains("tulip"), "{error:?}");
    }
}

#[test]
fn test_config_invalid_port() {
    let result = NatsConfig::from_url("nats://localhost:notaport");
    assert!(matches!(result, Err(NatsError::InvalidUrl(_))));
}

#[test]
fn test_config_invalid_empty_host() {
    let result = NatsConfig::from_url("nats://:4222");
    assert!(matches!(result, Err(NatsError::InvalidUrl(_))));
}

#[test]
fn test_nats_error_display() {
    assert_eq!(
        format!("{}", NatsError::Cancelled),
        "NATS operation cancelled"
    );
    assert_eq!(format!("{}", NatsError::Closed), "NATS connection closed");
    assert_eq!(format!("{}", NatsError::NotConnected), "NATS not connected");
    assert_eq!(
        format!("{}", NatsError::SubscriptionNotFound(42)),
        "NATS subscription not found: 42"
    );
    assert_eq!(
        format!("{}", NatsError::Server("auth error".to_string())),
        "NATS server error: auth error"
    );
    assert_eq!(
        format!("{}", NatsError::Protocol("parse error".to_string())),
        "NATS protocol error: parse error"
    );
    assert_eq!(
        format!("{}", NatsError::InvalidUrl("bad".to_string())),
        "Invalid NATS URL: bad"
    );
    assert_eq!(
        format!("{}", NatsError::InvalidAuth("bad auth".to_string())),
        "NATS invalid auth configuration: bad auth"
    );
}

#[test]
fn test_validate_nats_token_rejects_whitespace_and_controls() {
    assert!(validate_nats_token("foo.bar", "subject").is_ok());
    assert!(validate_nats_token("", "subject").is_err());
    assert!(validate_nats_token("foo bar", "subject").is_err());
    assert!(validate_nats_token("foo\r\nPUB x 1\r\nx", "subject").is_err());
    assert!(validate_nats_token("queue\tgroup", "queue group").is_err());
}

#[test]
fn test_validate_nats_publish_subject_rejects_wildcards_and_empty_tokens() {
    assert!(validate_nats_publish_subject("foo.bar", "subject").is_ok());
    assert!(validate_nats_publish_subject("_INBOX.123.abc", "subject").is_ok());
    assert!(validate_nats_publish_subject("foo.bar.>", "subject").is_err());
    assert!(validate_nats_publish_subject("*", "subject").is_err());
    assert!(validate_nats_publish_subject("foo.*", "subject").is_err());
    assert!(validate_nats_publish_subject("foo..bar", "subject").is_err());
}

#[test]
fn test_validate_nats_subscription_pattern_enforces_wildcard_grammar() {
    assert!(validate_nats_subscription_pattern("foo.bar", "subject").is_ok());
    assert!(validate_nats_subscription_pattern("foo.*", "subject").is_ok());
    assert!(validate_nats_subscription_pattern("foo.>", "subject").is_ok());
    assert!(validate_nats_subscription_pattern(">", "subject").is_ok());
    assert!(validate_nats_subscription_pattern("foo.>.bar", "subject").is_err());
    assert!(validate_nats_subscription_pattern("foo*>", "subject").is_err());
    assert!(validate_nats_subscription_pattern("foo..bar", "subject").is_err());
    assert!(validate_nats_subscription_pattern("foo.*.>.bar", "subject").is_err());
}

#[test]
fn test_subscription_matches_subject_exact_and_single_wildcard() {
    assert!(subscription_matches_subject("time.us.east", "time.us.east"));
    assert!(subscription_matches_subject("time.*.east", "time.us.east"));
    assert!(!subscription_matches_subject(
        "time.*.east",
        "time.us.east.atlanta"
    ));
    assert!(!subscription_matches_subject("time.*.east", "time.east"));
}

#[test]
fn test_subscription_matches_subject_tail_wildcard_requires_trailing_tokens() {
    assert!(subscription_matches_subject("time.>", "time.us"));
    assert!(subscription_matches_subject(
        "time.>",
        "time.us.east.atlanta"
    ));
    assert!(!subscription_matches_subject("time.>", "time"));
    assert!(subscription_matches_subject(">", "time.us"));
}

#[test]
fn test_subscription_matches_subject_rejects_invalid_wildcard_placements() {
    assert!(!subscription_matches_subject("time>.east", "time.us.east"));
    assert!(!subscription_matches_subject("time.>.east", "time.us.east"));
    assert!(!subscription_matches_subject("time.*east", "time.us.east"));
    assert!(!subscription_matches_subject("time.east", "time.*"));
}

#[test]
fn test_subscription_matches_subject_rejects_empty_tokens() {
    assert!(!subscription_matches_subject("time..east", "time.us.east"));
    assert!(!subscription_matches_subject(".time.east", "time.us.east"));
    assert!(!subscription_matches_subject("time.east", "time..east"));
    assert!(!subscription_matches_subject("time.east", "time.east."));
}

#[test]
fn test_random_suffix_format() {
    let cx: Cx = Cx::for_testing();
    let s1 = random_suffix(&cx);
    let s2 = random_suffix(&cx);
    // Verify format is correct (16 hex chars)
    assert_eq!(s1.len(), 16);
    assert!(s1.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(s2.len(), 16);
    assert!(s2.chars().all(|c| c.is_ascii_hexdigit()));
    // With deterministic entropy, successive calls should differ
    assert_ne!(s1, s2);
}

#[test]
fn test_server_info_parse_minimal() {
    let json = "{}";
    let info = ServerInfo::parse(json).expect("valid empty INFO JSON");
    assert_eq!(info.server_id, "");
    assert_eq!(info.max_payload, 0);
    assert!(!info.tls_required);
}

#[test]
fn test_server_info_parse_with_tls() {
    let json = r#"{"tls_required":true,"tls_available":true}"#;
    let info = ServerInfo::parse(json).expect("valid TLS INFO JSON");
    assert!(info.tls_required);
    assert!(info.tls_available);
}

#[test]
fn test_nats_config_default() {
    let config = NatsConfig::default();
    assert_eq!(config.host, "127.0.0.1");
    assert_eq!(config.port, 4222);
    assert!(config.user.is_none());
    assert!(config.password.is_none());
    assert!(config.token.is_none());
    assert!(config.user_jwt.is_none());
    assert!(config.nkey_seed.is_none());
    assert!(!config.verbose);
    assert!(!config.pedantic);
    assert_eq!(config.max_payload, 1_048_576);
    assert_eq!(config.request_timeout, Duration::from_secs(10));
}

#[test]
fn test_read_buffer_operations() {
    let mut buf = NatsReadBuffer::new();
    assert!(buf.available().is_empty());

    buf.extend(b"hello\r\n").unwrap();
    assert_eq!(buf.available(), b"hello\r\n");
    assert_eq!(buf.find_crlf(), Some(5));

    buf.consume(7);
    assert!(buf.available().is_empty());
}

#[test]
fn test_read_buffer_partial_crlf() {
    let mut buf = NatsReadBuffer::new();
    buf.extend(b"hello\r").unwrap();
    assert_eq!(buf.find_crlf(), None); // Incomplete CRLF

    buf.extend(b"\n").unwrap();
    assert_eq!(buf.find_crlf(), Some(5));
}

#[test]
fn test_nats_json_escape_c1_control() {
    // C1 control U+0080 is 2 bytes in UTF-8 (0xC2, 0x80).
    // Must emit a single \u0080 escape, not per-byte \u00c2\u0080.
    let input = "\u{0080}";
    let escaped = nats_json_escape(input);
    assert_eq!(escaped, "\\u0080");
}

#[test]
fn test_nats_json_escape_c0_control() {
    // C0 control U+0001 (SOH) is 1 byte in UTF-8.
    let escaped = nats_json_escape("\u{0001}");
    assert_eq!(escaped, "\\u0001");
}

#[test]
fn test_nats_json_escape_common_chars() {
    assert_eq!(nats_json_escape(r#"hello"world"#), r#"hello\"world"#);
    assert_eq!(nats_json_escape("back\\slash"), "back\\\\slash");
    assert_eq!(nats_json_escape("new\nline"), "new\\nline");
    assert_eq!(nats_json_escape("plain"), "plain");
}

// Pure data-type tests (wave 14 – CyanBarn)

#[test]
fn nats_error_display_all_variants() {
    assert!(
        NatsError::Io(io::Error::other("e"))
            .to_string()
            .contains("I/O error")
    );
    assert!(
        NatsError::Protocol("p".into())
            .to_string()
            .contains("protocol error")
    );
    assert!(
        NatsError::Server("s".into())
            .to_string()
            .contains("server error")
    );
    assert!(
        NatsError::InvalidUrl("bad://".into())
            .to_string()
            .contains("bad://")
    );
    assert!(
        NatsError::InvalidAuth("bad auth".into())
            .to_string()
            .contains("bad auth")
    );
    assert!(NatsError::Cancelled.to_string().contains("cancelled"));
    assert!(NatsError::Closed.to_string().contains("closed"));
    assert!(
        NatsError::SubscriptionNotFound(42)
            .to_string()
            .contains("42")
    );
    assert!(
        NatsError::NotConnected
            .to_string()
            .contains("not connected")
    );
}

#[test]
fn nats_error_debug() {
    let err = NatsError::Closed;
    let dbg = format!("{err:?}");
    assert!(dbg.contains("Closed"));
}

#[test]
fn nats_error_source_io() {
    let err = NatsError::Io(io::Error::other("disk"));
    assert!(std::error::Error::source(&err).is_some());
}

#[test]
fn nats_request_timeout_error_is_classified_as_timeout() {
    assert!(request_timeout_error().is_timeout());
}

#[test]
fn request_permission_errors_are_ignored_only_for_unrelated_quoted_subjects() {
    for error in [
        "Permissions Violation for Publish to \"events.denied\"",
        "Permissions Violation for Subscription to \"events.denied\"",
        "permissions violation for publish to \"svc.other\"",
    ] {
        assert!(
            request_error_is_unrelated(error, "svc.echo", "_INBOX.reply"),
            "unrelated permission denial must not fail the request: {error}"
        );
    }
    for error in [
        "Permissions Violation for Publish to \"svc.echo\"",
        "Permissions Violation for Subscription to \"_INBOX.reply\"",
        "Permissions Violation for Publish to svc.other",
        "Permissions Violation for Publish to \"svc.other\" trailing",
        "Permissions Violation for Publish to \"\"",
        "Permissions Violation for Publish to \"svc.\"quoted\"\"",
        "Maximum Subscriptions Exceeded",
        "Invalid Subject",
        "Authorization Violation",
        "Authentication Timeout",
    ] {
        assert!(
            !request_error_is_unrelated(error, "svc.echo", "_INBOX.reply"),
            "matching, ambiguous and fatal refusals must remain errors: {error}"
        );
    }
}

#[test]
fn request_enforces_timeout_while_socket_reads_are_pending() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");
        stream
                .write_all(
                    b"INFO {\"server_id\":\"id\",\"server_name\":\"test\",\"version\":\"2.10.0\",\"proto\":1,\"max_payload\":1048576}\r\n",
                )
                .expect("write INFO");
        stream.flush().expect("flush INFO");

        let mut reader = BufReader::new(stream);
        let connect = read_protocol_line(&mut reader);
        assert!(
            connect.starts_with("CONNECT "),
            "unexpected CONNECT: {connect:?}"
        );

        let subscribe = read_protocol_line(&mut reader);
        assert!(
            subscribe.starts_with("SUB _INBOX."),
            "unexpected SUB: {subscribe:?}"
        );

        let publish = read_protocol_line(&mut reader);
        assert!(
            publish.starts_with("PUB svc.echo _INBOX."),
            "unexpected PUB: {publish:?}"
        );

        let payload_len = parse_pub_payload_len(&publish);
        let mut payload = vec![0_u8; payload_len + 2];
        reader
            .read_exact(&mut payload)
            .expect("read request payload");
        assert_eq!(&payload[..payload_len], b"ping");
        assert_eq!(&payload[payload_len..], b"\r\n");

        read_protocol_line(&mut reader)
    });

    run_test_with_cx(|cx| async move {
        let config = NatsConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            request_timeout: Duration::from_millis(100),
            ..Default::default()
        };

        assert_completes_within(
                Duration::from_secs(2),
                "nats request timeout enforcement",
                move || {
                    let config = config.clone();
                    Box::pin(async move {
                        let mut client = NatsClient::connect_with_config(&cx, config)
                            .await
                            .expect("connect to test server");
                        let err = client
                            .request(&cx, "svc.echo", b"ping")
                            .await
                            .expect_err("request must time out");
                        assert!(
                            matches!(err, NatsError::Io(ref io_err) if io_err.kind() == io::ErrorKind::TimedOut),
                            "expected timed out I/O error, got {err:?}"
                        );
                        assert!(err.is_timeout(), "expected timeout classification");
                    })
                },
            )
            .await;
    });

    let unsubscribe = server.join().expect("server join");
    assert!(
        unsubscribe.starts_with("UNSUB "),
        "timeout cleanup must unsubscribe, got {unsubscribe:?}"
    );
}

#[test]
fn publish_request_with_headers_rejects_oversize_headers_before_wire_write_uu9ayc() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept client");
        stream
            .set_read_timeout(Some(Duration::from_millis(250)))
            .expect("set read timeout");
        let mut reader = BufReader::new(stream);
        read_optional_protocol_line(&mut reader)
    });

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect client");
        let state = Arc::new(SharedState::new());
        *state.server_info.lock() = Some(ServerInfo {
            headers: true,
            max_payload: 32,
            ..ServerInfo::default()
        });
        let mut client = NatsConnection {
            config: NatsConfig {
                max_payload: 32,
                ..Default::default()
            },
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state,
            next_sid: AtomicU64::new(1),
            connected: true,
            tls_required_on_connect: false,
        };

        let err = client
            .publish_request_with_headers(
                &cx,
                "svc.echo",
                "_INBOX.reply",
                &[("Nats-Msg-Id", b"1234567890abcdef")],
                b"",
            )
            .await
            .expect_err("oversize headers must fail closed");
        match err {
            NatsError::Protocol(msg) => {
                assert_eq!(msg, "NATS header block too large: 43 > 32");
            }
            other => panic!("expected Protocol error, got {other:?}"),
        }
    });

    let wire = server.join().expect("server join");
    assert!(
        wire.is_none(),
        "oversize headers must not emit HPUB bytes, got {wire:?}"
    );
}

#[test]
fn unsubscribe_on_disconnected_client_skips_wire_write() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept client");
        stream
            .set_read_timeout(Some(Duration::from_millis(250)))
            .expect("set read timeout");
        let mut reader = BufReader::new(stream);
        read_optional_protocol_line(&mut reader)
    });

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect client");
        let state = Arc::new(SharedState::new());
        let sid = 41;
        let (tx, _rx) = mpsc::channel(8);
        state.subscriptions.lock().insert(
            sid,
            SubscriptionState {
                subject: "svc.echo".to_string(),
                queue_group: None,
                sender: tx,
                loss: Arc::new(SubscriptionLoss::default()),
            },
        );

        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::clone(&state),
            next_sid: AtomicU64::new(1),
            connected: false,
            tls_required_on_connect: false,
        };

        let err = client
            .unsubscribe(&cx, sid)
            .await
            .expect_err("disconnected unsubscribe must fail closed");
        assert!(matches!(err, NatsError::NotConnected));
        assert!(
            !state.subscriptions.lock().contains_key(&sid),
            "local subscription must still be removed"
        );
    });

    let line = server.join().expect("server join");
    assert!(
        line.is_none(),
        "disconnected unsubscribe must not emit UNSUB, got {line:?}"
    );
}

#[test]
fn received_reply_survives_unsubscribe_cleanup_failure_ne8jdw() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept client");
        stream
            .set_read_timeout(Some(Duration::from_millis(250)))
            .expect("set read timeout");
        let mut reader = BufReader::new(stream);
        read_optional_protocol_line(&mut reader)
    });

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect client");
        let state = Arc::new(SharedState::new());
        let sid = 42;
        let (tx, _rx) = mpsc::channel(8);
        state.subscriptions.lock().insert(
            sid,
            SubscriptionState {
                subject: "_INBOX.reply".to_string(),
                queue_group: None,
                sender: tx,
                loss: Arc::new(SubscriptionLoss::default()),
            },
        );
        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::clone(&state),
            next_sid: AtomicU64::new(1),
            connected: false,
            tls_required_on_connect: false,
        };
        let message = Message {
            subject: "_INBOX.reply".to_string(),
            sid,
            reply_to: None,
            headers: None,
            payload: b"completed".to_vec(),
        };

        let reply = client
            .finalize_request_reply(&cx, sid, message, timeout_now(&cx))
            .await
            .expect("cleanup failure must not replace a completed reply");
        assert_eq!(reply.payload, b"completed");
        assert!(state.subscriptions.lock().is_empty());
        assert!(!client.connected);
    });

    let line = server.join().expect("server join");
    assert!(
        line.is_none(),
        "failed cleanup on a disconnected client must not emit wire bytes"
    );
}

#[test]
fn ping_on_disconnected_client_skips_wire_write() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept client");
        stream
            .set_read_timeout(Some(Duration::from_millis(250)))
            .expect("set read timeout");
        let mut reader = BufReader::new(stream);
        read_optional_protocol_line(&mut reader)
    });

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect client");
        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::new(SharedState::new()),
            next_sid: AtomicU64::new(1),
            connected: false,
            tls_required_on_connect: false,
        };

        let err = client
            .ping(&cx)
            .await
            .expect_err("disconnected ping must fail closed");
        assert!(matches!(err, NatsError::NotConnected));
    });

    let line = server.join().expect("server join");
    assert!(
        line.is_none(),
        "disconnected ping must not emit wire bytes, got {line:?}"
    );
}

/// br-asupersync-messaging-client-audit-k6pxks item 8: the `PONG` that
/// answers an earlier keepalive `PING` is not `ping()`'s own. `ping()`
/// returns on the second one, after the message the server sent between
/// them, so the publish-then-ping flush still covers what came before it.
#[test]
fn ping_waits_past_the_pong_of_an_earlier_keepalive_ping_k6pxks() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept client");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        let mut reader = BufReader::new(stream);
        let lines: Vec<String> = (0..3)
            .map(|_| read_protocol_line(&mut reader).trim_end().to_string())
            .collect();
        reader
            .get_mut()
            .write_all(b"PONG\r\nMSG svc.flush 1 5\r\nafter\r\nPONG\r\n")
            .expect("write both PONGs");
        reader.get_mut().flush().expect("flush both PONGs");
        let _ = read_optional_protocol_line(&mut reader);
        lines
    });

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect client");
        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::new(SharedState::new()),
            next_sid: AtomicU64::new(1),
            connected: true,
            tls_required_on_connect: false,
        };

        let mut flushed = client.subscribe(&cx, "svc.flush").await.expect("subscribe");
        client
            .send_keepalive_ping(&cx)
            .await
            .expect("keepalive PING");
        client.ping(&cx).await.expect("ping");
        assert_eq!(
            client.state.pongs.load(Ordering::Acquire),
            2,
            "ping returned on the keepalive's PONG"
        );
        assert_eq!(client.unanswered_pings(), 0);
        let message = flushed
            .try_next()
            .expect("the message between the two PONGs is dispatched first");
        assert_eq!(message.payload, b"after");
        assert!(client.connected);
    });

    let lines = server.join().expect("server join");
    assert_eq!(lines, ["SUB svc.flush 1", "PING", "PING"]);
}

#[test]
fn process_ping_write_failure_marks_client_disconnected() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let (close_tx, close_rx) = std_mpsc::channel();
    let (closed_tx, closed_rx) = std_mpsc::channel();

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept client");
        close_rx.recv().expect("close signal");
        SockRef::from(&stream)
            .set_linger(Some(Duration::ZERO))
            .expect("force reset on close");
        drop(stream);
        closed_tx.send(()).expect("closed ack");
    });

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect client");
        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::new(SharedState::new()),
            next_sid: AtomicU64::new(1),
            connected: true,
            tls_required_on_connect: false,
        };

        client.read_buf.extend(b"PING\r\n").expect("buffer ping");
        close_tx.send(()).expect("signal close");
        closed_rx.recv().expect("server closed");
        thread::sleep(Duration::from_millis(20));

        let err = client
            .process(&cx)
            .await
            .expect_err("PONG write must fail against reset peer");
        assert!(
            matches!(err, NatsError::Io(_)),
            "expected I/O error, got {err:?}"
        );
        assert!(
            !client.connected,
            "client must remain disconnected after failed PONG write"
        );

        let follow_up = client
            .publish(&cx, "svc.echo", b"ping")
            .await
            .expect_err("fail-closed client must reject follow-up publish");
        assert!(matches!(follow_up, NatsError::NotConnected));
    });

    server.join().expect("server join");
}

#[test]
fn request_ping_write_failure_cleans_up_temporary_subscription() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept client");
        let mut reader = BufReader::new(stream);

        let subscribe = read_protocol_line(&mut reader);
        assert!(
            subscribe.starts_with("SUB _INBOX."),
            "unexpected SUB: {subscribe:?}"
        );

        let publish = read_protocol_line(&mut reader);
        assert!(
            publish.starts_with("PUB svc.echo _INBOX."),
            "unexpected PUB: {publish:?}"
        );

        let payload_len = parse_pub_payload_len(&publish);
        let mut payload = vec![0_u8; payload_len + 2];
        reader
            .read_exact(&mut payload)
            .expect("read request payload");
        assert_eq!(&payload[..payload_len], b"ping");
        assert_eq!(&payload[payload_len..], b"\r\n");

        let stream = reader.into_inner();
        SockRef::from(&stream)
            .set_linger(Some(Duration::ZERO))
            .expect("force reset on close");
        drop(stream);
    });

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect client");
        let state = Arc::new(SharedState::new());
        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::clone(&state),
            next_sid: AtomicU64::new(1),
            connected: true,
            tls_required_on_connect: false,
        };

        client.read_buf.extend(b"PING\r\n").expect("buffer ping");

        let err = client
            .request(&cx, "svc.echo", b"ping")
            .await
            .expect_err("request must fail when PONG write fails");
        assert!(
            matches!(err, NatsError::Io(_)),
            "expected I/O error, got {err:?}"
        );
        assert!(
            state.subscriptions.lock().is_empty(),
            "temporary request inbox subscription must be cleaned up after PONG write failure"
        );
        assert!(
            !client.connected,
            "client must remain disconnected after failed PONG write"
        );
    });

    server.join().expect("server join");
}

#[test]
fn nats_error_source_none_for_others() {
    assert!(std::error::Error::source(&NatsError::Cancelled).is_none());
    assert!(std::error::Error::source(&NatsError::Closed).is_none());
    assert!(std::error::Error::source(&NatsError::NotConnected).is_none());
}

#[test]
fn nats_error_from_io() {
    let io_err = io::Error::other("net");
    let err: NatsError = NatsError::from(io_err);
    assert!(matches!(err, NatsError::Io(_)));
}

#[test]
fn nats_config_debug_clone() {
    let cfg = NatsConfig::default();
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("NatsConfig"));

    let cloned = cfg;
    assert_eq!(cloned.host, "127.0.0.1");
    assert_eq!(cloned.port, 4222);
}

#[test]
fn nats_config_from_url_with_creds() {
    let cfg = NatsConfig::from_url("nats://user:pass@myhost:4223").unwrap();
    assert_eq!(cfg.host, "myhost");
    assert_eq!(cfg.port, 4223);
    assert_eq!(cfg.user, Some("user".into()));
    assert_eq!(cfg.password, Some("pass".into()));
}

#[test]
fn nats_config_from_url_with_token() {
    let cfg = NatsConfig::from_url("nats://mytoken@server:4222").unwrap();
    assert_eq!(cfg.token, Some("mytoken".into()));
    assert!(cfg.user.is_none());
}

#[test]
fn nats_config_from_url_host_only() {
    let cfg = NatsConfig::from_url("nats://myhost").unwrap();
    assert_eq!(cfg.host, "myhost");
    assert_eq!(cfg.port, 4222); // default
}

#[test]
fn nats_config_from_url_invalid_scheme() {
    assert!(NatsConfig::from_url("http://localhost").is_err());
}

#[test]
fn message_debug_clone() {
    let msg = Message {
        subject: "foo.bar".into(),
        sid: 1,
        reply_to: Some("_INBOX.123".into()),
        headers: None,
        payload: b"hello".to_vec(),
    };
    let dbg = format!("{msg:?}");
    assert!(dbg.contains("foo.bar"));
    assert!(dbg.contains("_INBOX"));

    let cloned = msg;
    assert_eq!(cloned.subject, "foo.bar");
    assert_eq!(cloned.sid, 1);
    assert_eq!(cloned.payload, b"hello");
}

#[test]
fn message_no_reply() {
    let msg = Message {
        subject: "test".into(),
        sid: 0,
        reply_to: None,
        headers: None,
        payload: vec![],
    };
    assert!(msg.reply_to.is_none());
    assert!(msg.payload.is_empty());
}

#[test]
fn nats_pubsub_event_snapshot_scrubbed() {
    let msg = Message {
        subject: "svc.echo".into(),
        sid: 7,
        reply_to: Some("_INBOX.42.reply".into()),
        headers: None,
        payload: b"{\"event\":\"published\",\"seq\":12}".to_vec(),
    };

    insta::assert_json_snapshot!("nats_pubsub_event_scrubbed", message_event_snapshot(&msg));
}

#[test]
fn parse_hmsg_preserves_header_block_and_payload_72u8k4() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept client");
        drop(stream);
    });

    run_test_with_cx(|_cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect client");
        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::new(SharedState::new()),
            next_sid: AtomicU64::new(1),
            connected: true,
            tls_required_on_connect: false,
        };

        let headers = b"NATS/1.0\r\nFoo: bar\r\n\r\n";
        let payload = b"hello";
        let frame = format!(
            "HMSG headers.test 789 {} {}\r\n",
            headers.len(),
            headers.len() + payload.len()
        );
        client
            .read_buf
            .extend(frame.as_bytes())
            .expect("buffer HMSG header");
        client.read_buf.extend(headers).expect("buffer headers");
        client.read_buf.extend(payload).expect("buffer payload");
        client.read_buf.extend(b"\r\n").expect("buffer terminator");

        let parsed = client
            .try_parse_message()
            .expect("parse HMSG")
            .expect("complete HMSG frame");
        let NatsMessage::Msg(message) = parsed else {
            panic!("expected HMSG to parse as Msg");
        };

        assert_eq!(message.subject, "headers.test");
        assert_eq!(message.sid, 789);
        assert!(message.reply_to.is_none());
        assert_eq!(message.headers.as_deref(), Some(headers.as_slice()));
        assert_eq!(message.payload, payload);
    });

    server.join().expect("server join");
}

/// nats-server 2.10 sends the no-responders status as a bare
/// `NATS/1.0 503` line with no Description header (observed against the
/// real server); the client must still name the condition.
#[test]
fn reply_status_error_names_no_responders_for_bare_503_header() {
    let message = Message {
        subject: "_INBOX.2".into(),
        sid: 2,
        reply_to: None,
        headers: Some(b"NATS/1.0 503\r\n\r\n".to_vec()),
        payload: Vec::new(),
    };

    let err = NatsConnection::reply_status_error(&message)
        .expect("bare 503 status reply must surface as error");
    match err {
        NatsError::Server(message) => {
            assert_eq!(message, "status 503: No Responders");
        }
        other => panic!("expected server error, got {other:?}"),
    }

    // Planted negative: an unknown bare code keeps the numeric fallback
    // and is not relabelled.
    let unknown = Message {
        subject: "_INBOX.3".into(),
        sid: 3,
        reply_to: None,
        headers: Some(b"NATS/1.0 599\r\n\r\n".to_vec()),
        payload: Vec::new(),
    };
    match NatsConnection::reply_status_error(&unknown).expect("599 must surface as error") {
        NatsError::Server(message) => assert_eq!(message, "status 599: status 599"),
        other => panic!("expected server error, got {other:?}"),
    }
}

#[test]
fn reply_status_error_surfaces_no_responders_hmsg_72u8k4() {
    let message = Message {
        subject: "_INBOX.1".into(),
        sid: 1,
        reply_to: None,
        headers: Some(b"NATS/1.0\r\nStatus: 503\r\nDescription: No Responders\r\n\r\n".to_vec()),
        payload: Vec::new(),
    };

    let err = NatsConnection::reply_status_error(&message)
        .expect("empty status-only HMSG reply must surface as error");
    match err {
        NatsError::Server(message) => {
            assert!(
                message.contains("503"),
                "expected status code, got {message}"
            );
            assert!(
                message.contains("No Responders"),
                "expected server description, got {message}"
            );
        }
        other => panic!("expected server error, got {other:?}"),
    }
}

#[test]
fn parse_hmsg_accepts_nats_status_line_header_block_6xjxd7() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept client");
        drop(stream);
    });

    run_test_with_cx(|_cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect client");
        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::new(SharedState::new()),
            next_sid: AtomicU64::new(1),
            connected: true,
            tls_required_on_connect: false,
        };

        let headers = b"NATS/1.0 408 Request Timeout\r\n\r\n";
        let frame = format!("HMSG _INBOX.1 42 {} {}\r\n", headers.len(), headers.len());
        client
            .read_buf
            .extend(frame.as_bytes())
            .expect("buffer HMSG status header");
        client.read_buf.extend(headers).expect("buffer headers");
        client.read_buf.extend(b"\r\n").expect("buffer terminator");

        let parsed = client
            .try_parse_message()
            .expect("parse status HMSG")
            .expect("complete status HMSG frame");
        let NatsMessage::Msg(message) = parsed else {
            panic!("expected status HMSG to parse as Msg");
        };

        assert_eq!(message.subject, "_INBOX.1");
        assert_eq!(message.sid, 42);
        assert!(message.payload.is_empty());
        assert_eq!(message.headers.as_deref(), Some(headers.as_slice()));

        let err = NatsConnection::reply_status_error(&message)
            .expect("status-line HMSG reply must surface as server error");
        match err {
            NatsError::Server(message) => {
                assert!(
                    message.contains("408"),
                    "expected status code, got {message}"
                );
                assert!(
                    message.contains("Request Timeout"),
                    "expected status description, got {message}"
                );
            }
            other => panic!("expected server error, got {other:?}"),
        }
    });

    server.join().expect("server join");
}

#[test]
fn server_info_default() {
    let info = ServerInfo::default();
    assert!(info.server_id.is_empty());
    assert!(info.server_name.is_empty());
    assert!(info.version.is_empty());
    assert_eq!(info.proto, 0);
    assert_eq!(info.max_payload, 0);
    assert!(!info.tls_required);
    assert!(!info.tls_available);
    assert!(info.connect_urls.is_empty());
}

#[test]
fn server_info_debug_clone() {
    let info = ServerInfo {
        server_id: "test-id".into(),
        ..Default::default()
    };
    let dbg = format!("{info:?}");
    assert!(dbg.contains("ServerInfo"));

    let cloned = info;
    assert_eq!(cloned.server_id, "test-id");
}

#[test]
fn server_info_parse_full() {
    let json = r#"{"server_id":"abc","server_name":"srv","version":"2.10","proto":1,"max_payload":1048576}"#;
    let info = ServerInfo::parse(json).expect("valid INFO JSON");
    assert_eq!(info.server_id, "abc");
    assert_eq!(info.server_name, "srv");
    assert_eq!(info.version, "2.10");
    assert_eq!(info.proto, 1);
    assert_eq!(info.max_payload, 1_048_576);
}

#[test]
fn server_info_parse_empty() {
    let info = ServerInfo::parse("{}").expect("valid empty INFO JSON");
    assert!(info.server_id.is_empty());
    assert_eq!(info.proto, 0);
}

#[test]
fn server_info_parse_rejects_malformed_json() {
    let err = ServerInfo::parse(r#"{"server_id":"abc""#)
        .expect_err("malformed INFO JSON must fail closed");
    assert!(
        matches!(err, NatsError::Protocol(ref message) if message.contains("malformed INFO JSON")),
        "expected malformed INFO protocol error, got {err:?}"
    );
}

#[test]
fn server_info_parse_rejects_non_object_json() {
    let err = ServerInfo::parse("[]").expect_err("INFO JSON must be an object");
    assert!(
        matches!(err, NatsError::Protocol(ref message) if message.contains("expected object")),
        "expected non-object INFO protocol error, got {err:?}"
    );
}

#[test]
fn nats_config_debug_clone_default() {
    let cfg = NatsConfig::default();
    let cloned = cfg.clone();
    assert_eq!(cloned.host, "127.0.0.1");
    assert_eq!(cloned.port, 4222);
    assert!(!cloned.verbose);
    assert!(!cloned.pedantic);
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("NatsConfig"));
}

#[test]
fn server_info_debug_clone_default() {
    let info = ServerInfo::default();
    assert!(info.server_id.is_empty());
    assert_eq!(info.proto, 0);
    assert!(!info.tls_required);
    let cloned = info.clone();
    assert_eq!(cloned.max_payload, 0);
    let dbg = format!("{info:?}");
    assert!(dbg.contains("ServerInfo"));
}

// ====================================================================
// T6.7 Hardening tests
// ====================================================================

#[test]
fn test_max_read_buffer_constant() {
    assert_eq!(DEFAULT_MAX_READ_BUFFER, 8 * 1024 * 1024);
}

#[test]
fn test_read_buffer_rejects_oversized() {
    let mut buf = NatsReadBuffer::new();
    let big = vec![0u8; DEFAULT_MAX_READ_BUFFER + 1];
    let err = buf.extend(&big).unwrap_err();
    assert!(matches!(err, NatsError::Protocol(_)));
}

#[test]
fn test_read_buffer_accepts_max() {
    let mut buf = NatsReadBuffer::new();
    let data = vec![0u8; DEFAULT_MAX_READ_BUFFER];
    buf.extend(&data).unwrap();
    assert_eq!(buf.available().len(), DEFAULT_MAX_READ_BUFFER);
}

#[test]
fn test_read_buffer_consumed_data_not_counted() {
    let mut buf = NatsReadBuffer::new();
    // Fill to near max
    let data = vec![0u8; DEFAULT_MAX_READ_BUFFER - 100];
    buf.extend(&data).unwrap();
    // Consume most of it
    buf.consume(DEFAULT_MAX_READ_BUFFER - 200);
    // Now should be able to add more
    let more = vec![0u8; 200];
    buf.extend(&more).unwrap();
}

#[test]
fn test_read_buffer_consume_clamps_when_over_consumed() {
    let mut buf = NatsReadBuffer::new();
    buf.extend(b"abc").unwrap();
    buf.consume(usize::MAX);
    assert!(buf.available().is_empty());

    // Buffer remains usable after an oversized consume request.
    buf.extend(b"xy").unwrap();
    assert_eq!(buf.available(), b"xy");
}

#[test]
fn test_config_max_payload_default() {
    let config = NatsConfig::default();
    assert_eq!(config.max_payload, 1_048_576);
}

#[test]
fn test_server_info_parse_max_payload() {
    let json = r#"{"max_payload":524288}"#;
    let info = ServerInfo::parse(json).expect("valid max_payload INFO JSON");
    assert_eq!(info.max_payload, 524_288);
}

#[test]
fn test_validate_nats_token_accepts_valid_queue_group_token() {
    assert!(validate_nats_token("workers.v1", "queue group").is_ok());
}

#[test]
fn test_validate_nats_token_rejects_empty() {
    assert!(validate_nats_token("", "subject").is_err());
}

#[test]
fn test_validate_nats_token_rejects_newline_injection() {
    // A subject with \r\nPUB would inject a second command
    assert!(validate_nats_token("foo\r\nPUB evil 0\r\n", "subject").is_err());
}

#[test]
fn test_validate_nats_token_rejects_oversized_subject() {
    let oversized = "a".repeat(MAX_NATS_SUBJECT_BYTES + 1);
    let err = validate_nats_token(&oversized, "subject").unwrap_err();
    match err {
        NatsError::Protocol(message) => {
            assert!(message.contains("exceeds"));
            assert!(message.contains("4096-byte"));
        }
        other => panic!("expected protocol error, got {other:?}"),
    }
}

#[test]
fn test_validate_nats_token_rejects_tab() {
    assert!(validate_nats_token("foo\tbar", "queue").is_err());
}

#[test]
fn test_parse_publish_subject_rejects_oversized_subject() {
    let oversized = "a".repeat(MAX_NATS_SUBJECT_BYTES + 1);
    assert!(parse_publish_subject(&oversized).is_none());
}

#[test]
fn test_nats_json_escape_empty() {
    assert_eq!(nats_json_escape(""), "");
}

#[test]
fn test_nats_json_escape_tab_and_cr() {
    assert_eq!(nats_json_escape("\t"), "\\t");
    assert_eq!(nats_json_escape("\r"), "\\r");
}

#[test]
fn test_server_info_escapes_negatives_and_missing_flags() {
    let info = ServerInfo::parse(r#"{"server_name":"val\"ue","max_payload":-42,"proto":-1}"#)
        .expect("valid INFO");
    assert_eq!(info.server_name, "val\"ue");
    assert_eq!(info.max_payload, 0, "a negative max_payload is not a size");
    assert_eq!(info.proto, -1);
    assert!(!info.tls_required, "a missing flag stays false");
    assert!(!info.headers);
}

#[test]
fn test_config_from_url_ipv6_default_port() {
    let config = NatsConfig::from_url("nats://[::1]").unwrap();
    assert_eq!(config.host, "[::1]");
    assert_eq!(config.port, 4222);
}

#[test]
fn test_config_from_url_ipv6_invalid() {
    let result = NatsConfig::from_url("nats://[::1");
    assert!(matches!(result, Err(NatsError::InvalidUrl(_))));
}

#[test]
fn handle_pending_messages_propagates_server_error() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept client");
        drop(stream);
    });

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect client");
        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::new(SharedState::new()),
            next_sid: AtomicU64::new(1),
            connected: true,
            tls_required_on_connect: false,
        };

        client
            .read_buf
            .extend(b"-ERR 'Permissions Violation'\r\n")
            .expect("buffer server error");

        let err = client
            .handle_pending_messages(&cx)
            .await
            .expect_err("server -ERR must propagate as error");
        assert!(
            matches!(&err, NatsError::Server(msg) if msg.contains("Permissions Violation")),
            "expected server error with permissions message, got {err:?}"
        );
    });

    server.join().expect("server join");
}

#[test]
fn server_errors_that_keep_the_connection_are_anchored_and_unknown_ones_are_fatal() {
    for kept in [
        "Permissions Violation for Subscription to \"events.denied\"",
        "Permissions Violation for Subscription to \"orders.*\" using queue \"workers\"",
        "Permissions Violation for Publish to \"events.denied\"",
        "Permissions Violation for Publish with Reply of \"_INBOX.x\"",
        "permissions violation for subscription to foo",
        "Maximum Subscriptions Exceeded",
        "Invalid Subject",
        "Invalid Publish Subject",
    ] {
        assert!(server_error_keeps_connection(kept), "{kept}");
    }
    for fatal in [
        "Authorization Violation",
        "Authentication Timeout",
        "Stale Connection",
        "Maximum Connections Exceeded",
        "Maximum Payload Violation",
        "Unknown Protocol Operation",
        "Slow Consumer",
        "Permissions Violation",
        "Expected Permissions Violation for Publish to \"x\"",
        "Invalid Subject Foo",
        "",
    ] {
        assert!(!server_error_keeps_connection(fatal), "{fatal}");
    }
}

#[test]
fn malformed_server_frame_poisoning_disconnects_client_ne8jdw() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut byte = [0_u8; 1];
        stream.read(&mut byte).expect("observe client shutdown")
    });

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect client");
        let mut client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::new(SharedState::new()),
            next_sid: AtomicU64::new(1),
            connected: true,
            tls_required_on_connect: false,
        };
        client
            .read_buf
            .extend(b"PING invalid\r\n")
            .expect("buffer malformed frame");

        let err = client
            .process(&cx)
            .await
            .expect_err("malformed server frame must fail closed");
        assert!(matches!(err, NatsError::Protocol(_)));
        assert!(!client.connected, "protocol error must poison connection");

        let follow_up = client
            .process(&cx)
            .await
            .expect_err("poisoned connection must reject later processing");
        assert!(matches!(follow_up, NatsError::NotConnected));
    });

    assert_eq!(server.join().expect("server join"), 0);
}

#[test]
fn dropping_client_terminates_subscription_receivers_ne8jdw() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut byte = [0_u8; 1];
        stream.read(&mut byte).expect("observe client shutdown")
    });

    run_test_with_cx(|cx| async move {
        let stream = TcpStream::connect(format!("{addr}"))
            .await
            .expect("connect client");
        let state = Arc::new(SharedState::new());
        let sid = 73;
        let (tx, rx) = mpsc::channel(8);
        let loss = Arc::new(SubscriptionLoss::default());
        state.subscriptions.lock().insert(
            sid,
            SubscriptionState {
                subject: "events.lifecycle".to_string(),
                queue_group: None,
                sender: tx,
                loss: Arc::clone(&loss),
            },
        );
        let mut subscription = Subscription {
            sid,
            subject: "events.lifecycle".to_string(),
            rx,
            state: Arc::clone(&state),
            loss,
            reported_dropped_messages: 0,
        };
        let client = NatsConnection {
            config: NatsConfig::default(),
            connect_policy: NatsConnectPolicy::default(),
            server_pool: None,
            stream: stream.into(),
            read_buf: NatsReadBuffer::new(),
            state: Arc::clone(&state),
            next_sid: AtomicU64::new(1),
            connected: true,
            tls_required_on_connect: false,
        };

        drop(client);

        assert!(state.closed.load(Ordering::Acquire));
        assert!(state.subscriptions.lock().is_empty());
        assert!(
            subscription
                .next(&cx)
                .await
                .expect("subscription close result")
                .is_none(),
            "dropping the client must terminate subscription receivers"
        );
    });

    assert_eq!(server.join().expect("server join"), 0);
}

#[test]
fn nats_connect_confirmation_counts_confirmation_ping_in_pings_sent() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        stream
            .write_all(b"INFO {\"server_id\":\"confirm-pin\",\"max_payload\":1048576}\r\n")
            .expect("send INFO");
        let mut reader = BufReader::new(stream);
        let connect_line = read_protocol_line(&mut reader);
        assert!(connect_line.starts_with("CONNECT "));
        let ping_line = read_protocol_line(&mut reader);
        assert_eq!(ping_line.trim_end(), "PING");
        reader.get_mut().write_all(b"PONG\r\n").expect("send PONG");
        reader.get_mut().flush().expect("flush PONG");
    });

    run_test_with_cx(|cx| async move {
        let config = NatsConfig::from_url(&format!("nats://{addr}")).expect("config");
        let policy = NatsConnectPolicy::new()
            .with_connect_confirmation(true)
            .with_keepalive(NatsKeepalive::disabled());
        let mut tls_floor = false;
        let conn = NatsConnection::connect_with_policy(&cx, config, policy, &mut tls_floor)
            .await
            .expect("connect with confirmation");

        assert_eq!(
            conn.state.pings_sent.load(Ordering::Acquire),
            1,
            "confirmation PING must increment pings_sent"
        );
        assert_eq!(
            conn.state.pongs.load(Ordering::Acquire),
            1,
            "confirmation PONG must increment pongs"
        );
        assert_eq!(
            conn.unanswered_pings(),
            0,
            "confirmed connection must have 0 unanswered pings"
        );
    });

    server.join().expect("server join");
}


mod bounded_request_subscription_tests {
    use super::*;
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    fn owner_clock() -> (Cx, Arc<VirtualClock>, TimerDriverHandle) {
        let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(100)));
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let owner = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(71, 0),
            Budget::INFINITE,
            None,
            None,
            None,
            Some(timer.clone()),
            None,
        );
        (owner, clock, timer)
    }

    #[test]
    fn request_subscription_deadline_covers_admission_and_queued_dispatch() {
        for admission_blocked in [false, true] {
            let (owner, clock, timer) = owner_clock();
            let (driver, foreign_clock, foreign_timer) = owner_clock();
            foreign_clock.advance_to(Time::from_secs(10_000));
            let _current = Cx::set_current(Some(driver.clone()));
            let (commands, mut queued) = mpsc::channel(1);
            if admission_blocked {
                let (reply, _response) = oneshot::channel();
                assert!(
                    commands
                        .try_send(NatsSupervisorCommand::Ping {
                            cx: owner.clone(),
                            reply,
                        })
                        .is_ok()
                );
            }
            let state = Arc::new(SharedState::new());
            let mut client = NatsClient {
                config: NatsConfig::default(),
                state: Arc::clone(&state),
                mode: NatsClientMode::Supervised(NatsSupervisor {
                    commands,
                    task: None,
                }),
            };
            let deadline = Time::from_secs(100) + Duration::from_millis(100);
            let mut request = Box::pin(client.request_subscription_until(
                &owner,
                "pull.service",
                b"{}",
                4,
                deadline,
            ));
            let mut task = std::task::Context::from_waker(Waker::noop());
            assert!(request.as_mut().poll(&mut task).is_pending());
            let command = if admission_blocked {
                None
            } else {
                Some(queued.try_recv().expect("admitted bounded setup"))
            };
            assert_eq!(timer.next_deadline(), Some(deadline));
            assert!(foreign_timer.is_empty());
            foreign_clock.advance_to(Time::from_secs(20_000));
            assert_eq!(foreign_timer.process_timers(), 0);
            assert!(request.as_mut().poll(&mut task).is_pending());
            clock.advance_to(deadline + Duration::from_nanos(1));
            assert_eq!(timer.process_timers(), 1);
            let Poll::Ready(Err(error)) = request.as_mut().poll(&mut task) else {
                panic!("setup queue wait must spend its original deadline");
            };
            assert!(error.is_timeout());
            drop(request);
            if let Some(NatsSupervisorCommand::RequestSubscription {
                deadline: queued_deadline,
                reply,
                ..
            }) = command
            {
                assert_eq!(queued_deadline.at, deadline);
                assert!(!queued_deadline.try_start());
                assert!(reply.is_closed());
            } else {
                assert!(admission_blocked);
                assert!(matches!(
                    queued.try_recv(),
                    Ok(NatsSupervisorCommand::Ping { .. })
                ));
            }
            assert!(matches!(queued.try_recv(), Err(mpsc::RecvError::Empty)));
            assert!(state.subscriptions.lock().is_empty());
            assert!(!owner.is_cancel_requested());
            assert!(timer.is_empty());
            assert!(foreign_timer.is_empty());
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
            assert!(driver.inner.read().cancel_waker_registrations.is_empty());
        }
    }

    #[derive(Clone, Copy)]
    enum RetirementStop {
        Unpolled,
        AdmissionTimeout,
        QueuedTimeout,
        QueuedDrop,
    }

    #[test]
    fn retirement_lease_survives_unpolled_unadmitted_and_expired_queued_calls() {
        for stop in [
            RetirementStop::Unpolled,
            RetirementStop::AdmissionTimeout,
            RetirementStop::QueuedTimeout,
            RetirementStop::QueuedDrop,
        ] {
            let (owner, clock, timer) = owner_clock();
            let (mut connection, subscription) = subscription_event_fixture(1);
            let state = Arc::clone(&connection.state);
            state.supervised.store(true, Ordering::Release);
            state.connected.store(true, Ordering::Release);
            let (commands, mut queued) = mpsc::channel(1);
            if matches!(stop, RetirementStop::AdmissionTimeout) {
                let (reply, _response) = oneshot::channel();
                assert!(
                    commands
                        .try_send(NatsSupervisorCommand::Ping {
                            cx: owner.clone(),
                            reply,
                        })
                        .is_ok()
                );
            }
            let mut client = NatsClient {
                config: NatsConfig::default(),
                state: Arc::clone(&state),
                mode: NatsClientMode::Supervised(NatsSupervisor {
                    commands,
                    task: None,
                }),
            };
            let deadline = Time::from_secs(100) + Duration::from_millis(100);
            let mut retirement =
                client.retire_request_subscription_until(&owner, subscription, deadline);
            assert!(
                state.subscriptions.lock().is_empty(),
                "local retirement precedes even the first queue-admission poll"
            );
            assert!(state.dropped_sids.lock().is_empty());
            let mut task = std::task::Context::from_waker(Waker::noop());
            if !matches!(stop, RetirementStop::Unpolled) {
                assert!(retirement.as_mut().poll(&mut task).is_pending());
                if !matches!(stop, RetirementStop::QueuedDrop) {
                    clock.advance_to(deadline + Duration::from_nanos(1));
                    assert_eq!(timer.process_timers(), 1);
                    assert!(retirement.as_mut().poll(&mut task).is_ready());
                }
            }
            drop(retirement);
            match stop {
                RetirementStop::QueuedTimeout | RetirementStop::QueuedDrop => {
                    assert!(
                        state.dropped_sids.lock().is_empty(),
                        "the queued command still owns remote retirement"
                    );
                    let command = queued.try_recv().expect("queued retirement owner");
                    let mut waiters = Vec::new();
                    let mut dispatch = Box::pin(handle_supervisor_command(
                        &mut connection,
                        command,
                        &mut waiters,
                        None,
                    ));
                    assert!(matches!(
                        dispatch.as_mut().poll(&mut task),
                        Poll::Ready(true)
                    ));
                    drop(dispatch);
                    assert!(
                        connection.connected,
                        "an expired queued retirement must not begin wire I/O"
                    );
                }
                RetirementStop::AdmissionTimeout => {
                    assert!(matches!(
                        queued.try_recv(),
                        Ok(NatsSupervisorCommand::Ping { .. })
                    ));
                }
                RetirementStop::Unpolled => {}
            }
            assert_eq!(state.dropped_sids.lock().as_slice(), &[1]);
            assert!(matches!(queued.try_recv(), Err(mpsc::RecvError::Empty)));
            assert!(timer.is_empty());
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn native_setup_deadline_interrupts_a_blocked_pub_and_retires_the_inbox() {
        const PAYLOAD_BYTES: usize = 1024 * 1024;
        for supervised in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind setup pressure peer");
            SockRef::from(&listener)
                .set_recv_buffer_size(4096)
                .expect("bound request peer receive window");
            let addr = listener.local_addr().expect("setup pressure address");
            let (header_tx, mut header_rx) = oneshot::channel();
            let (release_tx, release_rx) = std_mpsc::channel();
            let server = thread::spawn(move || {
                let (stream, _) = listener.accept().expect("accept setup pressure client");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("bound setup peer reads");
                let mut reader = BufReader::new(stream);
                assert!(read_protocol_line(&mut reader).starts_with("SUB _INBOX."));
                let publish = read_protocol_line(&mut reader);
                assert!(publish.starts_with("PUB pull.pressure _INBOX."));
                assert_eq!(parse_pub_payload_len(&publish), PAYLOAD_BYTES);
                header_tx.send_blocking(()).expect("witness committed PUB header");
                release_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("keep the body backpressured through expiry");
                let mut partial = Vec::new();
                match reader.read_to_end(&mut partial) {
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                    Err(error) => panic!("bounded setup transport did not retire: {error}"),
                }
                assert!(partial.len() < PAYLOAD_BYTES + 2);
                assert!(partial.iter().all(|byte| *byte == b'x'));
            });

            run_test_with_cx(move |cx| async move {
                let stream = TcpStream::connect(addr.to_string()).await.expect("connect native fixture");
                SockRef::from(&stream)
                    .set_send_buffer_size(4096)
                    .expect("bound request sender buffer");
                // Start from an established protocol position. All setup
                // commands below use the real TCP stream and NATS encoder.
                let (mut connection, unused) = subscription_event_fixture(1);
                drop(unused);
                connection.stream = stream.into();
                connection.config.max_payload = PAYLOAD_BYTES;
                let state = Arc::clone(&connection.state);
                state.connected.store(true, Ordering::Release);
                state.supervised.store(supervised, Ordering::Release);
                let (owner, clock, timer) = owner_clock();
                let deadline = Time::from_secs(100) + Duration::from_millis(100);
                let payload = vec![b'x'; PAYLOAD_BYTES];
                let mut witness = Box::pin(header_rx.recv(&cx));

                if supervised {
                    let (commands, mut queued) = mpsc::channel(1);
                    let mut client = NatsClient {
                        config: connection.config.clone(),
                        state: Arc::clone(&state),
                        mode: NatsClientMode::Supervised(NatsSupervisor {
                            commands,
                            task: None,
                        }),
                    };
                    let mut request = Box::pin(client.request_subscription_until(
                        &owner,
                        "pull.pressure",
                        &payload,
                        4,
                        deadline,
                    ));
                    std::future::poll_fn(|task| {
                        assert!(request.as_mut().poll(task).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    let command = queued.try_recv().expect("supervisor owns bounded setup");
                    let mut waiters = Vec::new();
                    let mut dispatch = Box::pin(handle_supervisor_command(
                        &mut connection,
                        command,
                        &mut waiters,
                        None,
                    ));
                    std::future::poll_fn(|task| {
                        assert!(dispatch.as_mut().poll(task).is_pending());
                        assert!(request.as_mut().poll(task).is_pending());
                        witness.as_mut().poll(task)
                    })
                    .await
                    .expect("peer has header and withholds the body");
                    assert_eq!(state.subscriptions.lock().len(), 1);
                    clock.advance_to(deadline + Duration::from_nanos(1));
                    assert!(timer.process_timers() > 0);
                    std::future::poll_fn(|task| {
                        assert!(
                            request.as_mut().poll(task).is_pending(),
                            "a RUNNING transaction retains its bounded wire cleanup"
                        );
                        assert!(matches!(dispatch.as_mut().poll(task), Poll::Ready(true)));
                        let Poll::Ready(Err(error)) = request.as_mut().poll(task) else {
                            panic!("wire owner must publish the setup timeout");
                        };
                        assert!(error.is_timeout());
                        Poll::Ready(())
                    })
                    .await;
                    drop(request);
                    drop(dispatch);
                } else {
                    let mut request = Box::pin(connection.request_subscription_until(
                        &owner,
                        "pull.pressure",
                        &payload,
                        4,
                        deadline,
                    ));
                    std::future::poll_fn(|task| {
                        assert!(request.as_mut().poll(task).is_pending());
                        witness.as_mut().poll(task)
                    })
                    .await
                    .expect("direct PUB is backpressured");
                    assert_eq!(state.subscriptions.lock().len(), 1);
                    clock.advance_to(deadline + Duration::from_nanos(1));
                    assert!(timer.process_timers() > 0);
                    std::future::poll_fn(|task| {
                        let Poll::Ready(Err(error)) = request.as_mut().poll(task) else {
                            panic!("direct setup must end at its original deadline");
                        };
                        assert!(error.is_timeout());
                        Poll::Ready(())
                    })
                    .await;
                    drop(request);
                }
                assert!(state.subscriptions.lock().is_empty());
                assert!(!connection.connected);
                assert!(matches!(connection.stream, NatsStream::Closed));
                assert!(timer.is_empty());
                assert!(!owner.is_cancel_requested());
                assert!(owner.inner.read().cancel_waker_registrations.is_empty());
                release_tx.send(()).expect("inspect retired partial write");
            });
            server.join().expect("join setup pressure peer");
        }
    }

    #[cfg(unix)]
    #[test]
    fn native_direct_receive_yields_with_ready_unrelated_frames_before_deadline() {
        const FRAMES: usize = 2048;
        const FRAME: &[u8] = b"MSG other 2 1\r\nx\r\nPING\r\n";
        for cancel in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind ready receive peer");
            let addr = listener.local_addr().expect("ready receive address");
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept ready receive client");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("bound ready peer reads");
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .expect("bound ready peer writes");
                stream.write_all(&FRAME.repeat(FRAMES)).expect("preload finite ready burst");
                let mut pongs = Vec::new();
                match stream.read_to_end(&mut pongs) {
                    Ok(_) => {}
                    // Teardown deliberately leaves unread inbound frames.
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                    Err(error) => panic!("ready receive peer close: {error}"),
                }
                assert!(
                    pongs.iter().enumerate().all(|(index, byte)| *byte == b"PONG\r\n"[index % 6])
                );
            });
            run_test_with_cx(move |cx| async move {
                let stream = TcpStream::connect(addr.to_string()).await.expect("connect ready fixture");
                let (mut connection, mut target) = subscription_event_fixture(1);
                connection.stream = stream.into();
                let state = Arc::clone(&connection.state);
                let loss = Arc::new(SubscriptionLoss::default());
                let (sender, rx) = mpsc::channel(1);
                state.subscriptions.lock().insert(
                    2,
                    SubscriptionState {
                        subject: "other".to_string(),
                        queue_group: None,
                        sender,
                        loss: Arc::clone(&loss),
                    },
                );
                let other = Subscription {
                    sid: 2,
                    subject: "other".to_string(),
                    rx,
                    state: Arc::clone(&state),
                    loss,
                    reported_dropped_messages: 0,
                };
                let NatsStream::Plain(socket) = &connection.stream else {
                    panic!("native TCP fixture");
                };
                let mut ready = vec![0; FRAME.len() * FRAMES];
                let bound = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    match socket.try_as_std().expect("native socket").peek(&mut ready) {
                        Ok(size) if size == ready.len() => break,
                        Ok(_) => {}
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                        Err(error) => panic!("peek complete burst: {error}"),
                    }
                    assert!(std::time::Instant::now() < bound, "finite burst did not become readable");
                    crate::runtime::yield_now().await;
                }
                let (owner, clock, timer) = owner_clock();
                let deadline = Time::from_secs(100) + Duration::from_millis(100);
                let mut client = NatsClient {
                    config: connection.config.clone(),
                    state,
                    mode: NatsClientMode::Direct(connection),
                };
                let mut receive = nats_timeout_at(
                    &owner,
                    deadline,
                    request_timeout_error,
                    client.next_subscription_event(&owner, &mut target),
                );
                let mut task = std::task::Context::from_waker(Waker::noop());
                assert!(receive.as_mut().poll(&mut task).is_pending());
                let consumed = other.dropped_messages() + 1;
                assert!(
                    consumed > 1 && consumed < FRAMES as u64,
                    "must yield with known-ready input still unread, consumed {consumed}"
                );
                if cancel {
                    owner.cancel_with(crate::types::CancelKind::User, None);
                } else {
                    clock.advance_to(deadline + Duration::from_nanos(1));
                    assert!(timer.process_timers() > 0);
                }
                let Poll::Ready(Err(error)) = receive.as_mut().poll(&mut task) else {
                    panic!("caller must regain its deadline/cancellation boundary");
                };
                if cancel {
                    assert!(matches!(error, NatsError::Cancelled));
                } else {
                    assert!(error.is_timeout());
                }
                drop(receive);
                assert_eq!(other.dropped_messages() + 1, consumed);
                let NatsClientMode::Direct(connection) = &client.mode else {
                    unreachable!();
                };
                assert!(
                    connection.connected,
                    "Pending came from cooperative yield, not an interrupted PONG write"
                );
                assert!(timer.is_empty());
                client.close(&cx).await.expect("close ready receive client");
            });
            server.join().expect("join ready receive peer");
        }
    }

    #[test]
    fn bi2462_204_1_direct_cancelled_request_keeps_single_conn_flushes_unsub_and_counts_late_reply()
    {
        use crate::types::{Budget, RegionId, TaskId};
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::net::TcpListener;
        use std::sync::mpsc as std_mpsc;

        for use_budget_deadline in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let addr = listener.local_addr().expect("local addr");
            let (first_pub_tx, first_pub_rx) = std_mpsc::channel::<(String, u64)>();
            let (send_late_tx, send_late_rx) = std_mpsc::channel::<()>();
            let (commands_tx, commands_rx) = std_mpsc::channel::<Vec<String>>();

            // Scripted broker accepts ONLY ONE TCP connection: if publish tried
            // to reconnect after cancellation, the test would fail immediately.
            let broker = std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("accept single connection");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("read timeout");
                let mut writer = stream.try_clone().expect("clone tcp");
                writer
                    .write_all(b"INFO {\"server_id\":\"test\",\"version\":\"2.10\",\"max_payload\":1048576,\"headers\":true}\r\n")
                    .expect("write INFO");
                writer.flush().expect("flush INFO");

                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let mut commands = Vec::new();
                let mut inboxes: HashMap<String, u64> = HashMap::new();
                let mut first_pub_notified = false;
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
                            if trimmed.starts_with("CONNECT ") {
                                continue;
                            }
                            if trimmed == "PING" {
                                writer.write_all(b"PONG\r\n").expect("write PONG");
                                writer.flush().expect("flush PONG");
                                continue;
                            }
                            commands.push(trimmed.clone());
                            if let Some(rest) = trimmed.strip_prefix("SUB ") {
                                let parts: Vec<&str> = rest.split_whitespace().collect();
                                if parts.len() >= 2 {
                                    let sid: u64 = parts.last().unwrap().parse().unwrap();
                                    inboxes.insert(parts[0].to_string(), sid);
                                }
                            } else if let Some(rest) = trimmed.strip_prefix("PUB ") {
                                let parts: Vec<&str> = rest.split_whitespace().collect();
                                let bytes: usize = parts.last().unwrap().parse().unwrap();
                                let mut payload = vec![0u8; bytes + 2];
                                std::io::Read::read_exact(&mut reader, &mut payload)
                                    .expect("read PUB payload");
                                if parts.len() == 3 {
                                    let subject = parts[0];
                                    let reply_to = parts[1].to_string();
                                    let sid = *inboxes.get(&reply_to).expect("reply inbox sub");
                                    if subject == "svc.cancel" && !first_pub_notified {
                                        first_pub_notified = true;
                                        let _ = first_pub_tx.send((reply_to.clone(), sid));
                                        let _ = send_late_rx.recv_timeout(Duration::from_secs(5));
                                        let late = format!("MSG {reply_to} {sid} 4\r\nlate\r\n");
                                        writer.write_all(late.as_bytes()).expect("write late MSG");
                                        writer.flush().expect("flush late MSG");
                                    } else if subject == "svc.ok" {
                                        let ok = format!("MSG {reply_to} {sid} 2\r\nok\r\n");
                                        writer.write_all(ok.as_bytes()).expect("write ok MSG");
                                        writer.flush().expect("flush ok MSG");
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut =>
                        {
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let _ = commands_tx.send(commands);
            });

            let runtime = crate::runtime::RuntimeBuilder::new()
                .worker_threads(2)
                .build()
                .expect("native runtime");
            runtime.block_on(async move {
                let runtime_cx = Cx::current().expect("runtime cx");
                // Construct a driverless Cx (no spawn gateway) so
                // `NatsClient::connect_with_config` takes `NatsClientMode::Direct`.
                let live_cx = Cx::for_testing();
                let config = NatsConfig {
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    auto_reconnect: false,
                    request_timeout: Duration::from_secs(10),
                    ..NatsConfig::default()
                };
                let mut client = NatsClient::connect_with_config(&live_cx, config)
                    .await
                    .expect("connect direct client");
                assert!(
                    matches!(client.mode, NatsClientMode::Direct(_)),
                    "test must exercise NatsClientMode::Direct"
                );

                let req_cx = if use_budget_deadline {
                    let now = runtime_cx
                        .timer_driver()
                        .map_or_else(crate::time::wall_now, |d| d.now());
                    Cx::new_with_drivers(
                        RegionId::new_for_test(0, 1),
                        TaskId::new_for_test(1, 0),
                        Budget::new().with_deadline(now + Duration::from_millis(40)),
                        None,
                        None,
                        None,
                        runtime_cx.timer_driver(),
                        None,
                    )
                } else {
                    Cx::for_testing()
                };

                let cancel_cx = req_cx.clone();
                let (err, cancelled_sid) = if !use_budget_deadline {
                    let cancel_handle = std::thread::spawn(move || {
                        let (_, sid) = first_pub_rx
                            .recv_timeout(Duration::from_secs(3))
                            .expect("broker received first PUB");
                        cancel_cx.cancel_with(crate::types::CancelKind::User, Some("cancel req"));
                        sid
                    });
                    let err = client
                        .request(&req_cx, "svc.cancel", b"ping")
                        .await
                        .expect_err("cancelled request must fail");
                    assert!(
                        matches!(err, NatsError::Cancelled),
                        "expected Cancelled, got {err:?}"
                    );
                    (err, cancel_handle.join().expect("cancel thread"))
                } else {
                    let err = client
                        .request(&req_cx, "svc.cancel", b"ping")
                        .await
                        .expect_err("deadline request must fail");
                    let (_, sid) = first_pub_rx
                        .recv_timeout(Duration::from_secs(3))
                        .expect("broker received first PUB");
                    assert!(
                        matches!(err, NatsError::Cancelled) || err.is_timeout(),
                        "expected Cancelled/Timeout, got {err:?}"
                    );
                    (err, sid)
                };
                let _ = err;

                // Release late reply on the retired SID. Publish flushes the
                // deferred UNSUB strictly before PUB on the same socket, and
                // the subsequent request reads the socket, discards + counts
                // the late reply on the retired SID, and still delivers `ok`.
                let _ = send_late_tx.send(());
                std::thread::sleep(Duration::from_millis(25));
                client
                    .publish(&live_cx, "after.cancel", b"hello")
                    .await
                    .expect("publish must succeed on the same healthy connection");

                let reply = client
                    .request(&live_cx, "svc.ok", b"check")
                    .await
                    .expect("subsequent request must succeed on same connection");
                assert_eq!(reply.payload, b"ok");
                assert!(
                    client.unmatched_messages() >= 1,
                    "late reply on retired SID must be dropped and counted, got {}",
                    client.unmatched_messages()
                );
                client.close(&live_cx).await.expect("close direct client");

                let commands = commands_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("broker command log");
                let unsub_cmd = format!("UNSUB {cancelled_sid}");
                let unsub_pos = commands
                    .iter()
                    .position(|c| c == &unsub_cmd)
                    .unwrap_or_else(|| panic!("broker must see {unsub_cmd}; saw {commands:?}"));
                let pub_pos = commands
                    .iter()
                    .position(|c| c.starts_with("PUB after.cancel "))
                    .unwrap_or_else(|| {
                        panic!("broker must see PUB after.cancel; saw {commands:?}")
                    });
                assert!(
                    unsub_pos < pub_pos,
                    "deferred {unsub_cmd} must be flushed strictly before next PUB: {commands:?}"
                );
            });
            broker.join().expect("broker thread");
            drop(runtime);
        }
    }

    #[test]
    fn bi2462_204_1_direct_queue_bound_closes_when_full_and_1000_cancelled_requests_stay_bounded() {
        // Part A: Queue-full fail-closed bound check on NatsConnection directly.
        {
            let (mut connection, subscription) = subscription_event_fixture(9999);
            let state = Arc::clone(&connection.state);
            state.supervised.store(false, Ordering::Release);
            state.connected.store(true, Ordering::Release);
            connection.connected = true;
            {
                let mut dropped = state.dropped_sids.lock();
                for i in 1..=MAX_QUEUED_DROPPED_SIDS {
                    dropped.push(i as u64);
                }
            }
            let owner = Cx::for_testing();
            owner.cancel_with(crate::types::CancelKind::User, Some("queue full"));
            let sid = subscription.sid();
            let deadline = timeout_now(&owner) + Duration::from_secs(60);
            {
                let mut cleanup =
                    std::pin::pin!(connection.cleanup_request_subscription(&owner, sid, deadline));
                let mut task_cx = std::task::Context::from_waker(Waker::noop());
                assert!(matches!(cleanup.as_mut().poll(&mut task_cx), Poll::Ready(())));
            }
            assert!(
                !connection.connected,
                "full deferred UNSUB queue must fail closed"
            );
            assert!(!state.connected.load(Ordering::Acquire));
            assert!(state.dropped_sids.lock().is_empty());
            drop(subscription);
        }

        // Part B: 1,000 consecutive cancelled requests on a single direct TCP
        // connection stay bounded (`dropped_sids.len() <= 1`) and healthy.
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::net::TcpListener;
        use std::sync::mpsc as std_mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (pub_seen_tx, pub_seen_rx) = std_mpsc::channel::<()>();

        let broker = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept single connection");
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("read timeout");
            let mut writer = stream.try_clone().expect("clone tcp");
            writer
                .write_all(
                    b"INFO {\"server_id\":\"test\",\"version\":\"2.10\",\"max_payload\":1048576}\r\n",
                )
                .expect("write INFO");
            writer.flush().expect("flush INFO");

            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let mut inboxes: HashMap<String, u64> = HashMap::new();
            let mut unsub_count = 0usize;
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        let trimmed = line.trim_end_matches(['\r', '\n']);
                        if trimmed.starts_with("CONNECT ") {
                            continue;
                        }
                        if trimmed == "PING" {
                            writer.write_all(b"PONG\r\n").expect("write PONG");
                            writer.flush().expect("flush PONG");
                            continue;
                        }
                        if let Some(rest) = trimmed.strip_prefix("SUB ") {
                            let parts: Vec<&str> = rest.split_whitespace().collect();
                            if parts.len() >= 2 {
                                let sid: u64 = parts.last().unwrap().parse().unwrap();
                                inboxes.insert(parts[0].to_string(), sid);
                            }
                        } else if trimmed.starts_with("UNSUB ") {
                            unsub_count += 1;
                        } else if let Some(rest) = trimmed.strip_prefix("PUB ") {
                            let parts: Vec<&str> = rest.split_whitespace().collect();
                            let bytes: usize = parts.last().unwrap().parse().unwrap();
                            let mut payload = vec![0u8; bytes + 2];
                            std::io::Read::read_exact(&mut reader, &mut payload)
                                .expect("read PUB payload");
                            if parts.len() == 3 {
                                if parts[0] == "svc.cancel" {
                                    let _ = pub_seen_tx.send(());
                                } else if parts[0] == "svc.final" {
                                    let reply_to = parts[1];
                                    let sid = *inboxes.get(reply_to).expect("final inbox");
                                    let ok = format!("MSG {reply_to} {sid} 4\r\ndone\r\n");
                                    writer.write_all(ok.as_bytes()).expect("write done");
                                    writer.flush().expect("flush done");
                                }
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            unsub_count
        });

        let runtime = crate::runtime::RuntimeBuilder::new()
            .worker_threads(2)
            .build()
            .expect("native runtime");
        runtime.block_on(async move {
            let live_cx = Cx::for_testing();
            let config = NatsConfig {
                host: addr.ip().to_string(),
                port: addr.port(),
                auto_reconnect: false,
                request_timeout: Duration::from_secs(10),
                ..NatsConfig::default()
            };
            let mut client = NatsClient::connect_with_config(&live_cx, config)
                .await
                .expect("connect direct client");
            assert!(
                matches!(client.mode, NatsClientMode::Direct(_)),
                "test must exercise NatsClientMode::Direct"
            );
            let mut max_queue = 0usize;
            for i in 0..1_000 {
                let req_cx = Cx::for_testing();
                let cancel_cx = req_cx.clone();
                let res = {
                    let mut fut = std::pin::pin!(client.request(&req_cx, "svc.cancel", b"x"));
                    std::future::poll_fn(|task_cx| {
                        if pub_seen_rx.try_recv().is_ok() {
                            cancel_cx
                                .cancel_with(crate::types::CancelKind::User, Some("loop cancel"));
                        }
                        match fut.as_mut().poll(task_cx) {
                            Poll::Ready(res) => Poll::Ready(res),
                            Poll::Pending => {
                                if pub_seen_rx.recv_timeout(Duration::from_secs(5)).is_ok() {
                                    cancel_cx.cancel_with(
                                        crate::types::CancelKind::User,
                                        Some("loop cancel"),
                                    );
                                    fut.as_mut().poll(task_cx)
                                } else {
                                    task_cx.waker().wake_by_ref();
                                    Poll::Pending
                                }
                            }
                        }
                    })
                    .await
                };
                assert!(
                    matches!(res, Err(NatsError::Cancelled)),
                    "iteration {i} must return Cancelled, got {res:?}"
                );
                let qlen = client.state.dropped_sids.lock().len();
                max_queue = max_queue.max(qlen);
                assert!(
                    qlen <= MAX_QUEUED_DROPPED_SIDS,
                    "deferred UNSUB queue exceeded bound: {qlen}"
                );
            }
            assert!(
                max_queue <= 1,
                "each next request must flush prior UNSUB (max={max_queue})"
            );
            let reply = client
                .request(&live_cx, "svc.final", b"ok")
                .await
                .expect("client must still work after 1,000 cancelled requests");
            assert_eq!(reply.payload, b"done");
            client.close(&live_cx).await.expect("close client");
        });
        let unsubs = broker.join().expect("broker join");
        assert!(
            unsubs >= 1_000,
            "broker must receive all >=1000 UNSUBs, got {unsubs}"
        );
        drop(runtime);
    }
}
