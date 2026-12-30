use super::*;
use crate::io::{AsyncRead, AsyncWrite, ReadBuf};
use crate::net::websocket::{Message, WebSocket, WebSocketConfig, WebSocketRead, WebSocketWrite};
use crate::time::VirtualClock;
#[cfg(not(target_arch = "wasm32"))]
use crate::time::{TimeSource, WallClock};
use crate::types::{Budget, RegionId, TaskId};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Wake, Waker};

#[derive(Default)]
struct WakeCounter(AtomicUsize);

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn timed_cx(clock: &Arc<VirtualClock>) -> Cx {
    Cx::new_with_drivers(
        RegionId::new_for_test(1, 0),
        TaskId::new_for_test(1, 0),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(TimerDriverHandle::with_virtual_clock(Arc::clone(clock))),
        None,
    )
}

#[test]
fn heartbeat_wait_storage_does_not_scale_with_the_pinned_operation() {
    struct InlineOperation<const N: usize>([u8; N]);

    impl<const N: usize> Future for InlineOperation<N> {
        type Output = Result<u8, WsError>;

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            Poll::Ready(Ok(self.0[0]))
        }
    }

    let cx = Cx::for_testing();
    let mut small = std::pin::pin!(InlineOperation([7; 1]));
    let mut large = std::pin::pin!(InlineOperation([7; 16 * 1024]));
    let small_wait = wait_until(&cx, None, small.as_mut());
    let large_wait = wait_until(&cx, None, large.as_mut());
    assert_eq!(
        std::mem::size_of_val(&small_wait),
        std::mem::size_of_val(&large_wait),
        "heartbeat bookkeeping must not retain inline operation storage"
    );
    assert!(matches!(
        std::pin::pin!(small_wait).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(Some(7)))
    ));
    assert!(matches!(
        std::pin::pin!(large_wait).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(Some(7)))
    ));
}

#[test]
fn heartbeat_wait_keeps_pinned_operation_alive_and_preserves_stop_priority() {
    use std::cell::Cell;
    use std::marker::PhantomPinned;

    struct Operation<'a> {
        ready: &'a Cell<bool>,
        polls: &'a Cell<usize>,
        drops: &'a Cell<usize>,
        _pin: PhantomPinned,
    }

    impl Future for Operation<'_> {
        type Output = Result<u8, WsError>;

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.polls.set(self.polls.get() + 1);
            if self.ready.get() {
                Poll::Ready(Ok(7))
            } else {
                Poll::Pending
            }
        }
    }

    impl Drop for Operation<'_> {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
        }
    }

    let ready = Cell::new(false);
    let polls = Cell::new(0);
    let drops = Cell::new(0);
    let mut operation = Box::pin(Operation {
        ready: &ready,
        polls: &polls,
        drops: &drops,
        _pin: PhantomPinned,
    });
    let cx = Cx::for_testing();
    let mut task = Context::from_waker(Waker::noop());
    {
        let mut wait = std::pin::pin!(wait_until(&cx, None, operation.as_mut()));
        assert!(wait.as_mut().poll(&mut task).is_pending());
    }
    assert_eq!(polls.get(), 1);
    assert_eq!(drops.get(), 0, "dropping a wait drops only its borrow");

    ready.set(true);
    let clock = Arc::new(VirtualClock::new());
    let timed = timed_cx(&clock);
    let expired = || HeartbeatDeadline {
        at: Time::ZERO,
        clock: timed.timer_driver(),
    };
    {
        let mut wait = std::pin::pin!(wait_until(&timed, Some(expired()), operation.as_mut()));
        assert!(matches!(
            wait.as_mut().poll(&mut task),
            Poll::Ready(Ok(None))
        ));
    }
    assert_eq!(polls.get(), 1, "an expired deadline precedes ready I/O");

    timed.set_cancel_requested(true);
    {
        let mut wait = std::pin::pin!(wait_until(&timed, Some(expired()), operation.as_mut()));
        assert!(matches!(
            wait.as_mut().poll(&mut task),
            Poll::Ready(Err(WsError::Io(error)))
                if error.kind() == io::ErrorKind::Interrupted
        ));
    }
    assert_eq!(polls.get(), 1, "cancellation precedes the deadline and I/O");
    assert_eq!(drops.get(), 0);

    {
        let mut wait = std::pin::pin!(wait_until(&cx, None, operation.as_mut()));
        assert!(matches!(
            wait.as_mut().poll(&mut task),
            Poll::Ready(Ok(Some(7)))
        ));
    }
    assert_eq!(polls.get(), 2);
    drop(operation);
    assert_eq!(drops.get(), 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn heartbeat_retains_wall_clock_under_foreign_ambient_and_resumed_context() {
    let explicit = Cx::for_testing();
    let foreign = timed_cx(&Arc::new(VirtualClock::starting_at(Time::from_secs(
        1_000_000,
    ))));
    let interval = Duration::from_secs(60);
    let mut heartbeat = Heartbeat::default();
    let wall = WallClock::new();
    let before = wall.now();
    let _ambient = Cx::set_current(Some(foreign.clone()));
    assert!(
        heartbeat
            .update(&explicit, Some(interval), true, false)
            .unwrap()
            .is_none()
    );
    let after = wall.now();
    let deadline = heartbeat.deadline().unwrap();
    assert!(foreign.timer_driver().unwrap().now() > after + interval);
    assert!(deadline.at >= before + interval && deadline.at <= after + interval);
    assert!(
        heartbeat
            .update(&foreign, Some(interval), true, false)
            .unwrap()
            .is_none()
    );
    assert!(heartbeat.clock.is_none(), "first receive chose wall clock");
    heartbeat.note_read();
    assert!(heartbeat.last_read.unwrap() >= before);
    assert!(heartbeat.last_read.unwrap() <= wall.now());
    let mut operation = std::pin::pin!(std::future::pending::<Result<(), WsError>>());
    let mut wait = std::pin::pin!(wait_until(&foreign, Some(deadline), operation.as_mut()));
    assert!(
        wait.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending(),
        "a foreign virtual clock cannot expire the retained wall deadline"
    );
    assert_eq!(foreign.timer_driver().unwrap().pending_count(), 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn heartbeat_wall_wait_ignores_later_timer_epochs_but_honors_its_cancellation_owner() {
    let wall = WallClock::new();
    let ahead = Time::from_secs(1_000_000);
    for (owner_epoch, ambient_epoch) in [(Time::ZERO, ahead), (ahead, Time::ZERO)] {
        let owner = timed_cx(&Arc::new(VirtualClock::starting_at(owner_epoch)));
        let ambient = timed_cx(&Arc::new(VirtualClock::starting_at(ambient_epoch)));
        let owner_timer = owner.timer_driver().unwrap();
        let ambient_timer = ambient.timer_driver().unwrap();
        let deadline = HeartbeatDeadline {
            at: wall.now() + Duration::from_secs(60),
            clock: None,
        };
        assert!(
            deadline.at < ahead,
            "virtual epochs straddle the wall deadline"
        );
        ambient.set_cancel_requested(true);
        let _ambient = Cx::set_current(Some(ambient.clone()));
        let mut operation = std::pin::pin!(std::future::pending::<Result<(), WsError>>());
        let mut wait = std::pin::pin!(wait_until(&owner, Some(deadline), operation.as_mut()));
        let mut task = Context::from_waker(Waker::noop());
        assert!(
            wait.as_mut().poll(&mut task).is_pending(),
            "neither a foreign epoch nor ambient cancellation ends the wall wait"
        );
        assert_eq!(owner_timer.pending_count(), 0);
        assert_eq!(ambient_timer.pending_count(), 0);

        owner.set_cancel_requested(true);
        assert!(matches!(
            wait.as_mut().poll(&mut task),
            Poll::Ready(Err(WsError::Io(error)))
                if error.kind() == io::ErrorKind::Interrupted
        ));
        assert_eq!(owner_timer.pending_count(), 0);
        assert_eq!(ambient_timer.pending_count(), 0);
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn heartbeat_wall_deadline_expires_while_a_later_virtual_clock_is_behind() {
    let owner = timed_cx(&Arc::new(VirtualClock::new()));
    let foreign = timed_cx(&Arc::new(VirtualClock::starting_at(Time::from_secs(
        1_000_000,
    ))));
    let wall = WallClock::new();
    let at = wall.now();
    assert!(at > owner.timer_driver().unwrap().now());
    let _ambient = Cx::set_current(Some(foreign.clone()));
    let mut operation = std::pin::pin!(std::future::pending::<Result<(), WsError>>());
    let mut wait = std::pin::pin!(wait_until(
        &owner,
        Some(HeartbeatDeadline { at, clock: None }),
        operation.as_mut()
    ));
    assert!(matches!(
        wait.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(None))
    ));
    assert_eq!(owner.timer_driver().unwrap().pending_count(), 0);
    assert_eq!(foreign.timer_driver().unwrap().pending_count(), 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn heartbeat_wall_clock_survives_split_reunite_and_changed_receivers() {
    use crate::net::websocket::{WebSocket, WebSocketConfig};

    let original = Cx::for_testing();
    let ahead = timed_cx(&Arc::new(VirtualClock::starting_at(Time::from_secs(
        1_000_000,
    ))));
    let behind = timed_cx(&Arc::new(VirtualClock::new()));
    let (io, _peer) = crate::io::duplex(64);
    let mut websocket = WebSocket::from_upgraded(
        io,
        WebSocketConfig {
            ping_interval: Some(Duration::from_secs(60)),
            ..WebSocketConfig::default()
        },
    );
    let mut task = Context::from_waker(Waker::noop());
    {
        let _ambient = Cx::set_current(Some(original.clone()));
        let mut recv = std::pin::pin!(websocket.recv(&original));
        assert!(recv.as_mut().poll(&mut task).is_pending());
    }
    let at = websocket.heartbeat.deadline().unwrap().at;
    let (mut read, write) = websocket.split();
    {
        let _ambient = Cx::set_current(Some(ahead.clone()));
        let mut recv = std::pin::pin!(read.recv(&ahead));
        assert!(recv.as_mut().poll(&mut task).is_pending());
        assert_eq!(ahead.timer_driver().unwrap().pending_count(), 0);
    }
    let mut websocket = read
        .reunite(write)
        .expect("the dropped receive releases its borrow");
    assert!(websocket.heartbeat.clock.is_none());
    assert_eq!(websocket.heartbeat.deadline().unwrap().at, at);
    {
        let _ambient = Cx::set_current(Some(behind.clone()));
        let mut recv = std::pin::pin!(websocket.recv(&behind));
        assert!(recv.as_mut().poll(&mut task).is_pending());
        assert_eq!(behind.timer_driver().unwrap().pending_count(), 0);
    }
    assert!(websocket.heartbeat.clock.is_none());
    assert_eq!(websocket.heartbeat.deadline().unwrap().at, at);
}

#[test]
fn zero_interval_uses_a_real_deadline_and_late_pong_cannot_rearm() {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    let foreign = timed_cx(&Arc::new(VirtualClock::starting_at(Time::from_secs(
        1_000_000,
    ))));
    let _ambient = Cx::set_current(Some(foreign.clone()));
    let mut heartbeat = Heartbeat::default();
    assert!(
        heartbeat
            .update(&cx, Some(Duration::ZERO), true, false)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        heartbeat.deadline().unwrap().at,
        Time::from_nanos(1_000_000)
    );
    {
        let mut operation = std::pin::pin!(std::future::pending::<Result<(), WsError>>());
        let mut wait = std::pin::pin!(wait_until(
            &foreign,
            heartbeat.deadline(),
            operation.as_mut()
        ));
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(cx.timer_driver().unwrap().pending_count(), 1);
        assert_eq!(foreign.timer_driver().unwrap().pending_count(), 0);
        clock.advance(1_000_000);
        assert!(matches!(
            wait.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(None))
        ));
        assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
        assert_eq!(foreign.timer_driver().unwrap().pending_count(), 0);
    }
    let payload = heartbeat
        .update(&foreign, Some(Duration::ZERO), true, false)
        .unwrap()
        .unwrap();
    heartbeat.ping_queued();
    heartbeat.received_pong(b"unrelated");
    clock.advance(1_000_000);
    heartbeat.received_pong(&payload);
    assert!(
        matches!(heartbeat.update(&cx, Some(Duration::ZERO), true, false), Err(WsError::Io(error)) if error.kind() == io::ErrorKind::TimedOut),
        "a matching Pong at the deadline is late, even after thread preemption"
    );
}

/// A Pong is judged by when it reached the read buffer, not by when the
/// application next calls recv to decode it (asupersync-5aioka item 4).
#[test]
fn a_pong_read_in_time_counts_although_it_is_decoded_after_the_deadline() {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    let interval = Duration::from_millis(10);
    let ms = |n: u64| n * 1_000_000;
    let mut heartbeat = Heartbeat::default();
    assert!(
        heartbeat
            .update(&cx, Some(interval), true, false)
            .unwrap()
            .is_none()
    );
    clock.advance(ms(10));
    let payload = heartbeat
        .update(&cx, Some(interval), true, false)
        .unwrap()
        .unwrap();
    heartbeat.ping_queued();
    // The Pong is read 1 ms after the Ping, behind a message the
    // application takes first; its next recv comes 50 ms later.
    clock.advance(ms(1));
    heartbeat.note_read();
    clock.advance(ms(50));
    assert!(
        heartbeat
            .update(&cx, Some(interval), true, true)
            .unwrap()
            .is_none(),
        "bytes read before the deadline are decoded before it can expire"
    );
    heartbeat.received_pong(&payload);
    assert!(
        heartbeat
            .update(&cx, Some(interval), true, false)
            .unwrap()
            .is_none()
    );
    assert!(
        !heartbeat.failed(),
        "the Pong read in time rearmed the heartbeat"
    );

    // Bytes read in time that hold no Pong: once the decoder finds no
    // complete frame left, the deadline fails.
    clock.advance(ms(10));
    let _second_ping = heartbeat
        .update(&cx, Some(interval), true, false)
        .unwrap()
        .unwrap();
    heartbeat.ping_queued();
    clock.advance(ms(1));
    heartbeat.note_read();
    clock.advance(ms(50));
    assert!(
        heartbeat
            .update(&cx, Some(interval), true, true)
            .unwrap()
            .is_none()
    );
    heartbeat.note_drained();
    assert!(
        matches!(heartbeat.update(&cx, Some(interval), true, true), Err(WsError::Io(error)) if error.kind() == io::ErrorKind::TimedOut),
        "no Pong among the bytes read in time"
    );

    // Bytes read after the deadline get no grace.
    let mut late = Heartbeat::default();
    assert!(
        late.update(&cx, Some(interval), true, false)
            .unwrap()
            .is_none()
    );
    clock.advance(ms(10));
    let payload = late
        .update(&cx, Some(interval), true, false)
        .unwrap()
        .unwrap();
    late.ping_queued();
    clock.advance(ms(20));
    late.note_read();
    assert!(
        matches!(late.update(&cx, Some(interval), true, true), Err(WsError::Io(error)) if error.kind() == io::ErrorKind::TimedOut),
        "a Pong read after the deadline is late"
    );
    late.received_pong(&payload);
    assert!(late.failed());
}

fn deadline_at(cx: &Cx, millis: u64) -> Option<HeartbeatDeadline> {
    Some(HeartbeatDeadline {
        at: Time::from_millis(millis),
        clock: cx.timer_driver(),
    })
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn a_ready_wait_releases_its_deadline_timer() {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    let driver = cx.timer_driver().expect("timer driver");
    let probe = driver.clone();
    let io = std::pin::pin!(poll_fn(move |_| {
        assert_eq!(
            probe.pending_count(),
            0,
            "ready I/O must not register a timer, even transiently"
        );
        Poll::Ready(Ok::<_, WsError>(7_u8))
    }));
    let wait = std::pin::pin!(wait_until(&cx, deadline_at(&cx, 10), io));
    assert!(matches!(poll_once(wait), Poll::Ready(Ok(Some(7)))));
    assert_eq!(driver.pending_count(), 0);
}

#[test]
fn ready_io_errors_do_not_register_a_timer() {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    let driver = cx.timer_driver().expect("timer driver");
    let io = std::pin::pin!(poll_fn(|_| {
        assert_eq!(driver.pending_count(), 0);
        Poll::Ready(Err::<u8, _>(WsError::Io(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "peer reset",
        ))))
    }));
    let wait = std::pin::pin!(wait_until(&cx, deadline_at(&cx, 10), io));
    assert!(matches!(
        poll_once(wait),
        Poll::Ready(Err(WsError::Io(error)))
            if error.kind() == io::ErrorKind::ConnectionReset
    ));
    assert_eq!(driver.pending_count(), 0);
}

#[test]
fn pending_io_arms_the_timer_and_its_deadline_still_fires() {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    let driver = cx.timer_driver().expect("timer driver");
    let wakes = Arc::new(WakeCounter::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut task = Context::from_waker(&waker);
    let io = std::pin::pin!(std::future::pending::<Result<u8, WsError>>());
    let mut wait = std::pin::pin!(wait_until(&cx, deadline_at(&cx, 10), io));
    assert!(wait.as_mut().poll(&mut task).is_pending());
    assert_eq!(driver.pending_count(), 1);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    clock.advance(20_000_000);
    assert_eq!(driver.process_timers(), 1, "the heartbeat deadline fires");
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(matches!(
        wait.as_mut().poll(&mut task),
        Poll::Ready(Ok(None))
    ));
    assert_eq!(driver.pending_count(), 0);
}

#[test]
fn dropping_a_pending_wait_cleans_its_timer_and_allows_restart() {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    let driver = cx.timer_driver().expect("timer driver");
    let mut io = std::pin::pin!(std::future::pending::<Result<u8, WsError>>());
    for _ in 0..2 {
        {
            let mut wait = std::pin::pin!(wait_until(&cx, deadline_at(&cx, 10), io.as_mut()));
            assert!(poll_once(wait.as_mut()).is_pending());
            assert_eq!(driver.pending_count(), 1);
        }
        assert_eq!(driver.pending_count(), 0);
    }
    clock.advance(20_000_000);
    assert_eq!(
        driver.process_timers(),
        0,
        "dropped waits leave no timer behind"
    );
}

#[test]
fn ready_repoll_releases_a_previously_armed_timer() {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    let driver = cx.timer_driver().expect("timer driver");
    let mut polls = 0;
    let io = std::pin::pin!(poll_fn(|_| {
        polls += 1;
        if polls == 1 {
            assert_eq!(driver.pending_count(), 0);
            Poll::Pending
        } else {
            assert_eq!(driver.pending_count(), 1);
            Poll::Ready(Ok::<_, WsError>(7_u8))
        }
    }));
    let mut wait = std::pin::pin!(wait_until(&cx, deadline_at(&cx, 10), io));
    assert!(poll_once(wait.as_mut()).is_pending());
    assert_eq!(driver.pending_count(), 1);
    assert!(matches!(poll_once(wait.as_mut()), Poll::Ready(Ok(Some(7)))));
    assert_eq!(
        driver.pending_count(),
        0,
        "cleanup precedes dropping the completed future"
    );
}

#[test]
fn deadline_crossing_during_pending_io_does_not_park_without_a_wake() {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    let driver = cx.timer_driver().expect("timer driver");
    let io = std::pin::pin!(poll_fn(|_| {
        clock.advance(20_000_000);
        Poll::Pending::<Result<u8, WsError>>
    }));
    let wait = std::pin::pin!(wait_until(&cx, deadline_at(&cx, 10), io));
    assert!(matches!(poll_once(wait), Poll::Ready(Ok(None))));
    assert_eq!(driver.pending_count(), 0);
}

#[test]
fn ready_io_keeps_its_result_when_time_crosses_the_deadline_inside_its_poll() {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    let driver = cx.timer_driver().expect("timer driver");
    let io = std::pin::pin!(poll_fn(|_| {
        clock.advance(20_000_000);
        Poll::Ready(Ok::<_, WsError>(7_u8))
    }));
    let wait = std::pin::pin!(wait_until(&cx, deadline_at(&cx, 10), io));
    assert!(matches!(poll_once(wait), Poll::Ready(Ok(Some(7)))));
    assert_eq!(driver.pending_count(), 0);
}

#[test]
fn ready_io_checks_the_retained_deadline_clock_before_polling() {
    use std::cell::Cell;

    for (retained_millis, receiver_millis, expired) in [(0, 20, false), (20, 0, true)] {
        let retained = timed_cx(&Arc::new(VirtualClock::starting_at(Time::from_millis(
            retained_millis,
        ))));
        let receiver = timed_cx(&Arc::new(VirtualClock::starting_at(Time::from_millis(
            receiver_millis,
        ))));
        let ambient = timed_cx(&Arc::new(VirtualClock::starting_at(Time::from_secs(30))));
        ambient.set_cancel_requested(true);
        let _ambient = Cx::set_current(Some(ambient.clone()));
        let retained_timer = retained.timer_driver().expect("retained timer");
        let receiver_timer = receiver.timer_driver().expect("receiver timer");
        let ambient_timer = ambient.timer_driver().expect("ambient timer");
        let polls = Cell::new(0);
        let io = std::pin::pin!(poll_fn(|_| {
            polls.set(polls.get() + 1);
            assert_eq!(retained_timer.pending_count(), 0);
            assert_eq!(receiver_timer.pending_count(), 0);
            assert_eq!(ambient_timer.pending_count(), 0);
            Poll::Ready(Ok::<_, WsError>(7_u8))
        }));
        let wait = std::pin::pin!(wait_until(&receiver, deadline_at(&retained, 10), io));
        let result = poll_once(wait);
        if expired {
            assert!(matches!(result, Poll::Ready(Ok(None))));
            assert_eq!(polls.get(), 0, "an expired owner deadline precedes I/O");
        } else {
            assert!(matches!(result, Poll::Ready(Ok(Some(7)))));
            assert_eq!(polls.get(), 1, "foreign clocks cannot expire the deadline");
        }
        assert_eq!(retained_timer.pending_count(), 0);
        assert_eq!(receiver_timer.pending_count(), 0);
        assert_eq!(ambient_timer.pending_count(), 0);
    }
}

#[test]
fn a_due_deadline_wins_over_ready_io() {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    clock.advance(20_000_000);
    let io = std::pin::pin!(std::future::ready(Ok::<_, WsError>(7_u8)));
    let wait = std::pin::pin!(wait_until(&cx, deadline_at(&cx, 10), io));
    assert!(matches!(poll_once(wait), Poll::Ready(Ok(None))));
}

#[test]
fn cancellation_comes_before_ready_io() {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    cx.set_cancel_requested(true);
    let io = std::pin::pin!(poll_fn(|_| -> Poll<Result<u8, WsError>> {
        panic!("cancelled I/O was polled")
    }));
    let wait = std::pin::pin!(wait_until(&cx, None, io));
    assert!(matches!(
        poll_once(wait),
        Poll::Ready(Err(WsError::Io(error))) if error.kind() == io::ErrorKind::Interrupted
    ));
}

#[test]
fn cancellation_while_pending_wakes_and_interrupts() {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    let driver = cx.timer_driver().expect("timer driver");
    let wakes = Arc::new(WakeCounter::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut task = Context::from_waker(&waker);
    let io = std::pin::pin!(std::future::pending::<Result<u8, WsError>>());
    let mut wait = std::pin::pin!(wait_until(&cx, deadline_at(&cx, 10), io));
    assert!(wait.as_mut().poll(&mut task).is_pending());
    assert_eq!(driver.pending_count(), 1);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    cx.set_cancel_requested(true);
    assert!(
        wakes.0.load(Ordering::Relaxed) > 0,
        "cancellation wakes the pending wait"
    );
    assert!(matches!(
        wait.as_mut().poll(&mut task),
        Poll::Ready(Err(WsError::Io(error))) if error.kind() == io::ErrorKind::Interrupted
    ));
    assert_eq!(driver.pending_count(), 0);
}

const INTERVAL_NS: u64 = 10_000_000;
const READ_NS: u64 = 1_000_000;

#[derive(Default)]
struct Written {
    bytes: Vec<u8>,
    first_at: Option<Time>,
    /// How many more bytes the transport takes before a write parks.
    /// `None`: there is no limit.
    room: Option<usize>,
}

/// Reads and writes that are always ready, so `wait_until` never arms its
/// timer and only `Heartbeat::update` can see a deadline pass. Each read
/// delivers one binary frame and takes `READ_NS`; a write takes `write_ns`.
/// Only a test that sets `Written::room` sees a write park.
struct ReadyIo {
    clock: Arc<VirtualClock>,
    timer: TimerDriverHandle,
    write_ns: u64,
    written: Arc<Mutex<Written>>,
}

impl AsyncRead for ReadyIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.clock.advance(READ_NS);
        buf.put_slice(&[0x82, 0x01, 0x07]);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ReadyIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut written = self.written.lock().expect("written");
        let mut taken = data.len();
        if let Some(room) = &mut written.room {
            if *room == 0 {
                return Poll::Pending;
            }
            taken = taken.min(*room);
            *room -= taken;
        }
        let now = self.timer.now();
        written.first_at.get_or_insert(now);
        written.bytes.extend_from_slice(&data[..taken]);
        self.clock.advance(self.write_ns);
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Runs a future over ready I/O, through any `yield_now` on the way.
fn drive<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    for _ in 0..16 {
        if let Poll::Ready(output) = poll_once(future.as_mut()) {
            return output;
        }
    }
    panic!("ready I/O did not finish");
}

enum Connection {
    Whole(WebSocket<ReadyIo>),
    Split(WebSocketRead<ReadyIo>, WebSocketWrite<ReadyIo>),
}

impl Connection {
    fn recv(&mut self, cx: &Cx) -> Result<Option<Message>, WsError> {
        match self {
            Self::Whole(ws) => drive(ws.recv(cx)),
            Self::Split(read, _) => drive(read.recv(cx)),
        }
    }

    fn send(&mut self, cx: &Cx, message: Message) -> Result<(), WsError> {
        match self {
            Self::Whole(ws) => drive(ws.send(cx, message)),
            Self::Split(_, write) => drive(write.send(cx, message)),
        }
    }
}

struct Scene {
    connection: Connection,
    cx: Cx,
    clock: Arc<VirtualClock>,
    timer: TimerDriverHandle,
    written: Arc<Mutex<Written>>,
}

fn scene(split: bool, write_ns: u64) -> Scene {
    scene_with(split, write_ns, WebSocketConfig::new())
}

fn scene_with(split: bool, write_ns: u64, config: WebSocketConfig) -> Scene {
    let clock = Arc::new(VirtualClock::new());
    let cx = timed_cx(&clock);
    let timer = cx.timer_driver().expect("timer driver");
    let written = Arc::new(Mutex::new(Written::default()));
    let io = ReadyIo {
        clock: Arc::clone(&clock),
        timer: timer.clone(),
        write_ns,
        written: Arc::clone(&written),
    };
    let config = config.ping_interval(Some(Duration::from_nanos(INTERVAL_NS)));
    let ws = WebSocket::from_upgraded(io, config);
    let connection = if split {
        let (read, write) = ws.split();
        Connection::Split(read, write)
    } else {
        Connection::Whole(ws)
    };
    Scene {
        connection,
        cx,
        clock,
        timer,
        written,
    }
}

/// Receives until something other than a message comes back.
fn recv_past_messages(scene: &mut Scene) -> Result<Option<Message>, WsError> {
    for _ in 0..200 {
        match scene.connection.recv(&scene.cx) {
            Ok(Some(_)) => {}
            other => return other,
        }
    }
    panic!("200 ready reads and the heartbeat never ended the connection");
}

fn assert_timed_out<T: std::fmt::Debug>(result: &Result<T, WsError>, what: &str) {
    assert!(
        matches!(result, Err(WsError::Io(error)) if error.kind() == io::ErrorKind::TimedOut),
        "{what}: {result:?}"
    );
}

fn silent_peer_times_out_within_one_read(split: bool) {
    let mut scene = scene(split, 0);
    let outcome = recv_past_messages(&mut scene);
    assert_timed_out(&outcome, "the deadline ends the connection");
    let pinged = scene.written.lock().expect("written").first_at;
    let limit = pinged.expect("the Ping went out").as_nanos() + INTERVAL_NS + READ_NS;
    let now = scene.timer.now().as_nanos();
    assert!(now <= limit, "expired at {now}, limit {limit}");
}

#[test]
fn a_silent_peer_behind_always_ready_reads_times_out_within_one_read_whole() {
    silent_peer_times_out_within_one_read(false);
}

#[test]
fn a_silent_peer_behind_always_ready_reads_times_out_within_one_read_split() {
    silent_peer_times_out_within_one_read(true);
}

fn scheduled_ping_goes_out(split: bool) {
    let mut scene = scene(split, 0);
    for _ in 0..30 {
        if !scene.written.lock().expect("written").bytes.is_empty() {
            break;
        }
        let message = scene.connection.recv(&scene.cx).expect("recv");
        assert!(message.is_some(), "the flood keeps arriving");
    }
    let written = scene.written.lock().expect("written");
    assert_eq!(written.bytes.first(), Some(&0x89), "a Ping frame");
    let sent = written.first_at.expect("the Ping went out").as_nanos();
    let limit = INTERVAL_NS + READ_NS;
    assert!(sent <= limit, "sent at {sent}, limit {limit}");
}

#[test]
fn a_scheduled_ping_goes_out_under_always_ready_reads_whole() {
    scheduled_ping_goes_out(false);
}

#[test]
fn a_scheduled_ping_goes_out_under_always_ready_reads_split() {
    scheduled_ping_goes_out(true);
}

/// Polls a send that parks in its write, then drops it.
fn abandon<F: Future>(send: F) {
    let mut send = std::pin::pin!(send);
    assert!(poll_once(send.as_mut()).is_pending(), "the write parks");
}

// br-asupersync-fmw87f L4: a due Ping was refused while the tail of a partly
// written frame filled the budget, and recv returned that error before the
// flush that makes room. Every recv failed so until the Ping's deadline ended
// the connection.
fn due_ping_follows_a_retained_tail(split: bool) {
    // A masked client frame: two header bytes, the mask, the payload.
    let frame_len = 2 + 4 + 100;
    let config = WebSocketConfig::new().max_pending_write_bytes(frame_len);
    let mut scene = scene_with(split, 0, config);
    let first = scene.connection.recv(&scene.cx);
    assert!(
        matches!(first, Ok(Some(_))),
        "starts the heartbeat: {first:?}"
    );

    scene.written.lock().expect("written").room = Some(2);
    let message = Message::binary(vec![7; 100]);
    match &mut scene.connection {
        Connection::Whole(ws) => abandon(ws.send(&scene.cx, message)),
        Connection::Split(_, write) => abandon(write.send(&scene.cx, message)),
    }
    {
        let mut written = scene.written.lock().expect("written");
        assert_eq!(written.bytes.len(), 2, "the rest of the frame is retained");
        written.room = None;
    }

    scene.clock.advance(INTERVAL_NS);
    let received = scene.connection.recv(&scene.cx);
    assert!(matches!(received, Ok(Some(_))), "{received:?}");
    let written = scene.written.lock().expect("written");
    let (data, ping) = written.bytes.split_at(frame_len);
    assert_eq!(data[..2], [0x82, 0x80 | 0x64], "the whole data frame first");
    assert_eq!(ping[..2], [0x89, 0x80 | 0x10], "then the Ping");
    assert_eq!(ping.len(), 2 + 4 + 16, "and nothing else");
}

#[test]
fn a_due_ping_follows_the_tail_that_an_abandoned_send_retained_whole() {
    due_ping_follows_a_retained_tail(false);
}

#[test]
fn a_due_ping_follows_the_tail_that_an_abandoned_send_retained_split() {
    due_ping_follows_a_retained_tail(true);
}

fn ready_write_cannot_skip_a_failed_heartbeat(split: bool) {
    // The Ping's write reports ready three intervals later.
    let mut scene = scene(split, 3 * INTERVAL_NS);
    let outcome = recv_past_messages(&mut scene);
    assert_timed_out(&outcome, "the next update ends the connection");
    let wire = scene.written.lock().expect("written").bytes.len();
    let data = scene.connection.send(&scene.cx, Message::binary(vec![1]));
    assert!(
        matches!(&data, Err(WsError::Io(error)) if error.kind() == io::ErrorKind::NotConnected),
        "the closed handshake refuses data: {data:?}"
    );
    // A control frame passes the closed check, so only the latch stops it.
    let ping = Message::Ping(Bytes::copy_from_slice(b"late"));
    let control = scene.connection.send(&scene.cx, ping);
    assert_timed_out(&control, "a failed heartbeat refuses later writes");
    assert_eq!(
        scene.written.lock().expect("written").bytes.len(),
        wire,
        "nothing reaches the wire after a failed heartbeat"
    );
    let after = scene.connection.recv(&scene.cx);
    assert!(
        !matches!(after, Ok(Some(_))),
        "no message comes after a failed heartbeat"
    );
}

#[test]
fn an_always_ready_write_past_the_deadline_cannot_skip_a_failed_heartbeat_whole() {
    ready_write_cannot_skip_a_failed_heartbeat(false);
}

#[test]
fn an_always_ready_write_past_the_deadline_cannot_skip_a_failed_heartbeat_split() {
    ready_write_cannot_skip_a_failed_heartbeat(true);
}

// br-asupersync-rqa2l2: every receive that waited for its message registered a
// timer for the next Ping and cancelled it when the message came.

/// Delivers the frames that a test queues; without one, a read parks.
#[derive(Clone, Default)]
struct QueuedIo(Arc<Mutex<Queued>>);

#[derive(Default)]
struct Queued {
    frames: std::collections::VecDeque<Vec<u8>>,
    ended: bool,
    written: Vec<u8>,
}

impl QueuedIo {
    fn queue(&self, frame: &[u8]) {
        let mut queued = self.0.lock().expect("queued");
        queued.frames.push_back(frame.to_vec());
    }

    fn pings(&self) -> usize {
        // A masked client Ping: two header bytes, the mask, sixteen bytes.
        let queued = self.0.lock().expect("queued");
        assert!(queued.written.len().is_multiple_of(22), "only whole Pings");
        let pings = queued.written.chunks(22);
        assert!(pings.clone().all(|frame| frame[..2] == [0x89, 0x90]));
        pings.count()
    }
}

impl AsyncRead for QueuedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut queued = self.0.lock().expect("queued");
        if let Some(frame) = queued.frames.pop_front() {
            buf.put_slice(&frame);
        } else if !queued.ended {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for QueuedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut queued = self.0.lock().expect("queued");
        queued.written.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

const FRAME: [u8; 3] = [0x82, 0x01, 0x07];

/// Runs the body with a whole and with a split client connection, and checks
/// that dropping the connection leaves no timer.
macro_rules! whole_and_split {
    (|$conn:ident, $io:ident, $clock:ident, $cx:ident, $timer:ident| $body:block) => {
        for split in [false, true] {
            let $clock = Arc::new(VirtualClock::new());
            let $cx = timed_cx(&$clock);
            let $timer = $cx.timer_driver().expect("timer driver");
            let $io = QueuedIo::default();
            let interval = Some(Duration::from_nanos(INTERVAL_NS));
            let config = WebSocketConfig::new().ping_interval(interval);
            let ws = WebSocket::from_upgraded($io.clone(), config);
            if split {
                let (mut $conn, _write) = ws.split();
                $body
            } else {
                let mut $conn = ws;
                $body
            }
            assert_eq!(
                $timer.pending_count(),
                0,
                "split={split}: the connection is gone"
            );
        }
    };
}

/// How many timers `timer` has registered, this probe included.
fn registrations(timer: &TimerDriverHandle) -> u64 {
    let probe = timer.register(timer.now() + Duration::from_secs(60), Waker::noop().clone());
    let _ = timer.cancel(&probe);
    probe.generation()
}

#[test]
fn messages_of_one_interval_share_one_timer() {
    // A task keeps its waker. `Waker::noop` need not equal its own clone, and a wait with another
    // waker registers the timer again.
    let waker = Waker::from(Arc::new(WakeCounter::default()));
    whole_and_split!(|conn, io, clock, cx, timer| {
        let mut task = Context::from_waker(&waker);
        let start = registrations(&timer);
        for message in 0..100 {
            clock.advance(INTERVAL_NS / 200);
            let mut recv = std::pin::pin!(conn.recv(&cx));
            assert!(recv.as_mut().poll(&mut task).is_pending(), "no message yet");
            assert_eq!(timer.pending_count(), 1, "message {message}: the Ping");
            io.queue(&FRAME);
            let received = recv.as_mut().poll(&mut task);
            assert!(matches!(received, Poll::Ready(Ok(Some(_)))));
        }
        assert_eq!(registrations(&timer) - start, 2, "one timer and one probe");
        assert_eq!(timer.pending_count(), 1, "it stays for the next message");
        assert_eq!(io.pings(), 0);
    });
}

#[test]
fn a_kept_timer_follows_the_deadline_that_a_pong_moved() {
    whole_and_split!(|conn, io, clock, cx, timer| {
        let ms = INTERVAL_NS / 10;
        let wakes = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut task = Context::from_waker(&waker);
        let mut recv = std::pin::pin!(conn.recv(&cx));
        let mut step = |advance: u64, woken: usize, pings: usize| {
            clock.advance(advance);
            let _ = timer.process_timers();
            assert_eq!(
                wakes.0.swap(0, Ordering::Relaxed),
                woken,
                "{:?}",
                timer.now()
            );
            assert!(recv.as_mut().poll(&mut task).is_pending());
            assert_eq!(io.pings(), pings, "{:?}", timer.now());
            assert_eq!(timer.pending_count(), 1, "{:?}", timer.now());
        };
        step(0, 0, 0);
        step(10 * ms, 1, 1); // The first Ping, to be answered by 20.
        let mut pong = vec![0x8a, 0x10];
        pong.extend_from_slice(b"asup-hb:");
        pong.extend_from_slice(&1_u64.to_be_bytes());
        io.queue(&pong);
        step(5 * ms, 0, 1); // The Pong at 15 moves the deadline to 25.
        step(5 * ms, 1, 1); // The timer fires at 20 and is armed for 25.
        step(4 * ms, 0, 1);
        step(ms, 1, 2); // The second Ping, to be answered by 35.
        clock.advance(10 * ms);
        assert_eq!(timer.process_timers(), 1);
        let outcome = recv.as_mut().poll(&mut task);
        let Poll::Ready(outcome) = outcome else {
            panic!("a silent peer keeps the connection");
        };
        assert_timed_out(&outcome, "no second Pong");
    });
}

#[test]
fn a_dropped_receive_takes_the_kept_timer_with_it() {
    whole_and_split!(|conn, io, clock, cx, timer| {
        for _ in 0..3 {
            {
                let mut recv = std::pin::pin!(conn.recv(&cx));
                assert!(poll_once(recv.as_mut()).is_pending());
                io.queue(&FRAME);
                assert!(matches!(poll_once(recv), Poll::Ready(Ok(Some(_)))));
            }
            assert_eq!(timer.pending_count(), 1, "kept");
            {
                let mut recv = std::pin::pin!(conn.recv(&cx));
                assert!(poll_once(recv.as_mut()).is_pending());
                assert_eq!(timer.pending_count(), 1);
            }
            assert_eq!(timer.pending_count(), 0);
        }
    });
}

#[test]
fn an_ended_stream_keeps_no_timer() {
    whole_and_split!(|conn, io, clock, cx, timer| {
        {
            let mut recv = std::pin::pin!(conn.recv(&cx));
            assert!(poll_once(recv.as_mut()).is_pending());
            io.queue(&FRAME);
            assert!(matches!(poll_once(recv), Poll::Ready(Ok(Some(_)))));
        }
        io.0.lock().expect("queued").ended = true;
        let ended = drive(conn.recv(&cx));
        assert!(matches!(ended, Ok(None)), "{ended:?}");
        assert_eq!(timer.pending_count(), 0);
        drop(conn);
    });
}

#[test]
fn a_kept_timer_wakes_the_task_that_receives_now() {
    whole_and_split!(|conn, io, clock, cx, timer| {
        let first = Arc::new(WakeCounter::default());
        let second = Arc::new(WakeCounter::default());
        {
            let waker = Waker::from(Arc::clone(&first));
            let mut task = Context::from_waker(&waker);
            let mut recv = std::pin::pin!(conn.recv(&cx));
            assert!(recv.as_mut().poll(&mut task).is_pending());
            io.queue(&FRAME);
            assert!(matches!(recv.poll(&mut task), Poll::Ready(Ok(Some(_)))));
        }
        let waker = Waker::from(Arc::clone(&second));
        let mut recv = std::pin::pin!(conn.recv(&cx));
        assert!(
            recv.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        clock.advance(INTERVAL_NS);
        assert_eq!(timer.process_timers(), 1);
        assert_eq!(first.0.load(Ordering::Relaxed), 0);
        assert_eq!(second.0.load(Ordering::Relaxed), 1);
    });
}
