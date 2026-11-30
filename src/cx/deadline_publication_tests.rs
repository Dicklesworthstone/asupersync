//! Deadline registration races exercised through the real timer driver.

use super::Cx;
use crate::runtime::reactor::{Events, Interest, LabReactor, Reactor, Source, Token};
use crate::time::{
    CoalescingConfig, TimerDriver, TimerDriverHandle, TimerWheelConfig, VirtualClock,
};
use crate::types::{Budget, CancelKind, RegionId, TaskId, Time};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Wake, Waker};
use std::time::Duration;

/// Timer registration notifies its reactors after unlocking the wheel but
/// before returning the handle. The hook forces that publication interleaving
/// without sleeps or a production-only testing seam.
struct RegistrationHook {
    reactor: LabReactor,
    hook: Mutex<Option<Box<dyn FnMut() + Send>>>,
}

impl Reactor for RegistrationHook {
    fn register(&self, source: &dyn Source, token: Token, interest: Interest) -> io::Result<()> {
        self.reactor.register(source, token, interest)
    }

    fn modify(&self, token: Token, interest: Interest) -> io::Result<()> {
        self.reactor.modify(token, interest)
    }

    fn deregister(&self, token: Token) -> io::Result<()> {
        self.reactor.deregister(token)
    }

    fn poll(&self, events: &mut Events, timeout: Option<Duration>) -> io::Result<usize> {
        self.reactor.poll(events, timeout)
    }

    fn wake(&self) -> io::Result<()> {
        let hook = self.hook.lock().unwrap().take();
        if let Some(mut hook) = hook {
            hook();
            *self.hook.lock().unwrap() = Some(hook);
        }
        self.reactor.wake()
    }

    fn registration_count(&self) -> usize {
        self.reactor.registration_count()
    }
}

fn hook_registration(
    timer: &TimerDriverHandle,
    hook: impl FnMut() + Send + 'static,
) -> Arc<dyn Reactor> {
    let reactor: Arc<dyn Reactor> = Arc::new(RegistrationHook {
        reactor: LabReactor::new(),
        hook: Mutex::new(Some(Box::new(hook))),
    });
    timer.register_deadline_reactor(Arc::downgrade(&reactor));
    reactor
}

fn context(timer: &TimerDriverHandle, deadline: Time) -> Cx {
    Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(0, 0),
        Budget::INFINITE.with_deadline(deadline),
        None,
        None,
        None,
        Some(timer.clone()),
        None,
    )
}

fn short_horizon_timer(clock: &Arc<VirtualClock>) -> TimerDriverHandle {
    TimerDriverHandle::new(Arc::new(TimerDriver::with_clock_and_config(
        Arc::clone(clock),
        TimerWheelConfig {
            max_wheel_duration: Duration::from_millis(10),
            max_timer_duration: Duration::from_millis(10),
        },
        CoalescingConfig::default(),
    )))
}

struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn already_due_callback_before_handle_publication_is_replayed() {
    let clock = Arc::new(VirtualClock::starting_at(Time::from_millis(20)));
    let timer = TimerDriverHandle::with_virtual_clock(clock);
    let cx = context(&timer, Time::from_millis(10));
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let token = cx.refresh_cancel_waker(None, &Waker::from(Arc::clone(&wakes)));
    let fired = Arc::new(AtomicUsize::new(0));
    let _reactor = hook_registration(&timer, {
        let timer = timer.clone();
        let fired = Arc::clone(&fired);
        move || {
            fired.fetch_add(timer.process_timers(), Ordering::SeqCst);
        }
    });

    cx.arm_budget_deadline();

    assert_eq!(fired.load(Ordering::SeqCst), 1);
    assert_eq!(cx.cancel_reason().unwrap().kind, CancelKind::Deadline);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(timer.pending_count(), 0);
    cx.clear_cancel_waker(token);
}

#[test]
fn early_callback_before_publication_rearms_until_the_real_deadline() {
    let clock = Arc::new(VirtualClock::new());
    let timer = short_horizon_timer(&clock);
    let cx = context(&timer, Time::from_millis(25));
    let fired = Arc::new(AtomicUsize::new(0));
    let _reactor = hook_registration(&timer, {
        let clock = Arc::clone(&clock);
        let timer = timer.clone();
        let fired = Arc::clone(&fired);
        let mut first = true;
        move || {
            if first {
                first = false;
                clock.advance_to(Time::from_millis(10));
                fired.fetch_add(timer.process_timers(), Ordering::SeqCst);
            }
        }
    });

    cx.arm_budget_deadline();
    assert_eq!(fired.load(Ordering::SeqCst), 1);
    assert!(!cx.is_cancel_requested());
    assert_eq!(timer.pending_count(), 1, "the early wake must be replaced");

    clock.advance_to(Time::from_millis(25));
    assert_eq!(timer.process_timers(), 1);
    assert_eq!(cx.cancel_reason().unwrap().kind, CancelKind::Deadline);
    assert_eq!(timer.pending_count(), 0);
}

#[test]
fn repeated_early_callbacks_during_rearm_keep_one_timer_and_constant_stack() {
    let clock = Arc::new(VirtualClock::new());
    let timer = short_horizon_timer(&clock);
    let cx = context(&timer, Time::from_millis(640));
    let fired = Arc::new(AtomicUsize::new(0));
    let _reactor = hook_registration(&timer, {
        let clock = Arc::clone(&clock);
        let timer = timer.clone();
        let fired = Arc::clone(&fired);
        let mut step = 0;
        move || {
            step += 1;
            clock.advance_to(Time::from_millis(step * 10));
            fired.fetch_add(timer.process_timers(), Ordering::SeqCst);
            // Native timer drivers refresh this floor before parking. Here
            // the unpublished callback has only recorded wake debt, so the
            // wheel is empty and the next replacement notifies the hook.
            let _ = timer.next_deadline();
        }
    });

    cx.arm_budget_deadline();

    assert_eq!(fired.load(Ordering::SeqCst), 64);
    assert_eq!(cx.cancel_reason().unwrap().kind, CancelKind::Deadline);
    assert_eq!(timer.pending_count(), 0, "no overwritten replacement leaks");
}

#[test]
fn registry_closed_during_registration_refuses_and_removes_the_timer() {
    let clock = Arc::new(VirtualClock::new());
    let timer = TimerDriverHandle::with_virtual_clock(clock);
    let cx = context(&timer, Time::from_millis(50));
    let _reactor = hook_registration(&timer, {
        let cx = cx.clone();
        move || {
            let retired = cx.inner.write().take_cancel_wakers();
            drop(retired);
        }
    });

    cx.arm_budget_deadline();

    assert!(cx.inner.read().cancel_waker_registry_closed);
    assert!(cx.inner.read().budget_deadline_timer.is_none());
    assert_eq!(timer.pending_count(), 0);
    assert!(!cx.is_cancel_requested());
}

#[test]
fn a_reentrant_arm_wins_once_and_the_redundant_handle_is_removed() {
    let clock = Arc::new(VirtualClock::new());
    let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let cx = context(&timer, Time::from_millis(50));
    let _reactor = hook_registration(&timer, {
        let cx = cx.clone();
        move || cx.arm_budget_deadline()
    });

    cx.arm_budget_deadline();
    assert_eq!(timer.pending_count(), 1);
    clock.advance_to(Time::from_millis(50));
    assert_eq!(timer.process_timers(), 1);
    assert_eq!(cx.cancel_reason().unwrap().kind, CancelKind::Deadline);
}

#[test]
fn a_losing_arm_cannot_rearm_through_the_winners_published_slot() {
    let clock = Arc::new(VirtualClock::new());
    let timer = short_horizon_timer(&clock);
    let cx = context(&timer, Time::from_millis(25));
    let fired = Arc::new(AtomicUsize::new(0));
    let _reactor = hook_registration(&timer, {
        let cx = cx.clone();
        let clock = Arc::clone(&clock);
        let timer = timer.clone();
        let fired = Arc::clone(&fired);
        let mut first = true;
        move || {
            if first {
                first = false;
                // This inner arm publishes before the outer arm returns.
                cx.arm_budget_deadline();
                clock.advance_to(Time::from_millis(10));
                fired.fetch_add(timer.process_timers(), Ordering::SeqCst);
            }
        }
    });

    cx.arm_budget_deadline();

    assert_eq!(fired.load(Ordering::SeqCst), 2, "both initial timers fired");
    assert!(!cx.is_cancel_requested());
    assert_eq!(
        timer.pending_count(),
        1,
        "only the winner may replace itself"
    );
    clock.advance_to(Time::from_millis(25));
    assert_eq!(timer.process_timers(), 1);
    assert_eq!(cx.cancel_reason().unwrap().kind, CancelKind::Deadline);
    assert_eq!(timer.pending_count(), 0);
}

#[test]
fn registry_closure_during_horizon_replacement_removes_that_registration() {
    let clock = Arc::new(VirtualClock::new());
    let timer = short_horizon_timer(&clock);
    let cx = context(&timer, Time::from_millis(25));
    let _reactor = hook_registration(&timer, {
        let cx = cx.clone();
        let clock = Arc::clone(&clock);
        let timer = timer.clone();
        let mut first = true;
        move || {
            if first {
                first = false;
                clock.advance_to(Time::from_millis(10));
                let _ = timer.process_timers();
                let _ = timer.next_deadline();
            } else {
                let retired = cx.inner.write().take_cancel_wakers();
                drop(retired);
            }
        }
    });

    cx.arm_budget_deadline();
    assert!(cx.inner.read().cancel_waker_registry_closed);
    assert!(cx.inner.read().budget_deadline_timer.is_none());
    assert_eq!(timer.pending_count(), 0);
    assert!(!cx.is_cancel_requested());
}

#[cfg(feature = "full-runtime")]
mod capture_tests {
    use super::super::BudgetDeadlineWake;
    use super::*;
    use crate::trace::{TraceBufferHandle, TraceData, TraceEvent, TraceEventKind};
    use crate::types::CancelReason;

    fn captured_context(timer: &TimerDriverHandle, deadline: Time) -> (Cx, TraceBufferHandle) {
        let cx = context(timer, deadline);
        let trace = TraceBufferHandle::new(16);
        trace.enable_cancellation_publications();
        // Unit-test the real timer callback with the private marker installed.
        // The native schedule journey covers actual worker authority/replay.
        cx.inner.write().native_cancel_capture = Some(trace.clone());
        (cx, trace)
    }

    fn with_deadlock_watchdog(test: impl FnOnce() + Send + 'static) {
        let (sent, received) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(test));
            let _ = sent.send(result);
        });
        let result = received
            .recv_timeout(Duration::from_secs(5))
            .expect("deadline capture must release its locks before waking user code");
        worker.join().unwrap();
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }

    struct InspectWake(Box<dyn Fn() + Send + Sync>);

    impl Wake for InspectWake {
        fn wake(self: Arc<Self>) {
            (self.0)();
        }
    }

    #[test]
    fn deadline_request_is_complete_before_wake_and_keeps_its_original_timestamp() {
        with_deadlock_watchdog(|| {
            let clock = Arc::new(VirtualClock::new());
            let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
            let deadline = Time::from_millis(50);
            let (cx, trace) = captured_context(&timer, deadline);
            let reason = CancelReason::with_origin(CancelKind::Deadline, cx.region_id(), deadline)
                .with_task(cx.task_id());
            let observed = Arc::new(AtomicUsize::new(0));
            let wake = Waker::from(Arc::new(InspectWake(Box::new({
                let inner = Arc::downgrade(&cx.inner);
                let trace = trace.clone();
                let reason = reason.clone();
                let observed = Arc::clone(&observed);
                move || {
                    let inner = inner.upgrade().unwrap();
                    assert_eq!(inner.read().cancel_reason.as_ref(), Some(&reason));
                    let (events, total, _, publications) =
                        trace.snapshot_with_cancellation_publications();
                    assert_eq!(total, 1);
                    assert_eq!(events.len(), 1);
                    assert_eq!(publications.spans.len(), 1);
                    assert_eq!(publications.dropped_spans, 0);
                    let span = &publications.spans[0];
                    assert_eq!(span.request_sequence, Some(events[0].seq));
                    assert_eq!(span.cleanup_budget, Some(reason.cleanup_budget()));
                    assert!(span.start_sequence < events[0].seq);
                    assert!(span.end_sequence.is_some_and(|end| events[0].seq < end));
                    assert!(!span.unsupported_mutation);
                    assert!(matches!(
                        &events[0].data,
                        TraceData::Cancel { reason: actual, .. } if actual == &reason
                    ));
                    observed.fetch_add(1, Ordering::SeqCst);
                }
            }))));
            let token = cx.refresh_cancel_waker(None, &wake);
            cx.arm_budget_deadline();
            // Delivery may lag the timer; attribution must retain the exact
            // expired deadline rather than sampling the delivery time.
            clock.advance_to(Time::from_millis(57));
            assert_eq!(timer.process_timers(), 1);
            assert_eq!(observed.load(Ordering::SeqCst), 1);
            assert_eq!(cx.cancel_reason(), Some(reason));
            assert_eq!(timer.process_timers(), 0);
            assert_eq!(trace.total_pushed(), 1);
            cx.clear_cancel_waker(token);
        });
    }

    #[test]
    fn horizon_rearming_has_no_capture_until_the_actual_deadline() {
        let clock = Arc::new(VirtualClock::new());
        let timer = short_horizon_timer(&clock);
        let (cx, trace) = captured_context(&timer, Time::from_millis(25));
        cx.arm_budget_deadline();
        clock.advance_to(Time::from_millis(10));
        assert_eq!(timer.process_timers(), 1);
        let (events, _, _, publications) = trace.snapshot_with_cancellation_publications();
        assert!(!cx.is_cancel_requested());
        assert!(events.is_empty());
        assert!(publications.spans.is_empty());
        assert_eq!(publications.dropped_spans, 0);
        assert_eq!(timer.pending_count(), 1);

        clock.advance_to(Time::from_millis(25));
        assert_eq!(timer.process_timers(), 1);
        let (events, _, _, publications) = trace.snapshot_with_cancellation_publications();
        assert!(cx.is_cancel_requested());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, TraceEventKind::CancelRequest);
        assert_eq!(publications.spans.len(), 1);
        assert_eq!(publications.dropped_spans, 0);
        assert_eq!(timer.pending_count(), 0);
    }

    #[test]
    fn stale_removed_closed_and_already_cancelled_callbacks_add_no_capture() {
        with_deadlock_watchdog(|| {
            for ignored in 0..4 {
                let clock = Arc::new(VirtualClock::new());
                let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
                let deadline = Time::from_millis(50);
                let (cx, trace) = captured_context(&timer, deadline);
                cx.arm_budget_deadline();
                // Exercise a delayed callback after its context changes,
                // including delivery after the wheel removed its timer.
                let delayed = Arc::new(BudgetDeadlineWake {
                    inner: Arc::downgrade(&cx.inner),
                    deadline,
                    publication: std::sync::atomic::AtomicU8::new(BudgetDeadlineWake::PUBLISHED),
                });
                match ignored {
                    0 => cx.inner.write().budget.deadline = Some(Time::from_millis(100)),
                    1 => {
                        let retired = cx.inner.write().budget_deadline_timer.take();
                        drop(retired);
                    }
                    2 => {
                        let retired = cx.inner.write().take_cancel_wakers();
                        drop(retired);
                    }
                    _ => cx.cancel_with_reason(CancelReason::user("earlier request")),
                }
                let before = trace.snapshot_with_cancellation_publications();
                clock.advance_to(deadline);
                trace.record_event(|seq| {
                    // An ignored callback must not even poison the capture
                    // when its trace lock is unavailable.
                    delayed.wake_by_ref();
                    TraceEvent::user_trace(seq, deadline, "ignored deadline callback")
                });
                let (events, _, _, publications) = trace.snapshot_with_cancellation_publications();
                assert_eq!(events.len(), before.0.len() + 1);
                assert_eq!(publications.spans.len(), before.3.spans.len());
                assert_eq!(publications.dropped_spans, 0);
                if ignored == 3 {
                    assert_eq!(
                        cx.cancel_reason(),
                        Some(CancelReason::user("earlier request"))
                    );
                } else {
                    assert!(!cx.is_cancel_requested());
                }
            }
        });
    }

    #[test]
    fn contended_deadline_capture_keeps_cancellation_and_marks_lost_evidence() {
        with_deadlock_watchdog(|| {
            let clock = Arc::new(VirtualClock::new());
            let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
            let deadline = Time::from_millis(50);
            let (cx, trace) = captured_context(&timer, deadline);
            // This ordinary user wake does not reenter trace recording. A
            // captured scheduler wake has its own trace-lock requirements.
            let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
            let token = cx.refresh_cancel_waker(None, &Waker::from(Arc::clone(&wakes)));
            cx.arm_budget_deadline();
            clock.advance_to(deadline);
            trace.record_event(|seq| {
                assert_eq!(timer.process_timers(), 1);
                TraceEvent::user_trace(seq, deadline, "contended deadline capture")
            });
            assert!(cx.is_cancel_requested());
            assert_eq!(cx.cancel_reason().unwrap().kind, CancelKind::Deadline);
            assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
            let (events, _, _, publications) = trace.snapshot_with_cancellation_publications();
            assert_eq!(events.len(), 1);
            assert!(publications.spans.is_empty());
            assert_eq!(publications.dropped_spans, 1);
            cx.clear_cancel_waker(token);
        });
    }
}
