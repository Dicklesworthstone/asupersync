use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;

#[test]
fn stop_can_escalate_but_never_downgrade_or_replace_the_first_reason() {
    let control = LiveStreamServiceControl::default();
    assert!(!control.is_stopping());
    control.stop();
    let first = CancelReason::user("first");
    control.cancel(first.clone());
    control.stop();
    control.cancel(CancelReason::user("second"));
    assert!(matches!(control.snapshot(), StopRequest::Abort(reason) if reason == first));
}

#[test]
fn idle_stop_wakes_outside_the_control_lock() {
    struct Probe(LiveStreamServiceControl, AtomicUsize);
    impl Wake for Probe {
        fn wake(self: Arc<Self>) {
            assert!(self.0.is_stopping());
            self.1.fetch_add(1, Ordering::SeqCst);
        }
    }
    let control = LiveStreamServiceControl::default();
    let probe = Arc::new(Probe(control.clone(), AtomicUsize::new(0)));
    control.register(&Waker::from(Arc::clone(&probe)));
    control.stop();
    assert_eq!(probe.1.load(Ordering::SeqCst), 1);
}

#[test]
fn capacity_remains_held_by_a_worker_after_the_manager_owner_drops() {
    let admission = Arc::new(super::super::Admission {
        active: AtomicUsize::new(0),
        capacity: 2,
    });
    let capacity = Arc::new(Capacity {
        _permits: vec![admission.reserve().unwrap(), admission.reserve().unwrap()],
    });
    let worker = Arc::clone(&capacity);
    drop(capacity);
    assert!(matches!(
        admission.reserve(),
        Err(LiveStreamError::Capacity)
    ));
    drop(worker);
    assert_eq!(admission.active.load(Ordering::Relaxed), 0);
}

#[derive(Default)]
struct CallbackCounts {
    wakes: AtomicUsize,
    drops: AtomicUsize,
}

struct BrokenWaiter {
    control: LiveStreamServiceControl,
    counts: Arc<CallbackCounts>,
    panic_on_wake: bool,
    panic_on_drop: bool,
}

impl Wake for BrokenWaiter {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // Reentrant control access proves neither callback holds its mutex.
        let _ = self.control.is_stopping();
        self.counts.wakes.fetch_add(1, Ordering::SeqCst);
        assert!(!self.panic_on_wake, "broken live service wake");
    }
}

impl Drop for BrokenWaiter {
    fn drop(&mut self) {
        let _ = self.control.is_stopping();
        self.counts.drops.fetch_add(1, Ordering::SeqCst);
        assert!(!self.panic_on_drop, "broken live service waker drop");
    }
}

fn register_broken_waiter(
    control: &LiveStreamServiceControl,
    panic_on_wake: bool,
    panic_on_drop: bool,
) -> Arc<CallbackCounts> {
    let counts = Arc::new(CallbackCounts::default());
    let waker = Waker::from(Arc::new(BrokenWaiter {
        control: control.clone(),
        counts: Arc::clone(&counts),
        panic_on_wake,
        panic_on_drop,
    }));
    control.register(&waker);
    // Only the control slot owns the waker when the operation under test runs.
    drop(waker);
    counts
}

#[test]
fn stop_and_cancel_contain_wake_and_final_retirement_panics() {
    for (panic_on_wake, panic_on_drop) in [(true, false), (false, true), (true, true)] {
        let control = LiveStreamServiceControl::default();
        let counts = register_broken_waiter(&control, panic_on_wake, panic_on_drop);
        assert!(catch_unwind(AssertUnwindSafe(|| control.stop())).is_ok());
        assert!(matches!(control.snapshot(), StopRequest::Drain));
        assert!(control.state.lock().waiter.is_none());
        assert_eq!(counts.wakes.load(Ordering::SeqCst), 1);
        assert_eq!(counts.drops.load(Ordering::SeqCst), 1);

        let counts = register_broken_waiter(&control, panic_on_wake, panic_on_drop);
        let reason = CancelReason::user("cancel after broken notification");
        assert!(catch_unwind(AssertUnwindSafe(|| control.cancel(reason.clone()))).is_ok());
        assert!(matches!(control.snapshot(), StopRequest::Abort(actual) if actual == reason));
        assert!(control.state.lock().waiter.is_none());
        assert_eq!(counts.wakes.load(Ordering::SeqCst), 1);
        assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn replacement_and_clear_retire_broken_waiters_outside_the_lock() {
    struct Next(AtomicUsize);
    impl Wake for Next {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let control = LiveStreamServiceControl::default();
    let replaced = register_broken_waiter(&control, false, true);
    let next = Arc::new(Next(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&next));
    assert!(catch_unwind(AssertUnwindSafe(|| control.register(&waker))).is_ok());
    assert_eq!(replaced.wakes.load(Ordering::SeqCst), 0);
    assert_eq!(replaced.drops.load(Ordering::SeqCst), 1);
    let registered = control.state.lock().waiter.clone();
    registered.expect("the new waiter").wake();
    assert_eq!(next.0.load(Ordering::SeqCst), 1);

    let cleared = register_broken_waiter(&control, false, true);
    assert!(catch_unwind(AssertUnwindSafe(|| control.clear_waiter())).is_ok());
    assert!(control.state.lock().waiter.is_none());
    assert_eq!(cleared.wakes.load(Ordering::SeqCst), 0);
    assert_eq!(cleared.drops.load(Ordering::SeqCst), 1);
    assert!(matches!(control.snapshot(), StopRequest::Running));
}

#[test]
fn control_cleanup_during_unwind_preserves_the_primary_panic() {
    struct Cleanup(LiveStreamServiceControl);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            self.0.cancel(CancelReason::user("owner unwound"));
            self.0.clear_waiter();
        }
    }

    let control = LiveStreamServiceControl::default();
    let counts = register_broken_waiter(&control, true, true);
    let failure = catch_unwind(AssertUnwindSafe(|| {
        let _cleanup = Cleanup(control.clone());
        panic!("original owner failure");
    }))
    .expect_err("owner panic must remain observable");
    assert_eq!(failure.downcast_ref::<&str>(), Some(&"original owner failure"));
    assert!(matches!(
        control.snapshot(),
        StopRequest::Abort(reason) if reason == CancelReason::user("owner unwound")
    ));
    assert!(control.state.lock().waiter.is_none());
    assert_eq!(counts.wakes.load(Ordering::SeqCst), 1);
    assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
}
