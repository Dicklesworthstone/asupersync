//! Locks that know whether their thread holds one of them, and wakers that must
//! not run meanwhile.
//!
//! A waker is code of the caller. If it runs while this thread holds a lock of
//! the runtime, and touches the same object again, the thread waits for itself
//! and nobody sees why. So a primitive keeps its state in a [`Mutex`] of this
//! module, and the wakers of its callers as [`StoredWaker`]s. With debug
//! assertions or `lock-metrics`, a `StoredWaker` that is cloned, woken or dropped
//! under such a lock is reported as `ASUP-E206`:
//!
//! - as a panic in this crate's own tests and with `test-internals` or
//!   `lock-metrics`;
//! - otherwise as one trace line per place, once the thread has released its last
//!   lock. Most of these calls are harmless, and a program that works today has
//!   to go on.
//!
//! In every other build the types only forward.
//!
//! A lock whose guard reaches the caller is not counted, for example the one
//! behind [`watch::Ref`](crate::channel::watch::Ref): what the caller does while
//! it holds that guard is its own choice. Such locks stay with
//! [`pl`](crate::sync::pl).

use std::borrow::Borrow;
use std::fmt;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};

/// A mutex that is counted while it is held.
pub struct Mutex<T: ?Sized> {
    raw: super::pl::Mutex<T>,
}

/// The guard of a [`Mutex`].
pub type MutexGuard<'a, T> = Counted<super::pl::MutexGuard<'a, T>>;

impl<T> Mutex<T> {
    #[inline]
    pub const fn new(value: T) -> Self {
        Self {
            raw: super::pl::Mutex::new(value),
        }
    }
}

impl<T: ?Sized> Mutex<T> {
    #[inline]
    #[cfg_attr(any(debug_assertions, feature = "lock-metrics"), track_caller)]
    pub fn lock(&self) -> MutexGuard<'_, T> {
        Counted::new(self.raw.lock())
    }

    /// For tests that ask whether the lock is free.
    #[cfg(test)]
    #[cfg_attr(any(debug_assertions, feature = "lock-metrics"), track_caller)]
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        let guard = self.raw.try_lock()?;
        Some(Counted::new(guard))
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for Mutex<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.raw.fmt(f)
    }
}

/// A guard whose lock counts as held. [`Mutex`] makes its own; a lock that has to
/// keep its plain type is counted by wrapping its guard.
pub struct Counted<G> {
    // Declared first, so the lock is free before it stops to count.
    guard: G,
    #[cfg(any(debug_assertions, feature = "lock-metrics"))]
    _entry: record::Entry,
    // Another crate can turn on `parking_lot/send_guard`. A guard that is dropped
    // on another thread would lower the count of that one.
    _not_send: PhantomData<std::sync::MutexGuard<'static, ()>>,
}

impl<G> Counted<G> {
    #[inline]
    #[cfg_attr(any(debug_assertions, feature = "lock-metrics"), track_caller)]
    pub fn new(guard: G) -> Self {
        Self {
            guard,
            #[cfg(any(debug_assertions, feature = "lock-metrics"))]
            _entry: record::Entry::new(),
            _not_send: PhantomData,
        }
    }
}

impl<G: Deref> Deref for Counted<G> {
    type Target = G::Target;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<G: DerefMut> DerefMut for Counted<G> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

/// Call this just before code of the caller runs that is not a waker.
#[inline]
#[cfg_attr(any(debug_assertions, feature = "lock-metrics"), track_caller)]
pub fn before_callback(callback: &'static str) {
    #[cfg(any(debug_assertions, feature = "lock-metrics"))]
    record::check(callback);
    #[cfg(not(any(debug_assertions, feature = "lock-metrics")))]
    let _ = callback;
}

/// The waker of a caller, kept by a primitive of the runtime.
pub struct StoredWaker {
    // Declared first, so a drop is reported before the waker's own code runs.
    drop_check: DropCheck,
    waker: std::task::Waker,
}

struct DropCheck;

impl Drop for DropCheck {
    #[inline]
    fn drop(&mut self) {
        before_callback("the drop of a waker");
    }
}

impl StoredWaker {
    /// Clones the waker of a task for storage.
    #[inline]
    #[cfg_attr(any(debug_assertions, feature = "lock-metrics"), track_caller)]
    pub fn of(waker: &std::task::Waker) -> Self {
        before_callback("the clone of a waker");
        Self::from(waker.clone())
    }

    /// Wakes nobody. It runs no code of a caller, and its clone is not checked.
    #[inline]
    pub fn noop() -> Self {
        Self::from(std::task::Waker::noop().clone())
    }

    #[inline]
    #[cfg_attr(any(debug_assertions, feature = "lock-metrics"), track_caller)]
    pub fn wake(self) {
        before_callback("a wake");
        self.into_waker().wake();
    }

    #[inline]
    #[cfg_attr(any(debug_assertions, feature = "lock-metrics"), track_caller)]
    pub fn wake_by_ref(&self) {
        before_callback("a wake");
        self.waker.wake_by_ref();
    }

    #[inline]
    pub fn will_wake(&self, other: &impl Borrow<std::task::Waker>) -> bool {
        self.waker.will_wake(other.borrow())
    }

    /// Hands the waker on. Nothing is checked from here on.
    #[inline]
    pub fn into_waker(self) -> std::task::Waker {
        let Self { drop_check, waker } = self;
        std::mem::forget(drop_check);
        waker
    }
}

impl From<std::task::Waker> for StoredWaker {
    #[inline]
    fn from(waker: std::task::Waker) -> Self {
        Self {
            drop_check: DropCheck,
            waker,
        }
    }
}

impl Borrow<std::task::Waker> for StoredWaker {
    #[inline]
    fn borrow(&self) -> &std::task::Waker {
        &self.waker
    }
}

impl Clone for StoredWaker {
    #[inline]
    #[cfg_attr(any(debug_assertions, feature = "lock-metrics"), track_caller)]
    fn clone(&self) -> Self {
        Self::of(&self.waker)
    }
}

impl fmt::Debug for StoredWaker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.waker.fmt(f)
    }
}

// The types cost nothing where they do not count.
const _: () = {
    use std::task::Waker;

    assert!(size_of::<Mutex<u64>>() == size_of::<super::pl::Mutex<u64>>());
    assert!(size_of::<StoredWaker>() == size_of::<Waker>());
    assert!(size_of::<Option<StoredWaker>>() == size_of::<Option<Waker>>());
};
#[cfg(not(any(debug_assertions, feature = "lock-metrics")))]
const _: () = assert!(
    size_of::<MutexGuard<'static, u64>>() == size_of::<super::pl::MutexGuard<'static, u64>>()
);

/// How many counted locks this thread holds, or `None` in a build that does not
/// count them. For test harnesses that call the runtime back.
#[cfg(any(test, feature = "test-internals"))]
#[must_use]
pub fn held_locks() -> Option<usize> {
    #[cfg(any(debug_assertions, feature = "lock-metrics"))]
    return Some(record::held());
    #[cfg(not(any(debug_assertions, feature = "lock-metrics")))]
    None
}

#[cfg(any(debug_assertions, feature = "lock-metrics"))]
mod record {
    use std::cell::Cell;
    use std::panic::Location;

    type Site = &'static Location<'static>;

    /// So many locks of one thread are known by their place. The others count too.
    const NAMED: usize = 8;

    /// Whether a report is a panic.
    const PANICS: bool = cfg!(any(
        test,
        feature = "test-internals",
        feature = "lock-metrics"
    ));

    #[derive(Clone, Copy)]
    struct Report {
        callback: &'static str,
        called_at: Site,
        locked_at: Option<Site>,
    }

    #[derive(Clone, Copy)]
    struct Held {
        count: usize,
        sites: [Option<Site>; NAMED],
        /// The last report since this thread held no lock.
        report: Option<Report>,
    }

    thread_local! {
        // Nothing in here has a destructor, so it also works while a thread ends.
        static HELD: Cell<Held> = const {
            Cell::new(Held {
                count: 0,
                sites: [None; NAMED],
                report: None,
            })
        };
    }

    #[cfg(any(test, feature = "test-internals"))]
    pub(super) fn held() -> usize {
        HELD.get().count
    }

    /// One held lock.
    pub(super) struct Entry(Site);

    impl Entry {
        #[track_caller]
        pub(super) fn new() -> Self {
            let site = Location::caller();
            let mut held = HELD.get();
            held.count += 1;
            if let Some(free) = held.sites.iter_mut().find(|named| named.is_none()) {
                *free = Some(site);
            }
            HELD.set(held);
            Self(site)
        }
    }

    impl Drop for Entry {
        fn drop(&mut self) {
            let mut held = HELD.get();
            held.count -= 1;
            let own = |named: &&mut Option<Site>| named.is_some_and(|it| std::ptr::eq(it, self.0));
            if let Some(named) = held.sites.iter_mut().find(own) {
                *named = None;
            }
            let report = if held.count == 0 {
                held.report.take()
            } else {
                None
            };
            HELD.set(held);
            // The lock is free here, so a subscriber may run. A report that was a
            // panic comes this far without unwinding only if somebody caught it.
            if let Some(report) = report
                && !std::thread::panicking()
            {
                publish(&report);
            }
        }
    }

    #[track_caller]
    pub(super) fn check(callback: &'static str) {
        let mut held = HELD.get();
        // A second panic would end the process.
        if held.count == 0 || std::thread::panicking() {
            return;
        }
        let report = Report {
            callback,
            called_at: Location::caller(),
            locked_at: held.sites.iter().flatten().next_back().copied(),
        };
        held.report = Some(report);
        HELD.set(held);
        if PANICS {
            publish(&report);
        }
    }

    #[cold]
    fn publish(report: &Report) {
        let Report {
            callback,
            called_at,
            locked_at,
        } = report;
        let locked_at =
            locked_at.map_or_else(|| "an unknown place".to_owned(), ToString::to_string);
        let message = format!(
            "[ASUP-E206] {callback} at {called_at} runs code of the caller while this thread \
             holds a lock of the runtime, taken at {locked_at}"
        );
        if PANICS {
            std::panic::panic_any(message);
        }
        if is_new(report) {
            crate::tracing_compat::warn!("{message}");
        }
    }

    /// Whether nobody has heard of this place yet.
    fn is_new(report: &Report) -> bool {
        type Place = (&'static str, Site, Option<Site>);
        static KNOWN: std::sync::Mutex<Vec<Place>> = std::sync::Mutex::new(Vec::new());
        let mut known = KNOWN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let place = (report.callback, report.called_at, report.locked_at);
        let is_new = !known.contains(&place);
        if is_new {
            known.push(place);
        }
        is_new
    }
}

#[cfg(all(test, any(debug_assertions, feature = "lock-metrics")))]
mod tests {
    use super::{Counted, Mutex, MutexGuard, StoredWaker, before_callback, held_locks};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Wake, Waker};

    #[derive(Default)]
    struct Calls {
        wakes: AtomicUsize,
        drops: AtomicUsize,
    }

    struct Counting(Arc<Calls>);

    impl Wake for Counting {
        fn wake(self: Arc<Self>) {
            self.0.wakes.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Drop for Counting {
        fn drop(&mut self) {
            self.0.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn counting() -> (StoredWaker, Arc<Calls>) {
        let calls = Arc::new(Calls::default());
        let waker = Waker::from(Arc::new(Counting(Arc::clone(&calls))));
        (StoredWaker::from(waker), calls)
    }

    /// The text of the panic in `run`.
    fn report_of(run: impl FnOnce()) -> Option<String> {
        let payload = catch_unwind(AssertUnwindSafe(run)).err()?;
        let text = payload.downcast_ref::<String>().cloned();
        Some(text.unwrap_or_default())
    }

    #[test]
    fn a_waker_that_runs_under_a_counted_lock_is_reported() {
        type Call = fn(StoredWaker);
        let calls: [(&str, Call); 4] = [
            ("the clone of a waker", |waker| {
                let waker = std::mem::ManuallyDrop::new(waker);
                let _ = StoredWaker::clone(&waker);
            }),
            ("a wake", StoredWaker::wake),
            ("a wake", |waker| {
                std::mem::ManuallyDrop::new(waker).wake_by_ref();
            }),
            ("the drop of a waker", drop),
        ];
        for (name, call) in calls {
            let state = Mutex::new(0);
            let (waker, calls) = counting();
            let report = report_of(|| {
                let _state = state.lock();
                call(waker);
            })
            .expect(name);
            assert!(report.starts_with("[ASUP-E206] "), "{report}");
            assert!(report.contains(name), "{report}");
            let places = report.matches(file!()).count();
            assert_eq!(places, 2, "the call and the lock: {report}");
            assert_eq!(calls.wakes.load(Ordering::Relaxed), 0, "{name}");
            assert_eq!(held_locks(), Some(0), "{name}");
            assert!(state.try_lock().is_some(), "{name}: the lock is free");
        }
    }

    #[test]
    fn a_waker_runs_freely_without_a_counted_lock() {
        let (waker, calls) = counting();
        let plain = crate::sync::pl::Mutex::new(0);
        let guard = plain.lock();
        waker.clone().wake();
        waker.wake_by_ref();
        drop(waker);
        drop(guard);
        assert_eq!(calls.wakes.load(Ordering::Relaxed), 2);
        assert_eq!(calls.drops.load(Ordering::Relaxed), 1);

        // Moving one in or out of a locked state runs none of its code.
        let (waker, calls) = counting();
        let state = Mutex::new(None);
        *state.lock() = Some(waker);
        let waker = state.lock().take().unwrap();
        assert!(waker.will_wake(&waker));
        waker.wake();
        assert_eq!(calls.wakes.load(Ordering::Relaxed), 1);
        assert_eq!(calls.drops.load(Ordering::Relaxed), 1);

        let guard = state.lock();
        StoredWaker::noop().into_waker().wake();
        drop(guard);
    }

    #[test]
    fn a_plain_guard_and_a_callback_count_too() {
        let plain = crate::sync::pl::Mutex::new(7);
        let guard = Counted::new(plain.lock());
        assert_eq!((*guard, held_locks()), (7, Some(1)));
        let report = report_of(|| before_callback("an observer")).unwrap();
        assert!(report.contains("an observer"), "{report}");
        let again = report_of(|| drop(guard));
        assert_eq!(again, Some(report), "nobody else heard of it");
        assert_eq!(held_locks(), Some(0));
        before_callback("an observer");
    }

    #[test]
    fn a_report_that_somebody_catches_comes_again_with_the_last_lock() {
        let (outer, inner) = (Mutex::new(()), Mutex::new(()));
        let (waker, calls) = counting();
        let report = report_of(|| {
            let outer = outer.lock();
            let inner = inner.lock();
            let caught = report_of(|| waker.wake());
            assert!(caught.is_some());
            drop(outer);
            assert_eq!(held_locks(), Some(1), "released in another order");
            drop(inner);
        });
        assert!(report.is_some_and(|it| it.contains("a wake")));
        assert_eq!(calls.drops.load(Ordering::Relaxed), 1);
        assert_eq!(held_locks(), Some(0));
        drop(outer.lock());
    }

    #[test]
    fn a_thread_that_unwinds_is_left_alone() {
        let state = Mutex::new(());
        let (waker, calls) = counting();
        let report = report_of(|| {
            let _state = state.lock();
            let _waker = waker;
            std::panic::panic_any("the first panic".to_owned());
        });
        assert_eq!(report.as_deref(), Some("the first panic"));
        assert_eq!(calls.drops.load(Ordering::Relaxed), 1);
        assert_eq!(held_locks(), Some(0));
        drop(state.lock());
    }

    #[test]
    fn more_locks_than_a_thread_can_name_still_count() {
        let locks: Vec<_> = (0..20).map(Mutex::new).collect();
        let mut guards: Vec<_> = locks.iter().map(Mutex::lock).collect();
        assert!(locks[3].try_lock().is_none());
        assert_eq!(held_locks(), Some(20));
        assert!(report_of(|| before_callback("an observer")).is_some());
        while guards.len() > 1 {
            drop(guards.swap_remove(guards.len() / 2));
            assert_eq!(held_locks(), Some(guards.len()));
        }
        assert!(report_of(|| guards.clear()).is_some());
        assert_eq!(held_locks(), Some(0));
    }

    #[test]
    fn a_guard_stays_on_its_thread() {
        trait NotSend<Hint> {
            fn holds() {}
        }
        impl<T: ?Sized> NotSend<()> for T {}
        impl<T: ?Sized + Send> NotSend<u8> for T {}
        fn is_sync<T: Sync>() {}

        // Does not compile if the guard is `Send`: both implementations would fit.
        <MutexGuard<'static, ()> as NotSend<_>>::holds();
        is_sync::<MutexGuard<'static, ()>>();
    }
}
