//! One dispatcher per caller-supplied reactor allocation (8ynh18).
//!
//! The registry owns neither a reactor nor a live driver. It retains only weak
//! identities and vacant token generations, so sharing grants no new I/O
//! authority and cannot keep a runtime alive. Lookup is construction-only;
//! registration, polling and wakeup do not consult a process-wide lock.
//!
//! Constructor groups retain separate leader flags (clones keep their group's
//! flag). A scheduler follower assumes its own timer wheel is driven by that
//! leader, which is false for another runtime. A shared physical poll gate
//! serializes backend polls; another group's turn waits only within its own
//! timeout instead of returning the local-follower `None` result. Its own
//! wake can interrupt that gate wait without waiting for the other runtime.

// This split implementation shares its parent module's private driver and
// reactor machinery as one unit (as otel/queued.rs and transport_rq/bonded.rs
// do).
#[allow(clippy::wildcard_imports)]
use super::*;
use crate::sync::counted;
use crate::sync::pl::Condvar;
use std::sync::OnceLock;

#[path = "poll_gate.rs"]
mod poll_gate;
use poll_gate::PollGate;

static REACTORS: OnceLock<Mutex<Vec<Arc<ReactorSlot>>>> = OnceLock::new();

struct ReactorSlot {
    reactor: Weak<dyn Reactor>,
    state: Mutex<SlotState>,
    retired: Condvar,
}

enum SlotState {
    // No wakers may remain here. Keep generations across driver incarnations:
    // delayed backend events and cleanup from an older driver must not name a
    // newly registered source, even when the caller retains the same reactor.
    Vacant(TokenSlab<SharedWaker>),
    Live(Weak<DriverOwner>),
}

/// Lifetime shared by independently constructed handles of the same reactor.
/// The handle's ordinary fields preserve its existing hot paths and lock API.
/// When its last owner leaves, backend registrations are retired before their
/// waiters are notified. A socket retained by another executor can then re-poll
/// and bind to a live driver instead of remaining parked forever (GH#85).
pub(super) struct DriverOwner {
    inner: Arc<Mutex<IoDriver>>,
    reactor: Arc<dyn Reactor>,
    capabilities: IoReactorCapabilitySnapshot,
    poll_gate: Arc<PollGate>,
    events_capacity: usize,
    slot: Arc<ReactorSlot>,
    registration_notifiers: counted::Mutex<Vec<Weak<dyn Fn() + Send + Sync>>>,
    registration_notifications_armed: AtomicBool,
}

impl DriverOwner {
    #[cfg(not(target_arch = "wasm32"))]
    fn register_host_notifier(&self, notifier: Weak<dyn Fn() + Send + Sync>) {
        let mut registered = self.registration_notifiers.lock();
        registered.retain(|notifier| notifier.strong_count() != 0);
        if !registered.iter().any(|current| current.ptr_eq(&notifier)) {
            registered.push(notifier);
        }
        self.registration_notifications_armed
            .store(!registered.is_empty(), Ordering::Release);
    }

    /// Publishing a registration can invalidate a host's indefinite idle wait.
    /// Share this boundary across every participant of the physical dispatcher,
    /// including independently constructed handles of the same reactor Arc.
    pub(super) fn notify_registration(&self) {
        if !self.registration_notifications_armed.load(Ordering::Acquire) {
            return;
        }
        let mut live = smallvec::SmallVec::<[Arc<dyn Fn() + Send + Sync>; 2]>::new();
        {
            let mut registered = self.registration_notifiers.lock();
            registered.retain(|notifier| {
                if let Some(notifier) = notifier.upgrade() {
                    live.push(notifier);
                    true
                } else {
                    false
                }
            });
            self.registration_notifications_armed
                .store(!registered.is_empty(), Ordering::Release);
        }
        // Neither the driver gate nor the subscription list is held. The
        // callback and its final captured destructor may reenter either one.
        for notifier in live {
            before_callback("a registration notifier");
            Self::contain_registration_notification(|| notifier());
            Self::contain_registration_notification(|| drop(notifier));
        }
    }

    fn contain_registration_notification(effect: impl FnOnce()) {
        if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(effect))
            && let Err(secondary) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(payload)))
        {
            std::mem::forget(secondary);
        }
    }
}

pub(super) fn handle(reactor: Arc<dyn Reactor>, capacity: Option<usize>) -> IoDriverHandle {
    // A backend hook may run user code: do not call it under registry/slot locks.
    let capabilities = reactor.capability_snapshot();
    let identity = Arc::downgrade(&reactor);
    let slot = {
        let mut slots = REACTORS.get_or_init(|| Mutex::new(Vec::new())).lock();
        // Dead slots contain only vacant storage and weak references. In
        // particular, removing one here cannot run a user's waker destructor.
        slots.retain(|slot| slot.reactor.strong_count() != 0);
        if let Some(slot) = slots.iter().find(|slot| slot.reactor.ptr_eq(&identity)) {
            Arc::clone(slot)
        } else {
            let slot = Arc::new(ReactorSlot {
                reactor: identity,
                state: Mutex::new(SlotState::Vacant(TokenSlab::new())),
                retired: Condvar::new(),
            });
            slots.push(Arc::clone(&slot));
            slot
        }
    };

    let owner = {
        let mut state = slot.state.lock();
        loop {
            match &mut *state {
                SlotState::Vacant(slab) => {
                    // Allocate before taking the saved slab: a rejected
                    // capacity must not erase its generations during unwind.
                    let mut driver = match capacity {
                        Some(capacity) => IoDriver::with_capacity(reactor.clone(), capacity),
                        None => IoDriver::new(reactor.clone()),
                    };
                    driver.wakers = std::mem::take(slab);
                    let events_capacity = driver.events.capacity();
                    let owner = Arc::new(DriverOwner {
                        inner: Arc::new(Mutex::new(driver)),
                        reactor: reactor.clone(),
                        capabilities,
                        poll_gate: Arc::new(PollGate::default()),
                        events_capacity,
                        slot: Arc::clone(&slot),
                        registration_notifiers: counted::Mutex::new(Vec::new()),
                        registration_notifications_armed: AtomicBool::new(false),
                    });
                    *state = SlotState::Live(Arc::downgrade(&owner));
                    break owner;
                }
                SlotState::Live(live) => {
                    if let Some(owner) = live.upgrade() {
                        break owner;
                    }
                    // The last Arc can be gone before its destructor starts.
                    // Do not reset the token namespace in that window. Drop
                    // finishes backend cleanup, then publishes the vacant
                    // slab before notifying wakers and releases this waiter.
                    slot.retired.wait(&mut state);
                }
            }
        }
    };

    participant(owner)
}

impl IoDriverHandle {
    /// Subscribe without retaining an embedding host in the shared dispatcher.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn register_host_notifier(&self, notifier: Weak<dyn Fn() + Send + Sync>) {
        self._shared_owner.register_host_notifier(notifier);
    }

    /// Have the reactor call `notifier` when readiness arrives between two polls.
    pub(crate) fn register_readiness_notifier(&self, notifier: Weak<dyn Fn() + Send + Sync>) {
        self.reactor.register_readiness_notifier(notifier);
    }

    /// Give each runtime its own poll election and retained wake state while
    /// sharing the existing dispatcher, registrations and physical poll gate.
    /// Ordinary clones within that runtime still share the same election.
    pub(crate) fn for_runtime(&self) -> Self {
        let mut handle = participant(Arc::clone(&self._shared_owner));
        handle.service = Some(Arc::new(RuntimeIoService::new()));
        handle
    }
}

fn participant(owner: Arc<DriverOwner>) -> IoDriverHandle {
    IoDriverHandle {
        inner: Arc::clone(&owner.inner),
        reactor: Arc::new(ParticipantReactor {
            backend: Arc::clone(&owner.reactor),
            driver: Arc::downgrade(&owner.inner),
            poll_gate: Arc::clone(&owner.poll_gate),
            events_capacity: owner.events_capacity,
            woken: AtomicBool::new(false),
        }),
        capabilities: owner.capabilities,
        is_polling: Arc::new(AtomicBool::new(false)),
        service: None,
        _shared_owner: owner,
    }
}

/// One runtime's polling participant. Registrations may retain this transport
/// adapter without retaining the dispatcher or any task wakers.
struct ParticipantReactor {
    backend: Arc<dyn Reactor>,
    driver: Weak<Mutex<IoDriver>>,
    poll_gate: Arc<PollGate>,
    events_capacity: usize,
    // A peer can consume the physical eventfd/pipe wake while this participant
    // waits for the poll gate. Retain the logical wake until our own turn.
    woken: AtomicBool,
}

impl Reactor for ParticipantReactor {
    fn capability_snapshot(&self) -> IoReactorCapabilitySnapshot {
        self.backend.capability_snapshot()
    }

    fn register(&self, source: &dyn Source, token: Token, interest: Interest) -> io::Result<()> {
        self.backend.register(source, token, interest)
    }

    fn modify(&self, token: Token, interest: Interest) -> io::Result<()> {
        self.backend.modify(token, interest)
    }

    fn take_error(&self, token: Token) -> Option<io::Error> {
        self.backend.take_error(token)
    }

    fn deregister(&self, token: Token) -> io::Result<()> {
        self.backend.deregister(token)
    }

    fn poll(&self, events: &mut Events, timeout: Option<Duration>) -> io::Result<usize> {
        events.clear();
        let Some((poll_guard, timeout)) = self.poll_gate.acquire(&self.woken, timeout) else {
            // This participant's own wake/budget ended its wait. Report a
            // completed empty turn, not the scheduler's local-follower result.
            return Ok(0);
        };

        // A preceding poll can release its ring before its driver extraction
        // runs. Before another backend wait starts, cross the same driver gate
        // used by mutations: otherwise it could consume a mutator's wake and
        // re-enter the ring while that mutator holds the gate waiting for it.
        // The preliminary wake also releases an explicitly locked direct turn.
        if let Some(driver) = self.driver.upgrade() {
            drop(lock_for_mutation(&driver, self.backend.as_ref()));
        }
        // Concurrent participants can temporarily own the usual scratch
        // buffer. Give the empty replacement the dispatcher's capacity rather
        // than passing a zero-sized batch to a backend that honors the hint.
        if events.capacity() == 0 && self.events_capacity != 0 {
            *events = Events::with_capacity(self.events_capacity);
        }
        let timeout = if self.woken.swap(false, Ordering::AcqRel) {
            Some(Duration::ZERO)
        } else {
            timeout
        };
        let result = self.backend.poll(events, timeout);
        drop(poll_guard);
        result
    }

    fn wake(&self) -> io::Result<()> {
        // SeqCst: interrupt_waiters skips its mutex when it reads no waiter.
        self.woken.store(true, Ordering::SeqCst);
        // Notify the gate before user/backend code, including a failed wake.
        self.poll_gate.interrupt_waiters();
        self.backend.wake()
    }

    fn registration_count(&self) -> usize {
        self.backend.registration_count()
    }

    fn register_readiness_notifier(&self, notifier: Weak<dyn Fn() + Send + Sync>) {
        self.backend.register_readiness_notifier(notifier);
    }
}

impl Drop for DriverOwner {
    fn drop(&mut self) {
        let (vacant, tokens, wakers) = {
            let mut driver = lock_driver(&self.inner);
            let mut vacant = std::mem::take(&mut driver.wakers);
            let tokens: Vec<_> = vacant.iter().map(|(token, _)| token).collect();
            let mut wakers = std::mem::take(&mut driver.waker_buf);
            for &token in &tokens {
                if let Some(waker) = vacant.remove(token) {
                    wakers.push(waker);
                }
            }
            driver.service_tokens.clear();
            driver.interests.clear();
            driver.undispatched.clear();
            (vacant, tokens, wakers)
        };
        debug_assert!(vacant.is_empty());
        // Keep constructors waiting until backend cleanup finishes. Publishing
        // first would let a new driver's poll consume a cleanup wake and block
        // in io_uring again before deregister acquires the ring. There are no
        // live handle polls now, so cleanup needs no backend wake. Backend
        // calls run outside registry, slot and driver mutexes. As with ordinary
        // backend mutations, they must not recursively construct the same dispatcher.
        let mut first_panic = None;
        for token in tokens {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                for _ in 0..2 {
                    match self.reactor.deregister(Token::new(token.to_usize())) {
                        Ok(()) => break,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => break,
                        Err(_) => {}
                    }
                }
            }));
            if let Err(payload) = result {
                first_panic.get_or_insert(payload);
            }
        }
        {
            let mut state = self.slot.state.lock();
            *state = SlotState::Vacant(vacant);
        }
        self.slot.retired.notify_all();

        // remove(), not clear(), advanced each occupied generation and kept
        // permanently retired slots. Delayed events still cannot alias the new
        // driver even after cleanup failures. Publish before notifying wakers:
        // their callbacks or destructors may construct a new dispatcher. The
        // registration's weak owner already reports this driver as inactive,
        // even though self.inner remains alive until this destructor returns.
        // Merely dropping the wakers would strand operations that can rebind
        // when polled by another executor (GH#85).
        if let Err(payload) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| wake_each(wakers)))
        {
            first_panic.get_or_insert(payload);
        }
        if let Some(payload) = first_panic {
            std::panic::resume_unwind(payload);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::runtime::reactor_model::{LabReactorModel, ReactorOperation};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicUsize;
    use std::task::Wake;

    #[derive(Default)]
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn register(driver: &IoDriverHandle, source: &UnixStream) -> (IoRegistration, Arc<Counter>) {
        let counter = Arc::new(Counter::default());
        let registration = driver
            .register(
                source,
                Interest::READABLE,
                Waker::from(Arc::clone(&counter)),
            )
            .expect("register source");
        (registration, counter)
    }

    #[test]
    fn independent_handles_dispatch_both_owners_without_token_collision() {
        let reactor = Arc::new(LabReactorModel::new());
        let first = IoDriverHandle::new(reactor.clone());
        let second = IoDriverHandle::with_capacity(reactor.clone(), 7);
        let (a, _peer_a) = UnixStream::pair().unwrap();
        let (b, _peer_b) = UnixStream::pair().unwrap();
        let (a, count_a) = register(&first, &a);
        let (b, count_b) = register(&second, &b);
        assert_ne!(a.token(), b.token());
        reactor.set_ready(a.token(), Interest::READABLE).unwrap();
        reactor.set_ready(b.token(), Interest::READABLE).unwrap();
        assert_eq!(
            second.turn_with(Some(Duration::ZERO), |_, _| {}).unwrap(),
            2
        );
        assert_eq!(count_a.0.load(Ordering::SeqCst), 1);
        assert_eq!(count_b.0.load(Ordering::SeqCst), 1);
        assert_eq!(first.stats().unknown_tokens, 0);
        drop(first);
        assert_eq!(second.waker_count(), 2);
        drop(a);
        assert_eq!(second.waker_count(), 1);
        drop(b);
        assert!(second.is_empty());
        assert_eq!(reactor.registration_count(), 0);
    }

    #[test]
    fn independent_handles_share_physical_poll_ownership_and_first_capacity() {
        let reactor = Arc::new(LabReactorModel::new());
        let first = IoDriverHandle::with_capacity(reactor.clone(), 17);
        let second = IoDriverHandle::with_capacity(reactor, 33);
        assert!(Arc::ptr_eq(&first.inner, &second.inner));
        assert!(Arc::ptr_eq(
            &first._shared_owner.poll_gate,
            &second._shared_owner.poll_gate
        ));
        assert!(!Arc::ptr_eq(&first.is_polling, &second.is_polling));
        let cloned = first.clone();
        assert!(Arc::ptr_eq(&first.is_polling, &cloned.is_polling));
        assert_eq!(second.lock().events.capacity(), 17);
        first.is_polling.store(true, Ordering::Release);
        let held_poll = first._shared_owner.poll_gate.lock();
        assert_eq!(
            cloned
                .try_turn_with(Some(Duration::ZERO), |_, _| {})
                .unwrap(),
            None
        );
        assert_eq!(
            second
                .try_turn_with(Some(Duration::ZERO), |_, _| {})
                .unwrap(),
            Some(0)
        );
        drop(held_poll);
        first.is_polling.store(false, Ordering::Release);
        assert_eq!(
            second
                .try_turn_with(Some(Duration::ZERO), |_, _| {})
                .unwrap(),
            Some(0)
        );
    }

    #[test]
    fn distinct_reactors_keep_separate_namespaces_and_driver_state() {
        let a = IoDriverHandle::new(Arc::new(LabReactorModel::new()));
        let b = IoDriverHandle::new(Arc::new(LabReactorModel::new()));
        assert!(!Arc::ptr_eq(&a.inner, &b.inner));
        assert!(!Arc::ptr_eq(&a.is_polling, &b.is_polling));
        let (source, _peer) = UnixStream::pair().unwrap();
        let (ra, _) = register(&a, &source);
        let (rb, _) = register(&b, &source);
        assert_eq!(
            ra.token(),
            rb.token(),
            "fresh independent reactors retain deterministic tokens"
        );
    }

    #[test]
    fn retired_driver_cleans_registrations_and_never_reissues_old_tokens() {
        let reactor = Arc::new(LabReactorModel::new());
        let first = IoDriverHandle::new(reactor.clone());
        let (source, _peer) = UnixStream::pair().unwrap();
        let (old, old_count) = register(&first, &source);
        let old_token = old.token();
        let weak = Arc::downgrade(&first.inner);
        drop(first);
        assert!(weak.upgrade().is_none());
        assert_eq!(reactor.registration_count(), 0);
        assert_eq!(old_count.0.load(Ordering::SeqCst), 1);
        let second = IoDriverHandle::new(reactor.clone());
        let (fresh, fresh_count) = register(&second, &source);
        assert_ne!(old_token, fresh.token());
        drop(old); // Its obsolete Weak must not deregister the new incarnation.
        assert_eq!(reactor.registration_count(), 1);
        reactor
            .set_ready(fresh.token(), Interest::READABLE)
            .unwrap();
        second.turn_with(Some(Duration::ZERO), |_, _| {}).unwrap();
        assert_eq!(
            old_count.0.load(Ordering::SeqCst),
            1,
            "fresh readiness must not wake the retired registration again"
        );
        assert_eq!(fresh_count.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn failed_retirement_cleanup_cannot_alias_the_next_driver() {
        let reactor = Arc::new(LabReactorModel::new());
        let first = IoDriverHandle::new(reactor.clone());
        let (old_source, _old_peer) = UnixStream::pair().unwrap();
        let (source, _peer) = UnixStream::pair().unwrap();
        let (old, old_count) = register(&first, &old_source);
        let token = old.token();
        for _ in 0..2 {
            reactor
                .fail_next(
                    ReactorOperation::Deregister,
                    Some(token),
                    io::ErrorKind::Other,
                )
                .unwrap();
        }
        drop(first);
        assert_eq!(old_count.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            reactor.registration_count(),
            1,
            "injected cleanup failure retained the old backend token"
        );
        let second = IoDriverHandle::new(reactor.clone());
        let (fresh, fresh_count) = register(&second, &source);
        assert_ne!(fresh.token(), token);
        reactor.set_ready(token, Interest::READABLE).unwrap();
        reactor
            .set_ready(fresh.token(), Interest::READABLE)
            .unwrap();
        second.turn_with(Some(Duration::ZERO), |_, _| {}).unwrap();
        assert_eq!(
            old_count.0.load(Ordering::SeqCst),
            1,
            "a delayed old token must not dispatch after the retirement wake"
        );
        assert_eq!(fresh_count.0.load(Ordering::SeqCst), 1);
        assert_eq!(second.stats().unknown_tokens, 1);
        reactor.deregister(token).unwrap();
        drop(old);
        drop(fresh);
        assert_eq!(reactor.registration_count(), 0);
    }

    #[test]
    fn retirement_notifies_external_waiters_and_cleans_every_registration() {
        let backend = Arc::new(LabReactorModel::new());
        let driver = IoDriverHandle::new(backend.clone());
        let (source_a, _peer_a) = UnixStream::pair().unwrap();
        let (source_b, _peer_b) = UnixStream::pair().unwrap();
        let (a, count_a) = register(&driver, &source_a);
        let (b, count_b) = register(&driver, &source_b);
        let weak = Arc::downgrade(&driver.inner);
        assert_eq!(backend.registration_count(), 2);
        assert_eq!(count_a.0.load(Ordering::SeqCst), 0);
        assert_eq!(count_b.0.load(Ordering::SeqCst), 0);

        // No readiness event or reactor turn occurs. Final-owner retirement
        // itself must notify each parked external waiter so it can rebind.
        drop(driver);

        assert_eq!(count_a.0.load(Ordering::SeqCst), 1);
        assert_eq!(count_b.0.load(Ordering::SeqCst), 1);
        assert!(!a.is_active());
        assert!(!b.is_active());
        assert!(weak.upgrade().is_none());
        assert_eq!(backend.registration_count(), 0);
        drop(a);
        drop(b);
        assert_eq!(count_a.0.load(Ordering::SeqCst), 1);
        assert_eq!(count_b.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn retirement_waits_for_the_final_shared_dispatcher_participant() {
        for independent_constructor in [false, true] {
            let backend = Arc::new(LabReactorModel::new());
            let first = IoDriverHandle::new(backend.clone());
            let second = if independent_constructor {
                IoDriverHandle::new(backend.clone())
            } else {
                first.for_runtime()
            };
            let cloned = first.clone();
            let (source, _peer) = UnixStream::pair().unwrap();
            let (registration, count) = register(&first, &source);
            assert!(Arc::ptr_eq(&first.inner, &second.inner));

            drop(first);
            drop(cloned);
            assert_eq!(count.0.load(Ordering::SeqCst), 0);
            assert!(registration.is_active());
            assert_eq!(second.waker_count(), 1);
            assert_eq!(backend.registration_count(), 1);

            drop(second);
            assert_eq!(count.0.load(Ordering::SeqCst), 1);
            assert!(!registration.is_active());
            assert_eq!(backend.registration_count(), 0);
        }
    }

    struct PanicFirstRetirementWake {
        calls: Arc<AtomicUsize>,
    }

    impl Wake for PanicFirstRetirementWake {
        fn wake(self: Arc<Self>) {
            let previous = self.calls.fetch_add(1, Ordering::SeqCst);
            assert_ne!(previous, 0, "injected retirement wake panic");
        }
    }

    #[test]
    fn retirement_continues_notifying_after_a_waker_panics() {
        let backend = Arc::new(LabReactorModel::new());
        let driver = IoDriverHandle::new(backend.clone());
        let weak = Arc::downgrade(&driver.inner);
        let calls = Arc::new(AtomicUsize::new(0));
        let (a, _peer_a) = UnixStream::pair().unwrap();
        let (b, _peer_b) = UnixStream::pair().unwrap();
        let (c, _peer_c) = UnixStream::pair().unwrap();
        let sources = [a, b, c];
        let registrations: Vec<_> = sources
            .iter()
            .map(|source| {
                driver
                    .register(
                        source,
                        Interest::READABLE,
                        Waker::from(Arc::new(PanicFirstRetirementWake {
                            calls: Arc::clone(&calls),
                        })),
                    )
                    .unwrap()
            })
            .collect();

        // Whichever detached waker runs first panics. Every later distinct
        // waiter must still be notified before that panic is propagated.
        let retired = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(driver)));
        assert!(
            retired.is_err(),
            "retirement must preserve the callback panic"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(backend.registration_count(), 0);
        assert!(weak.upgrade().is_none());
        assert!(
            registrations
                .iter()
                .all(|registration| !registration.is_active())
        );
        let next = IoDriverHandle::new(backend.clone());
        assert!(
            next.is_empty(),
            "a wake panic must not strand the namespace"
        );
        drop(registrations);
        assert_eq!(backend.registration_count(), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn registry_does_not_keep_a_reactor_or_waker_alive() {
        let reactor = Arc::new(LabReactorModel::new());
        let reactor_weak = Arc::downgrade(&reactor);
        let driver = IoDriverHandle::new(reactor);
        let (source, _peer) = UnixStream::pair().unwrap();
        let (registration, counter) = register(&driver, &source);
        let counter_weak = Arc::downgrade(&counter);
        drop(counter);
        drop(driver);
        assert!(counter_weak.upgrade().is_none());
        // The registration itself still explicitly owns a reactor Arc.
        drop(registration);
        assert!(reactor_weak.upgrade().is_none());
    }

    #[test]
    fn concurrent_constructors_choose_one_driver() {
        let reactor: Arc<dyn Reactor> = Arc::new(LabReactorModel::new());
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut workers = Vec::new();
        for _ in 0..8 {
            let reactor = Arc::clone(&reactor);
            let barrier = Arc::clone(&barrier);
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                IoDriverHandle::new(reactor)
            }));
        }
        let handles: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        for handle in &handles[1..] {
            assert!(Arc::ptr_eq(&handles[0].inner, &handle.inner));
            assert!(Arc::ptr_eq(
                &handles[0]._shared_owner.poll_gate,
                &handle._shared_owner.poll_gate
            ));
        }
    }

    struct RetirementProbe {
        backend: LabReactorModel,
        slot: OnceLock<Weak<ReactorSlot>>,
        calls: AtomicUsize,
        published_early: AtomicBool,
        panic_next: AtomicBool,
    }

    impl Reactor for RetirementProbe {
        fn register(
            &self,
            source: &dyn Source,
            token: Token,
            interest: Interest,
        ) -> io::Result<()> {
            self.backend.register(source, token, interest)
        }

        fn modify(&self, token: Token, interest: Interest) -> io::Result<()> {
            self.backend.modify(token, interest)
        }

        fn deregister(&self, token: Token) -> io::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let slot = self.slot.get().and_then(Weak::upgrade).unwrap();
            if matches!(*slot.state.lock(), SlotState::Vacant(_)) {
                self.published_early.store(true, Ordering::SeqCst);
            }
            let result = self.backend.deregister(token);
            assert!(
                !self.panic_next.swap(false, Ordering::SeqCst),
                "injected retirement callback panic"
            );
            result
        }

        fn poll(&self, events: &mut Events, timeout: Option<Duration>) -> io::Result<usize> {
            self.backend.poll(events, timeout)
        }

        fn wake(&self) -> io::Result<()> {
            self.backend.wake()
        }

        fn registration_count(&self) -> usize {
            self.backend.registration_count()
        }
    }

    fn retirement_probe() -> (Arc<RetirementProbe>, IoDriverHandle) {
        let backend = Arc::new(RetirementProbe {
            backend: LabReactorModel::new(),
            slot: OnceLock::new(),
            calls: AtomicUsize::new(0),
            published_early: AtomicBool::new(false),
            panic_next: AtomicBool::new(false),
        });
        let driver = IoDriverHandle::new(backend.clone());
        assert!(
            backend
                .slot
                .set(Arc::downgrade(&driver._shared_owner.slot))
                .is_ok()
        );
        (backend, driver)
    }

    #[test]
    fn retirement_finishes_all_backend_cleanup_before_publishing_the_namespace() {
        for panic in [false, true] {
            let (backend, driver) = retirement_probe();
            let (source_a, _peer_a) = UnixStream::pair().unwrap();
            let (source_b, _peer_b) = UnixStream::pair().unwrap();
            let (a, _) = register(&driver, &source_a);
            let (b, _) = register(&driver, &source_b);
            backend.panic_next.store(panic, Ordering::SeqCst);
            let retired = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                drop(driver);
            }));
            assert_eq!(retired.is_err(), panic);
            assert_eq!(backend.calls.load(Ordering::SeqCst), 2);
            assert!(!backend.published_early.load(Ordering::SeqCst));
            assert_eq!(backend.registration_count(), 0);
            let next = IoDriverHandle::new(backend.clone());
            assert!(
                next.is_empty(),
                "a caught backend panic must not strand construction"
            );
            drop(a);
            drop(b);
        }
    }

    struct ReenterOnRetirementWake {
        backend: Arc<LabReactorModel>,
        slot: Weak<ReactorSlot>,
        old_registration: Arc<Mutex<Option<IoRegistration>>>,
        replacement: Arc<Mutex<Option<IoDriverHandle>>>,
    }

    impl Wake for ReenterOnRetirementWake {
        fn wake(self: Arc<Self>) {
            assert_eq!(self.backend.registration_count(), 0);
            let slot = self.slot.upgrade().expect("retiring slot still exists");
            let state = slot
                .state
                .try_lock()
                .expect("retirement must release the slot lock before waking");
            assert!(matches!(*state, SlotState::Vacant(_)));
            drop(state);

            {
                let mut old = self.old_registration.lock();
                let old = old.as_mut().expect("external registration remains owned");
                let driver = old
                    .driver
                    .upgrade()
                    .expect("the retiring destructor still holds its inner driver");
                assert!(
                    driver.try_lock().is_some(),
                    "wake callback holds no driver lock"
                );
                assert!(
                    !old.is_active(),
                    "an inner Arc alone is not a live dispatcher"
                );
                assert_eq!(
                    old.rearm(Interest::READABLE, Waker::noop())
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::NotConnected
                );
                assert_eq!(
                    old.set_interest(Interest::WRITABLE).unwrap_err().kind(),
                    io::ErrorKind::NotConnected
                );
                assert!(!old.update_waker(Waker::noop().clone()));
            }

            // The namespace must already be published: constructing a new
            // participant for this backend cannot wait for our own callback.
            let replacement = IoDriverHandle::new(self.backend.clone());
            assert!(replacement.is_empty());
            *self.replacement.lock() = Some(replacement);
        }
    }

    #[test]
    fn retirement_wake_can_reenter_with_an_inactive_old_registration() {
        let backend = Arc::new(LabReactorModel::new());
        let driver = IoDriverHandle::new(backend.clone());
        let weak = Arc::downgrade(&driver.inner);
        let old_registration = Arc::new(Mutex::new(None));
        let replacement = Arc::new(Mutex::new(None));
        let (source, _peer) = UnixStream::pair().unwrap();
        let old = driver
            .register(
                &source,
                Interest::READABLE,
                Waker::from(Arc::new(ReenterOnRetirementWake {
                    backend: backend.clone(),
                    slot: Arc::downgrade(&driver._shared_owner.slot),
                    old_registration: Arc::clone(&old_registration),
                    replacement: Arc::clone(&replacement),
                })),
            )
            .unwrap();
        let old_token = old.token();
        *old_registration.lock() = Some(old);

        drop(driver);

        assert!(weak.upgrade().is_none());
        let next = replacement
            .lock()
            .take()
            .expect("the retirement wake constructed a replacement dispatcher");
        let (fresh, count) = register(&next, &source);
        assert_ne!(fresh.token(), old_token);
        let old = old_registration.lock().take();
        drop(old);
        assert_eq!(backend.registration_count(), 1);
        backend
            .set_ready(fresh.token(), Interest::READABLE)
            .unwrap();
        assert_eq!(next.turn_with(Some(Duration::ZERO), |_, _| {}).unwrap(), 1);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        drop(fresh);
        drop(next);
        assert_eq!(backend.registration_count(), 0);
    }

    struct ReenterOnDrop {
        backend: Arc<dyn Reactor>,
        replacement: Arc<Mutex<Option<IoDriverHandle>>>,
    }

    // The waker exists for its destructor, so Waker::noop() cannot stand in.
    #[allow(clippy::manual_noop_waker)]
    impl Wake for ReenterOnDrop {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for ReenterOnDrop {
        fn drop(&mut self) {
            let replacement = IoDriverHandle::new(Arc::clone(&self.backend));
            *self.replacement.lock() = Some(replacement);
        }
    }

    #[test]
    fn retiring_waker_destructor_can_construct_the_next_dispatcher() {
        let backend = Arc::new(LabReactorModel::new());
        let driver = IoDriverHandle::new(backend.clone());
        let replacement = Arc::new(Mutex::new(None));
        let (source, _peer) = UnixStream::pair().unwrap();
        let old = driver
            .register(
                &source,
                Interest::READABLE,
                Waker::from(Arc::new(ReenterOnDrop {
                    backend: backend.clone(),
                    replacement: Arc::clone(&replacement),
                })),
            )
            .unwrap();
        let token = old.token();
        drop(driver);
        let next = replacement
            .lock()
            .take()
            .expect("reentrant constructor completed");
        assert_eq!(backend.registration_count(), 0);
        let (fresh, _) = register(&next, &source);
        assert_ne!(fresh.token(), token);
        drop(old);
        assert_eq!(backend.registration_count(), 1);
        drop(fresh);
        drop(next);
        assert_eq!(backend.registration_count(), 0);
    }

    #[test]
    fn another_participants_poll_budget_is_not_a_local_follower_result() {
        let backend = Arc::new(LabReactorModel::new());
        let leader = IoDriverHandle::new(backend.clone());
        let participant = IoDriverHandle::new(backend);
        let gate = leader._shared_owner.poll_gate.lock();
        let (done, received) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let result = participant.try_turn_with(Some(Duration::from_millis(10)), |_, _| {});
            let _ = done.send(result);
        });
        // The competing physical turn stays claimed through the whole call.
        // It must return within its own budget, not wait for this guard or
        // tell its scheduler that a peer is processing its timer wheel.
        let result = received.recv_timeout(Duration::from_secs(5));
        drop(gate);
        thread.join().unwrap();
        assert_eq!(result.expect("own poll budget expired").unwrap(), Some(0));
    }

    #[test]
    fn a_peer_consuming_the_physical_wake_does_not_erase_the_owners_wake() {
        let backend = Arc::new(LabReactorModel::new());
        let peer = IoDriverHandle::new(backend.clone());
        let owner = IoDriverHandle::new(backend.clone());
        owner.wake().unwrap();
        peer.turn_with(Some(Duration::ZERO), |_, _| {}).unwrap();
        let before = backend.now();
        owner
            .turn_with(Some(Duration::from_secs(30)), |_, _| {})
            .unwrap();
        assert_eq!(
            backend.now(),
            before,
            "the owner's wake must keep its turn nonblocking"
        );
        owner
            .turn_with(Some(Duration::from_secs(1)), |_, _| {})
            .unwrap();
        assert_eq!(backend.now(), before.saturating_add_nanos(1_000_000_000));
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod host_notifications {
        use super::*;

        type HostCallback = Arc<dyn Fn() + Send + Sync>;

        fn counting_host_callback(calls: &Arc<AtomicUsize>) -> HostCallback {
            let calls = Arc::clone(calls);
            Arc::new(move || {
                calls.fetch_add(1, Ordering::SeqCst);
            })
        }

        #[test]
        fn shared_registration_notifies_each_host_through_independent_handles() {
            let backend = Arc::new(LabReactorModel::new());
            let first = IoDriverHandle::new(backend.clone()).for_runtime();
            let second = IoDriverHandle::with_capacity(backend.clone(), 7).for_runtime();
            let publisher = IoDriverHandle::new(backend.clone());
            assert!(Arc::ptr_eq(&first._shared_owner, &second._shared_owner));
            assert!(Arc::ptr_eq(&first._shared_owner, &publisher._shared_owner));
            assert!(!Arc::ptr_eq(&first.is_polling, &second.is_polling));

            let first_calls = Arc::new(AtomicUsize::new(0));
            let second_calls = Arc::new(AtomicUsize::new(0));
            let first_callback = counting_host_callback(&first_calls);
            let second_callback = counting_host_callback(&second_calls);
            first.register_host_notifier(Arc::downgrade(&first_callback));
            second.register_host_notifier(Arc::downgrade(&second_callback));

            // A separately constructed producer has no runtime-local subscriber
            // state. Both hosts must still learn about its new physical I/O work.
            std::thread::spawn(move || {
                let (source, _peer) = UnixStream::pair().unwrap();
                let (_registration, _) = register(&publisher, &source);
            })
            .join()
            .expect("external registration completes");
            assert_eq!(first_calls.load(Ordering::SeqCst), 1);
            assert_eq!(second_calls.load(Ordering::SeqCst), 1);

            let (source, _peer) = UnixStream::pair().unwrap();
            let (_registration, _) = register(&first, &source);
            assert_eq!(first_calls.load(Ordering::SeqCst), 2);
            assert_eq!(second_calls.load(Ordering::SeqCst), 2);

            backend
                .fail_next(ReactorOperation::Register, None, io::ErrorKind::Other)
                .unwrap();
            let (rejected, _rejected_peer) = UnixStream::pair().unwrap();
            let error = second
                .register(&rejected, Interest::READABLE, Waker::noop().clone())
                .expect_err("injected backend registration failure");
            assert_eq!(error.kind(), io::ErrorKind::Other);
            assert_eq!(first_calls.load(Ordering::SeqCst), 2);
            assert_eq!(second_calls.load(Ordering::SeqCst), 2);
        }

        #[test]
        fn host_notifier_registrations_are_weak_deduplicated_and_pruned() {
            let backend = Arc::new(LabReactorModel::new());
            let first = IoDriverHandle::new(backend.clone());
            let second = IoDriverHandle::new(backend);
            let calls = Arc::new(AtomicUsize::new(0));
            let callback = counting_host_callback(&calls);
            let weak = Arc::downgrade(&callback);
            first.register_host_notifier(weak.clone());
            first.register_host_notifier(weak.clone());
            second.register_host_notifier(weak.clone());
            assert_eq!(first._shared_owner.registration_notifiers.lock().len(), 1);

            let (source, _peer) = UnixStream::pair().unwrap();
            let (_registration, _) = register(&second, &source);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            drop(callback);
            assert!(
                weak.upgrade().is_none(),
                "a shared driver must not retain a host callback"
            );

            // Adding a new subscriber prunes the expired identity immediately.
            let replacement_calls = Arc::new(AtomicUsize::new(0));
            let replacement = counting_host_callback(&replacement_calls);
            second.register_host_notifier(Arc::downgrade(&replacement));
            assert_eq!(first._shared_owner.registration_notifiers.lock().len(), 1);
            let (next_source, _next_peer) = UnixStream::pair().unwrap();
            let (_next_registration, _) = register(&first, &next_source);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(replacement_calls.load(Ordering::SeqCst), 1);

            // Publication also prunes a subscriber that expired without a replacement.
            drop(replacement);
            let (last_source, _last_peer) = UnixStream::pair().unwrap();
            let (_last_registration, _) = register(&second, &last_source);
            assert!(
                first
                    ._shared_owner
                    .registration_notifiers
                    .lock()
                    .is_empty()
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(replacement_calls.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn host_registration_callbacks_run_outside_driver_and_subscriber_locks() {
            let backend = Arc::new(LabReactorModel::new());
            let driver = IoDriverHandle::new(backend.clone());
            let weak_owner = Arc::downgrade(&driver._shared_owner);
            let verified = Arc::new(AtomicUsize::new(0));
            let callback_verified = Arc::clone(&verified);
            let late_calls = Arc::new(AtomicUsize::new(0));
            let late_callback = counting_host_callback(&late_calls);
            let callback: HostCallback = Arc::new(move || {
                let owner = weak_owner.upgrade().expect("dispatcher remains live");
                assert!(
                    owner.inner.try_lock().is_some(),
                    "host callback must not run under the driver gate"
                );
                assert!(
                    owner.registration_notifiers.try_lock().is_some(),
                    "host callback must not run under the subscriber lock"
                );
                let reentered = IoDriverHandle::new(backend.clone());
                assert!(Arc::ptr_eq(&owner, &reentered._shared_owner));
                assert!(reentered.waker_count() > 0);
                reentered.register_host_notifier(Arc::downgrade(&late_callback));
                // A swallowed assertion panic must not count as a successful probe.
                callback_verified.fetch_add(1, Ordering::SeqCst);
            });
            driver.register_host_notifier(Arc::downgrade(&callback));

            let (source, _peer) = UnixStream::pair().unwrap();
            let (_registration, _) = register(&driver, &source);
            assert_eq!(verified.load(Ordering::SeqCst), 1);
            assert_eq!(driver._shared_owner.registration_notifiers.lock().len(), 2);

            let (next_source, _next_peer) = UnixStream::pair().unwrap();
            let (_next_registration, _) = register(&driver, &next_source);
            assert_eq!(verified.load(Ordering::SeqCst), 2);
            assert!(late_calls.load(Ordering::SeqCst) >= 1);
            assert_eq!(driver._shared_owner.registration_notifiers.lock().len(), 2);
        }

        #[test]
        fn host_callback_and_panic_payload_panics_do_not_skip_other_hosts() {
            struct PanicPayload(Arc<AtomicUsize>);

            impl Drop for PanicPayload {
                fn drop(&mut self) {
                    self.0.fetch_add(1, Ordering::SeqCst);
                    panic!("injected host panic-payload destructor failure");
                }
            }

            let driver = IoDriverHandle::new(Arc::new(LabReactorModel::new()));
            let attempts = Arc::new(AtomicUsize::new(0));
            let callback_attempts = Arc::clone(&attempts);
            let payload_drops = Arc::new(AtomicUsize::new(0));
            let callback_payload_drops = Arc::clone(&payload_drops);
            let panicking: HostCallback = Arc::new(move || {
                callback_attempts.fetch_add(1, Ordering::SeqCst);
                std::panic::panic_any(PanicPayload(Arc::clone(&callback_payload_drops)));
            });
            let healthy_calls = Arc::new(AtomicUsize::new(0));
            let healthy = counting_host_callback(&healthy_calls);
            driver.register_host_notifier(Arc::downgrade(&panicking));
            driver.register_host_notifier(Arc::downgrade(&healthy));

            let (source, _peer) = UnixStream::pair().unwrap();
            let (_registration, _) = register(&driver, &source);
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
            assert_eq!(payload_drops.load(Ordering::SeqCst), 1);
            assert_eq!(healthy_calls.load(Ordering::SeqCst), 1);
            assert_eq!(driver.waker_count(), 1);
        }

        #[test]
        fn host_callback_capture_retirement_runs_unlocked_and_contains_panics() {
            struct Capture {
                owner: Weak<DriverOwner>,
                verified: Arc<AtomicUsize>,
            }

            impl Drop for Capture {
                fn drop(&mut self) {
                    let owner = self.owner.upgrade().expect("dispatcher remains live");
                    assert!(
                        owner.inner.try_lock().is_some(),
                        "capture destruction must not hold the driver gate"
                    );
                    assert!(
                        owner.registration_notifiers.try_lock().is_some(),
                        "capture destruction must not hold the subscriber lock"
                    );
                    self.verified.fetch_add(1, Ordering::SeqCst);
                    panic!("injected host capture destructor failure");
                }
            }

            let driver = IoDriverHandle::new(Arc::new(LabReactorModel::new()));
            let verified = Arc::new(AtomicUsize::new(0));
            let owner: Arc<Mutex<Option<HostCallback>>> = Arc::new(Mutex::new(None));
            let weak_owner = Arc::downgrade(&owner);
            let capture = Capture {
                owner: Arc::downgrade(&driver._shared_owner),
                verified: Arc::clone(&verified),
            };
            let callback: HostCallback = Arc::new(move || {
                let _keep_capture = &capture;
                let owner = weak_owner.upgrade().expect("callback owner remains live");
                let retired = owner.lock().take();
                drop(retired);
            });
            let weak_callback = Arc::downgrade(&callback);
            driver.register_host_notifier(weak_callback.clone());
            *owner.lock() = Some(callback);

            let healthy_calls = Arc::new(AtomicUsize::new(0));
            let healthy = counting_host_callback(&healthy_calls);
            driver.register_host_notifier(Arc::downgrade(&healthy));
            let (source, _peer) = UnixStream::pair().unwrap();
            let (_registration, _) = register(&driver, &source);
            assert!(owner.lock().is_none());
            assert!(weak_callback.upgrade().is_none());
            assert_eq!(verified.load(Ordering::SeqCst), 1);
            assert_eq!(healthy_calls.load(Ordering::SeqCst), 1);

            let (next_source, _next_peer) = UnixStream::pair().unwrap();
            let (_next_registration, _) = register(&driver, &next_source);
            assert_eq!(healthy_calls.load(Ordering::SeqCst), 2);
            assert_eq!(verified.load(Ordering::SeqCst), 1);
            assert_eq!(driver._shared_owner.registration_notifiers.lock().len(), 1);
        }
    }

    #[cfg(target_os = "linux")]
    mod native {
        use super::*;
        use crate::runtime::RuntimeBuilder;
        use crate::runtime::reactor::EpollReactor;
        use std::future::{Future, poll_fn};
        use std::io::{Read, Write};
        use std::pin::pin;
        use std::sync::mpsc;
        use std::task::Poll;

        const WATCHDOG: Duration = Duration::from_secs(5);

        struct Rescue {
            requested: AtomicBool,
            wakers: Mutex<[Option<Waker>; 2]>,
        }

        impl Rescue {
            fn release(&self) {
                self.requested.store(true, Ordering::Release);
                let wakers = self.wakers.lock().clone();
                for waker in wakers.into_iter().flatten() {
                    waker.wake();
                }
            }
        }

        async fn receive_one(
            index: usize,
            source: UnixStream,
            parked: mpsc::Sender<(usize, Token)>,
            timer_fired: mpsc::Sender<()>,
            rescue: Arc<Rescue>,
        ) -> io::Result<u8> {
            source.set_nonblocking(true)?;
            let cx = crate::Cx::current().expect("native runtime context");
            let driver = cx.io_driver_handle().expect("runtime I/O driver");
            let mut registration: Option<IoRegistration> = None;
            let mut parked_sent = false;
            let mut received = None;
            let mut timer_done = index == 0;
            let mut timer = pin!(crate::time::sleep(
                crate::time::wall_now(),
                Duration::from_millis(50),
            ));
            let result = poll_fn(|task_cx| {
                rescue.wakers.lock()[index] = Some(task_cx.waker().clone());
                if rescue.requested.load(Ordering::Acquire) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "test watchdog rescue is not successful I/O",
                    )));
                }
                if !timer_done && timer.as_mut().poll(task_cx).is_ready() {
                    timer_done = true;
                    let _ = timer_fired.send(());
                }
                if received.is_none() {
                    let mut byte = [0_u8; 1];
                    match (&source).read(&mut byte) {
                        Ok(0) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                        Ok(_) => received = Some(byte[0]),
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            let armed = match registration.as_mut() {
                                Some(registration) => {
                                    registration.rearm(Interest::READABLE, task_cx.waker())
                                }
                                None => driver
                                    .register(&source, Interest::READABLE, task_cx.waker().clone())
                                    .map(|new| {
                                        registration = Some(new);
                                        true
                                    }),
                            };
                            match armed {
                                Ok(true) => {}
                                Ok(false) => {
                                    return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
                                }
                                Err(error) => return Poll::Ready(Err(error)),
                            }
                            if !parked_sent {
                                parked_sent = true;
                                let token = registration.as_ref().unwrap().token();
                                let _ = parked.send((index, token));
                            }
                        }
                        Err(error) => return Poll::Ready(Err(error)),
                    }
                }
                match received {
                    Some(byte) if timer_done => Poll::Ready(Ok(byte)),
                    _ => Poll::Pending,
                }
            })
            .await;
            drop(registration);
            result
        }

        fn cloned_builders_share_io_without_sharing_timer_or_shutdown_ownership(multi: bool) {
            let backend = Arc::new(EpollReactor::new().unwrap());
            let builder = if multi {
                RuntimeBuilder::new().worker_threads(2)
            } else {
                RuntimeBuilder::current_thread()
            }
            .with_reactor(backend.clone());
            let rescue = Arc::new(Rescue {
                requested: AtomicBool::new(false),
                wakers: Mutex::new([None, None]),
            });
            let (parked_tx, parked_rx) = mpsc::channel();
            let (done_tx, done_rx) = mpsc::channel();
            let (timer_tx, timer_rx) = mpsc::channel();
            let mut peers = Vec::new();
            let mut workers = Vec::new();
            for index in 0..2 {
                let (source, peer) = UnixStream::pair().unwrap();
                peers.push(peer);
                let builder = builder.clone();
                let rescue = Arc::clone(&rescue);
                let parked = parked_tx.clone();
                let done = done_tx.clone();
                let timer = timer_tx.clone();
                workers.push(std::thread::spawn(move || {
                    let result = match builder.build() {
                        Ok(runtime) => {
                            let result =
                                runtime.block_on(receive_one(index, source, parked, timer, rescue));
                            // A's runtime is gone before B's byte is written.
                            drop(runtime);
                            result
                        }
                        Err(error) => Err(io::Error::other(error.to_string())),
                    };
                    let _ = done.send((index, result));
                }));
            }
            drop(parked_tx);
            drop(done_tx);
            drop(timer_tx);

            // A parked witness follows an actual WouldBlock and a successful
            // production registration, not a sleep or assumed scheduling order.
            let first_parked = parked_rx.recv_timeout(WATCHDOG);
            let second_parked = parked_rx.recv_timeout(WATCHDOG);
            let timer = timer_rx.recv_timeout(WATCHDOG);
            let sent_a = peers[0].write_all(b"A");
            let first_done = done_rx.recv_timeout(WATCHDOG);
            let sent_b = peers[1].write_all(b"B");
            let second_done = done_rx.recv_timeout(WATCHDOG);

            // Always rescue and join before asserting, even on old-code failure.
            // Rescue is excluded from the successful result oracle below.
            rescue.release();
            drop(peers);
            let joined: Vec<_> = workers.into_iter().map(|worker| worker.join()).collect();
            *rescue.wakers.lock() = [None, None];
            let first_parked = first_parked.expect("first runtime reached registered Pending");
            let second_parked = second_parked.expect("second runtime reached registered Pending");
            assert_ne!(first_parked.0, second_parked.0);
            assert_ne!(
                first_parked.1, second_parked.1,
                "shared wire tokens must not collide"
            );
            timer.expect("B drives its own timer while A waits in the shared reactor");
            sent_a.unwrap();
            sent_b.unwrap();
            let (first_index, first_result) = first_done.expect("A completes and shuts down");
            let (second_index, second_result) = second_done.expect("B survives A's shutdown");
            assert_eq!((first_index, first_result.unwrap()), (0, b'A'));
            assert_eq!((second_index, second_result.unwrap()), (1, b'B'));
            assert!(joined.iter().all(Result::is_ok));
            assert_eq!(backend.registration_count(), 0);
        }

        #[test]
        fn cloned_current_thread_builders_keep_shared_io_and_independent_lifecycles_live() {
            cloned_builders_share_io_without_sharing_timer_or_shutdown_ownership(false);
        }

        #[test]
        fn cloned_multi_worker_builders_keep_shared_io_and_independent_lifecycles_live() {
            cloned_builders_share_io_without_sharing_timer_or_shutdown_ownership(true);
        }
    }
}
