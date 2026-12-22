#![allow(clippy::pedantic, clippy::nursery, clippy::future_not_send)]

use super::*;
use crate::runtime::{Runtime, RuntimeBuilder};
use crate::service::{EndpointHealthStatus, LoadBalancer, RoundRobin, StaticList};
use crate::time::VirtualClock;
use crate::types::{Budget, CancelReason, RegionId, TaskId};
use std::future::ready;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Wake, Waker};

fn runtime(workers: usize) -> Runtime {
    let builder = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread().worker_threads(workers)
    };
    builder.with_reactor(crate::runtime::reactor::create_reactor().unwrap()).build().unwrap()
}

fn context(native: &Cx, timer: TimerDriverHandle, task: u32, budget: Budget) -> Cx {
    Cx::new_with_drivers(
        RegionId::new_for_test(0, 1), TaskId::new_for_test(task, 0), budget,
        None, native.io_driver_handle(), None, Some(timer), None,
    )
}

fn fixture() -> (Runtime, Arc<VirtualClock>, Cx) {
    let runtime = runtime(1);
    let native = runtime.request_cx_with_budget(Budget::INFINITE);
    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(10)));
    let cx = context(&native, TimerDriverHandle::with_virtual_clock(clock.clone()), 90, Budget::INFINITE);
    (runtime, clock, cx)
}

fn policy() -> AsyncHealthConfig {
    let mut policy = AsyncHealthConfig::new(HealthProbeKind::Tcp);
    policy.probe_interval = Duration::from_secs(10);
    policy.probe_timeout = Duration::from_secs(3);
    policy.failure_backoff = ProbeBackoff::new(Duration::from_secs(2), Duration::from_secs(8));
    policy.max_concurrent_probes = 2;
    policy
}

fn immediate<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("expected immediate completion"),
    }
}

#[derive(Default)]
struct SourceState {
    keys: Vec<usize>,
    changes: Vec<Change<usize>>,
    fail: bool,
}

#[derive(Clone, Default)]
struct Source {
    state: Arc<Mutex<SourceState>>,
    polls: Arc<AtomicUsize>,
}

impl Source {
    fn new(keys: Vec<usize>) -> Self {
        let source = Self::default();
        source.replace(keys);
        source
    }

    fn replace(&self, keys: Vec<usize>) {
        let mut state = self.state.lock();
        let mut changes = Vec::new();
        for key in &state.keys {
            if !keys.contains(key) { changes.push(Change::Remove(*key)); }
        }
        for key in &keys {
            if !state.keys.contains(key) { changes.push(Change::Insert(*key)); }
        }
        state.changes.extend(changes);
        state.keys = keys;
    }
}

impl Discover for Source {
    type Key = usize;
    type Error = std::io::Error;

    fn poll_discover(&self) -> Result<Vec<Change<usize>>, Self::Error> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        let mut state = self.state.lock();
        if state.fail { return Err(std::io::Error::other("discovery unavailable")); }
        Ok(std::mem::take(&mut state.changes))
    }

    fn endpoints(&self) -> Vec<usize> { self.state.lock().keys.clone() }
}

#[derive(Default)]
struct CountWake(AtomicUsize);

impl Wake for CountWake {
    fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::SeqCst); }
    fn wake_by_ref(self: &Arc<Self>) { self.0.fetch_add(1, Ordering::SeqCst); }
}

#[derive(Default)]
struct Gates {
    started: AtomicUsize,
    active: AtomicUsize,
    peak: AtomicUsize,
    dropped: AtomicUsize,
    results: Mutex<HashMap<usize, ProbeOutcome>>,
    wakers: Mutex<HashMap<usize, Waker>>,
}

impl Gates {
    fn complete(&self, key: usize, outcome: ProbeOutcome) {
        self.results.lock().insert(key, outcome);
        if let Some(waker) = self.wakers.lock().remove(&key) { waker.wake(); }
    }
}

struct GatedProbe {
    key: usize,
    gates: Arc<Gates>,
}

impl Future for GatedProbe {
    type Output = ProbeOutcome;

    fn poll(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<ProbeOutcome> {
        self.gates.wakers.lock().insert(self.key, task.waker().clone());
        match self.gates.results.lock().get(&self.key).copied() {
            Some(outcome) => Poll::Ready(outcome),
            None => Poll::Pending,
        }
    }
}

impl Drop for GatedProbe {
    fn drop(&mut self) {
        self.gates.wakers.lock().remove(&self.key);
        self.gates.active.fetch_sub(1, Ordering::SeqCst);
        self.gates.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

struct GateProbe(Arc<Gates>);

impl AsyncHealthProbe<usize> for GateProbe {
    fn probe(&self, _cx: Cx, key: usize, _kind: HealthProbeKind) -> HealthProbeFuture<'_> {
        self.0.started.fetch_add(1, Ordering::SeqCst);
        let active = self.0.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.0.peak.fetch_max(active, Ordering::SeqCst);
        Box::pin(GatedProbe { key, gates: self.0.clone() })
    }
}

#[test]
fn refresh_clock_and_evidence_callbacks_can_inspect_cached_health() {
    use crate::time::{TimeSource, TimerDriver};

    struct InspectingClock {
        inspect: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
        clock_calls: AtomicUsize,
        #[cfg(feature = "full-runtime")]
        evidence_calls: AtomicUsize,
    }

    impl InspectingClock {
        fn inspect(&self) {
            let inspect = self.inspect.lock().clone();
            if let Some(inspect) = inspect { inspect(); }
        }
    }

    impl fmt::Debug for InspectingClock {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("InspectingClock").finish_non_exhaustive()
        }
    }

    impl TimeSource for InspectingClock {
        fn now(&self) -> Time {
            self.inspect();
            self.clock_calls.fetch_add(1, Ordering::SeqCst);
            Time::from_secs(10)
        }
    }

    #[cfg(feature = "full-runtime")]
    impl crate::evidence_sink::EvidenceSink for InspectingClock {
        fn emit(&self, _entry: &franken_evidence::EvidenceLedger) {
            self.inspect();
            self.evidence_calls.fetch_add(1, Ordering::SeqCst);
        }

        fn next_evidence_ts(&self) -> u64 {
            self.inspect();
            1
        }
    }

    let runtime = runtime(1);
    let native = runtime.request_cx_with_budget(Budget::INFINITE);
    let clock = Arc::new(InspectingClock {
        inspect: Mutex::new(None),
        clock_calls: AtomicUsize::new(0),
        #[cfg(feature = "full-runtime")]
        evidence_calls: AtomicUsize::new(0),
    });
    let timer = TimerDriverHandle::new(Arc::new(TimerDriver::with_clock(clock.clone())));
    let cx = context(&native, timer.clone(), 90, Budget::INFINITE.with_deadline(Time::from_secs(20)));
    #[cfg(feature = "full-runtime")]
    let cx = cx.with_evidence_sink(Some(clock.clone()));
    let source = Source::new(vec![1]);
    let gates = Arc::new(Gates::default());
    let health = Arc::new(AsyncHealthDiscovery::new(
        &cx, source.clone(), policy(), GateProbe(gates.clone()),
    ).unwrap());
    let weak = Arc::downgrade(&health);
    *clock.inspect.lock() = Some(Arc::new(move || {
        if let Some(health) = weak.upgrade() {
            // Fail without hanging if either the due-time read or a final
            // checkpoint invokes application code under the publication lock.
            assert!(health.state.try_lock().is_some(), "callback under health-state lock");
            let _ = health.endpoints();
            let _ = health.endpoint_health(&1);
        }
    }));
    for key in [1, 2] {
        source.replace(vec![key]);
        gates.complete(key, ProbeOutcome::Healthy);
        let before = clock.clock_calls.load(Ordering::SeqCst);
        let report = immediate(health.refresh(&cx)).unwrap();
        assert_eq!(report.probed, 1);
        assert_eq!(report.healthy, 1);
        assert_eq!(health.endpoints(), vec![key]);
        assert_eq!(health.endpoint_health(&key).unwrap().next_probe_at, Some(Time::from_secs(20)));
        assert!(clock.clock_calls.load(Ordering::SeqCst) > before);
    }
    assert_eq!(source.polls.load(Ordering::SeqCst), 4);

    health.invalidate();
    gates.results.lock().clear();
    let mut refresh = Box::pin(health.refresh(&cx));
    let mut task = Context::from_waker(Waker::noop());
    assert!(refresh.as_mut().poll(&mut task).is_pending());
    cx.cancel_with_reason(CancelReason::user("stop inspected refresh"));
    assert!(matches!(refresh.as_mut().poll(&mut task), Poll::Ready(Err(AsyncHealthDiscoveryError::Cancelled))));
    drop(refresh);
    #[cfg(feature = "full-runtime")]
    assert!(clock.evidence_calls.load(Ordering::SeqCst) > 0);
    assert_eq!(health.endpoints(), vec![2]);
    assert_eq!(health.endpoint_health(&2).unwrap().probe_count, 1);
    assert_eq!(gates.active.load(Ordering::SeqCst), 0);
    assert_eq!(health.refreshing.available_permits(), 1);
    assert_eq!(timer.pending_count(), 0);
}

#[test]
fn cached_reads_do_not_probe_and_completion_drives_health_backoff() {
    let (_runtime, clock, cx) = fixture();
    let source = Source::new(vec![1]);
    let healthy = Arc::new(AtomicBool::new(true));
    let state = healthy.clone();
    let elapsed = clock.clone();
    let mut config = policy();
    config.probe_timeout = Duration::from_secs(20);
    let health = AsyncHealthDiscovery::new(&cx, source.clone(), config, move |_: Cx, _: usize, _: HealthProbeKind| {
        // The schedule starts after actual work, not at refresh entry.
        elapsed.advance(7_000_000_000);
        ready(if state.load(Ordering::SeqCst) { ProbeOutcome::Healthy } else { ProbeOutcome::Unhealthy })
    }).unwrap();
    assert!(health.endpoints().is_empty());
    assert!(health.poll_discover().unwrap().is_empty());
    assert_eq!(source.polls.load(Ordering::SeqCst), 0);
    let first = health.refresh(&cx);
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&first);
    assert_eq!(immediate(first).unwrap().probed, 1);
    assert_eq!(health.endpoint_health(&1).unwrap().next_probe_at, Some(Time::from_secs(27)));
    assert_eq!(health.poll_discover().unwrap(), vec![Change::Insert(1)]);
    assert_eq!(immediate(health.refresh(&cx)).unwrap().probed, 0);
    healthy.store(false, Ordering::SeqCst);
    clock.advance(10_000_000_000);
    immediate(health.refresh(&cx)).unwrap();
    assert_eq!(health.poll_discover().unwrap(), vec![Change::Remove(1)]);
    assert_eq!(health.endpoint_health(&1).unwrap().next_probe_at, Some(Time::from_secs(36)));
    clock.advance(2_000_000_000);
    immediate(health.refresh(&cx)).unwrap();
    assert_eq!(health.endpoint_health(&1).unwrap().consecutive_failures, 2);
    assert_eq!(health.endpoint_health(&1).unwrap().next_probe_at, Some(Time::from_secs(47)));
    healthy.store(true, Ordering::SeqCst);
    clock.advance(4_000_000_000);
    immediate(health.refresh(&cx)).unwrap();
    assert_eq!(health.endpoint_health(&1).unwrap().consecutive_failures, 0);
    assert_eq!(health.poll_discover().unwrap(), vec![Change::Insert(1)]);
}

#[test]
fn probe_window_is_bounded_and_results_publish_only_after_the_round() {
    let (_runtime, _clock, cx) = fixture();
    let gates = Arc::new(Gates::default());
    let health = AsyncHealthDiscovery::new(&cx, Source::new((1..=6).collect()), policy(), GateProbe(gates.clone())).unwrap();
    let mut refresh = Box::pin(health.refresh(&cx));
    let mut task = Context::from_waker(Waker::noop());
    assert!(refresh.as_mut().poll(&mut task).is_pending());
    assert_eq!(gates.started.load(Ordering::SeqCst), 2);
    gates.complete(2, ProbeOutcome::Healthy);
    assert!(refresh.as_mut().poll(&mut task).is_pending());
    assert_eq!(gates.started.load(Ordering::SeqCst), 3);
    assert_eq!(gates.active.load(Ordering::SeqCst), 2);
    assert!(health.endpoints().is_empty());
    for key in 1..=6 { gates.complete(key, ProbeOutcome::Healthy); }
    assert!(matches!(refresh.as_mut().poll(&mut task), Poll::Ready(Ok(AsyncHealthRefresh { probed: 6, healthy: 6, .. }))));
    drop(refresh);
    assert_eq!(gates.peak.load(Ordering::SeqCst), 2);
    assert_eq!(gates.active.load(Ordering::SeqCst), 0);
    assert_eq!(health.endpoints(), vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
}

#[test]
fn probe_timeout_wakes_without_socket_progress_and_starts_on_admission() {
    let (_runtime, clock, cx) = fixture();
    let gates = Arc::new(Gates::default());
    let mut config = policy();
    config.max_concurrent_probes = 1;
    let health = AsyncHealthDiscovery::new(&cx, Source::new(vec![1, 2]), config, GateProbe(gates.clone())).unwrap();
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(wake.clone());
    let mut task = Context::from_waker(&waker);
    let mut refresh = Box::pin(health.refresh(&cx));
    assert!(refresh.as_mut().poll(&mut task).is_pending());
    clock.advance(3_000_000_000);
    assert!(cx.timer_driver().unwrap().process_timers() > 0);
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert!(refresh.as_mut().poll(&mut task).is_pending());
    assert_eq!(gates.started.load(Ordering::SeqCst), 2);
    assert_eq!(gates.dropped.load(Ordering::SeqCst), 1);
    clock.advance(3_000_000_000);
    assert!(cx.timer_driver().unwrap().process_timers() > 0);
    assert!(matches!(refresh.as_mut().poll(&mut task), Poll::Ready(Ok(AsyncHealthRefresh { probed: 2, timed_out: 2, healthy: 0, .. }))));
    drop(refresh);
    assert_eq!(health.endpoint_health(&1).unwrap().next_probe_at, Some(Time::from_secs(15)));
    assert_eq!(health.endpoint_health(&2).unwrap().next_probe_at, Some(Time::from_secs(18)));
    assert_eq!(gates.active.load(Ordering::SeqCst), 0);
    assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
}

#[test]
fn cancellation_drops_all_probes_without_publishing_failure_or_cooldown() {
    let (_runtime, _clock, cx) = fixture();
    let gates = Arc::new(Gates::default());
    let health = AsyncHealthDiscovery::new(&cx, Source::new(vec![1, 2]), policy(), GateProbe(gates.clone())).unwrap();
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(wake.clone());
    let mut task = Context::from_waker(&waker);
    let mut refresh = Box::pin(health.refresh(&cx));
    assert!(refresh.as_mut().poll(&mut task).is_pending());
    cx.cancel_with_reason(CancelReason::user("stop health checks"));
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert!(matches!(refresh.as_mut().poll(&mut task), Poll::Ready(Err(AsyncHealthDiscoveryError::Cancelled))));
    drop(refresh);
    assert_eq!(gates.active.load(Ordering::SeqCst), 0);
    assert_eq!(health.endpoint_health(&1).unwrap().probe_count, 0);
    assert_eq!(health.endpoint_health(&1).unwrap().next_probe_at, None);
    assert_eq!(health.refreshing.available_permits(), 1);
    assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
    let next = context(&cx, cx.timer_driver().unwrap(), 91, Budget::INFINITE);
    gates.complete(1, ProbeOutcome::Healthy);
    gates.complete(2, ProbeOutcome::Healthy);
    assert_eq!(immediate(health.refresh(&next)).unwrap().healthy, 2);
}

#[test]
fn concurrent_refresh_coalesces_and_dropped_leader_releases_admission() {
    let (_runtime, _clock, cx) = fixture();
    let gates = Arc::new(Gates::default());
    let health = AsyncHealthDiscovery::new(&cx, Source::new(vec![1]), policy(), GateProbe(gates.clone())).unwrap();
    let mut leader = Box::pin(health.refresh(&cx));
    let mut follower = Box::pin(health.refresh(&cx));
    let mut task = Context::from_waker(Waker::noop());
    assert!(leader.as_mut().poll(&mut task).is_pending());
    assert!(follower.as_mut().poll(&mut task).is_pending());
    assert_eq!(gates.started.load(Ordering::SeqCst), 1);
    gates.complete(1, ProbeOutcome::Healthy);
    assert!(matches!(leader.as_mut().poll(&mut task), Poll::Ready(Ok(_))));
    assert!(matches!(follower.as_mut().poll(&mut task), Poll::Ready(Ok(AsyncHealthRefresh { probed: 0, .. }))));
    drop((leader, follower));
    health.invalidate();
    gates.results.lock().clear();
    let mut abandoned = Box::pin(health.refresh(&cx));
    let mut next = Box::pin(health.refresh(&cx));
    assert!(abandoned.as_mut().poll(&mut task).is_pending());
    assert!(next.as_mut().poll(&mut task).is_pending());
    drop(abandoned);
    gates.complete(1, ProbeOutcome::Healthy);
    assert!(matches!(next.as_mut().poll(&mut task), Poll::Ready(Ok(AsyncHealthRefresh { probed: 1, .. }))));
    drop(next);
    assert_eq!(gates.active.load(Ordering::SeqCst), 0);
    assert_eq!(health.refreshing.available_permits(), 1);
}

#[test]
fn source_removal_and_same_key_replacement_discard_old_probe_results() {
    for replacement in [false, true] {
        let (_runtime, _clock, cx) = fixture();
        let source = Source::new(vec![1, 2]);
        let gates = Arc::new(Gates::default());
        let health = AsyncHealthDiscovery::new(&cx, source.clone(), policy(), GateProbe(gates.clone())).unwrap();
        let mut refresh = Box::pin(health.refresh(&cx));
        let mut task = Context::from_waker(Waker::noop());
        assert!(refresh.as_mut().poll(&mut task).is_pending());
        source.replace(vec![2, 3]);
        if replacement { source.replace(vec![1, 2, 3]); }
        gates.complete(1, ProbeOutcome::Healthy);
        gates.complete(2, ProbeOutcome::Healthy);
        assert!(matches!(refresh.as_mut().poll(&mut task), Poll::Ready(Ok(AsyncHealthRefresh { discarded: 1, healthy: 1, .. }))));
        drop(refresh);
        assert_eq!(health.endpoints(), vec![2]);
        assert_eq!(health.endpoint_health(&3).unwrap().status, EndpointHealthStatus::Unknown);
        if replacement {
            assert_eq!(health.endpoint_health(&1).unwrap().status, EndpointHealthStatus::Unknown);
        } else {
            assert!(health.endpoint_health(&1).is_none());
        }
    }
}

#[test]
fn invalidation_during_probe_survives_completion_and_forces_reprobe() {
    let (_runtime, _clock, cx) = fixture();
    let gates = Arc::new(Gates::default());
    let health = AsyncHealthDiscovery::new(&cx, Source::new(vec![1]), policy(), GateProbe(gates.clone())).unwrap();
    let mut refresh = Box::pin(health.refresh(&cx));
    let mut task = Context::from_waker(Waker::noop());
    assert!(refresh.as_mut().poll(&mut task).is_pending());
    health.invalidate();
    gates.complete(1, ProbeOutcome::Healthy);
    assert!(matches!(refresh.as_mut().poll(&mut task), Poll::Ready(Ok(AsyncHealthRefresh { discarded: 1, healthy: 0, .. }))));
    drop(refresh);
    assert_eq!(health.endpoint_health(&1).unwrap().probe_count, 0);
    assert_eq!(immediate(health.refresh(&cx)).unwrap().healthy, 1);
    assert_eq!(gates.started.load(Ordering::SeqCst), 2);
}

#[test]
fn invalid_topology_and_source_failure_preserve_previously_healthy_routes() {
    let (_runtime, _clock, cx) = fixture();
    let source = Source::new(vec![1]);
    let mut config = policy();
    config.max_endpoints = 2;
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let health = AsyncHealthDiscovery::new(&cx, source.clone(), config, move |_: Cx, _: usize, _: HealthProbeKind| {
        counted.fetch_add(1, Ordering::SeqCst);
        ready(ProbeOutcome::Healthy)
    }).unwrap();
    immediate(health.refresh(&cx)).unwrap();
    health.poll_discover().unwrap();
    for invalid in [vec![1, 2, 3], vec![1, 1]] {
        source.replace(invalid);
        assert!(matches!(immediate(health.refresh(&cx)), Err(AsyncHealthDiscoveryError::InvalidTopology(_))));
        assert_eq!(health.endpoints(), vec![1]);
        assert!(health.poll_discover().unwrap().is_empty());
    }
    source.state.lock().fail = true;
    assert!(matches!(immediate(health.refresh(&cx)), Err(AsyncHealthDiscoveryError::Discover(_))));
    assert_eq!(health.endpoints(), vec![1]);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn expired_waiter_cannot_release_another_refresh_or_start_a_probe() {
    let (_runtime, clock, cx) = fixture();
    let gates = Arc::new(Gates::default());
    let health = AsyncHealthDiscovery::new(&cx, Source::new(vec![1]), policy(), GateProbe(gates.clone())).unwrap();
    let waiter = context(&cx, cx.timer_driver().unwrap(), 91, Budget::INFINITE.with_deadline(Time::from_secs(11)));
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(wake.clone());
    let mut task = Context::from_waker(&waker);
    let mut leader = Box::pin(health.refresh(&cx));
    let mut waiting = Box::pin(health.refresh(&waiter));
    assert!(leader.as_mut().poll(&mut task).is_pending());
    assert!(waiting.as_mut().poll(&mut task).is_pending());
    clock.advance(1_000_000_000);
    assert!(cx.timer_driver().unwrap().process_timers() > 0);
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert!(matches!(waiting.as_mut().poll(&mut task), Poll::Ready(Err(AsyncHealthDiscoveryError::Cancelled))));
    drop(waiting);
    assert_eq!(health.refreshing.available_permits(), 0);
    assert_eq!(gates.started.load(Ordering::SeqCst), 1);
    drop(leader);
    assert_eq!(health.refreshing.available_permits(), 1);
}

#[test]
fn final_probe_poll_cannot_publish_after_cancelling_a_later_polling_task() {
    let (_runtime, _clock, cx) = fixture();
    let ambient = context(&cx, cx.timer_driver().unwrap(), 91, Budget::INFINITE);
    let later = context(&cx, cx.timer_driver().unwrap(), 92, Budget::INFINITE);
    let cancel = later.clone();
    let health = AsyncHealthDiscovery::new(&cx, Source::new(vec![1]), policy(), move |_: Cx, _: usize, _: HealthProbeKind| {
        let cancel = cancel.clone();
        let mut first = true;
        poll_fn(move |_| {
            if first {
                first = false;
                Poll::Pending
            } else {
                cancel.cancel_with_reason(CancelReason::user("polling task stopped"));
                Poll::Ready(ProbeOutcome::Healthy)
            }
        })
    }).unwrap();
    let mut refresh = Box::pin(health.refresh(&cx));
    let mut task = Context::from_waker(Waker::noop());
    {
        let _ambient = ambient.set_current_restricted();
        assert!(refresh.as_mut().poll(&mut task).is_pending());
    }
    {
        let _later = later.set_current_restricted();
        assert!(matches!(refresh.as_mut().poll(&mut task), Poll::Ready(Err(AsyncHealthDiscoveryError::Cancelled))));
    }
    drop(refresh);
    assert!(health.endpoints().is_empty());
    assert_eq!(health.endpoint_health(&1).unwrap().probe_count, 0);
}

#[test]
fn invalid_policy_wrong_clock_and_precancellation_do_not_touch_source() {
    let (_runtime, _clock, cx) = fixture();
    let source = Source::new(vec![1]);
    for field in 0..5 {
        let mut config = policy();
        match field {
            0 => config.max_concurrent_probes = 0,
            1 => config.max_endpoints = 0,
            2 => config.probe_timeout = Duration::ZERO,
            3 => config.probe_interval = Duration::ZERO,
            _ => config.failure_backoff = ProbeBackoff::new(Duration::from_secs(2), Duration::from_secs(1)),
        }
        assert!(matches!(AsyncHealthDiscovery::new(&cx, source.clone(), config, GateProbe(Arc::new(Gates::default()))), Err(AsyncHealthDiscoveryError::InvalidConfig(_))));
    }
    assert!(AsyncHealthDiscovery::new(&cx, StaticList::new(vec!["127.0.0.1:1".parse::<SocketAddr>().unwrap()]), AsyncHealthConfig::new(HealthProbeKind::Grpc), TcpHealthProbe).is_err());
    let health = AsyncHealthDiscovery::new(&cx, source.clone(), policy(), GateProbe(Arc::new(Gates::default()))).unwrap();
    let other_clock = TimerDriverHandle::with_virtual_clock(Arc::new(VirtualClock::starting_at(Time::ZERO)));
    let other = context(&cx, other_clock, 91, Budget::INFINITE);
    assert!(matches!(immediate(health.refresh(&other)), Err(AsyncHealthDiscoveryError::Authority(_))));
    cx.cancel_with_reason(CancelReason::user("already stopped"));
    assert!(matches!(immediate(health.refresh(&cx)), Err(AsyncHealthDiscoveryError::Cancelled)));
    assert_eq!(source.polls.load(Ordering::SeqCst), 0);
}

#[test]
fn ambient_authority_and_parked_owner_cancellation_are_independent_of_probe_io() {
    let (_runtime, _clock, cx) = fixture();
    let source = Source::new(vec![1]);
    let gates = Arc::new(Gates::default());
    let health = AsyncHealthDiscovery::new(
        &cx, source.clone(), policy(), GateProbe(gates.clone()),
    ).unwrap();
    {
        let _current = cx.clone().set_current_restricted();
        let _restriction = Cx::push_restriction(CapMask::none());
        assert!(matches!(immediate(health.refresh(&cx)), Err(AsyncHealthDiscoveryError::Authority(_))));
    }
    assert_eq!(source.polls.load(Ordering::SeqCst), 0);
    assert_eq!(gates.started.load(Ordering::SeqCst), 0);
    let ambient = context(&cx, cx.timer_driver().unwrap(), 91, Budget::INFINITE);
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(wake.clone());
    let mut task = Context::from_waker(&waker);
    let mut refresh = Box::pin(health.refresh(&cx));
    {
        let _current = ambient.clone().set_current_restricted();
        assert!(refresh.as_mut().poll(&mut task).is_pending());
    }
    ambient.cancel_with_reason(CancelReason::user("ambient refresh owner stopped"));
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert!(matches!(refresh.as_mut().poll(&mut task), Poll::Ready(Err(AsyncHealthDiscoveryError::Cancelled))));
    drop(refresh);
    assert!(!cx.is_cancel_requested());
    assert_eq!(gates.active.load(Ordering::SeqCst), 0);
    assert!(health.endpoints().is_empty());
    assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
}

#[test]
fn native_tcp_probe_drives_a_real_load_balancer_on_both_runtime_flavors() {
    for workers in [1, 2] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let runtime = runtime(workers);
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let health = AsyncHealthDiscovery::new(&cx, StaticList::new(vec![endpoint]), policy(), TcpHealthProbe).unwrap();
            let balancer = LoadBalancer::empty(RoundRobin::new());
            assert_eq!(health.refresh(&cx).await.unwrap().healthy, 1);
            balancer.update_from_discover(&health).unwrap();
            assert_eq!(balancer.len(), 1);
            assert_eq!(balancer.remove(0), Some(endpoint));
            balancer.update_from_discover(&health).unwrap();
            assert_eq!(balancer.len(), 1);
            drop(listener);
            health.invalidate();
            assert_eq!(health.refresh(&cx).await.unwrap().healthy, 0);
            balancer.update_from_discover(&health).unwrap();
            assert!(balancer.is_empty());
            assert_eq!(health.endpoint_health(&endpoint).unwrap().status, EndpointHealthStatus::Unhealthy);
            assert_eq!(health.endpoint_health(&endpoint).unwrap().probe_count, 2);
        });
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }
}

#[test]
fn health_source_and_probe_retain_narrow_initial_authority_after_poller_migration() {
    use crate::cx::cap::{CapSet, CapSetRuntimeMask};
    type IoTime = CapSet<false, true, false, true, false>;

    struct InspectSource(Arc<Mutex<Vec<CapMask>>>);
    impl Discover for InspectSource {
        type Key = usize;
        type Error = Infallible;

        fn poll_discover(&self) -> Result<Vec<Change<usize>>, Infallible> {
            self.0.lock().push(Cx::current().unwrap().runtime_mask);
            Ok(Vec::new())
        }

        fn endpoints(&self) -> Vec<usize> {
            self.0.lock().push(Cx::current().unwrap().runtime_mask);
            vec![1]
        }
    }

    for same_inner in [false, true] {
        let (runtime, _clock, cx) = fixture();
        let ambient = if same_inner {
            cx.clone()
        } else {
            context(&cx, cx.timer_driver().unwrap(), 190, Budget::INFINITE)
        };
        let observed = Arc::new(Mutex::new(Vec::new()));
        let ready = Arc::new(AtomicBool::new(false));
        let probe_observed = observed.clone();
        let probe_ready = ready.clone();
        let health = AsyncHealthDiscovery::new(&cx, InspectSource(observed.clone()), policy(),
            move |probe_cx: Cx, _: usize, _: HealthProbeKind| {
                assert_eq!(probe_cx.runtime_mask, IoTime::MASK, "supplied probe context widened");
                probe_observed.lock().push(Cx::current().unwrap().runtime_mask);
                let observed = probe_observed.clone();
                let ready = probe_ready.clone();
                poll_fn(move |_| {
                    observed.lock().push(Cx::current().unwrap().runtime_mask);
                    if ready.load(Ordering::SeqCst) {
                        Poll::Ready(ProbeOutcome::Healthy)
                    } else {
                        Poll::Pending
                    }
                })
            },
        ).unwrap();
        let mut refresh = Box::pin(health.refresh(&cx));
        let mut task = Context::from_waker(Waker::noop());
        {
            let _current = ambient.restrict::<IoTime>().set_current_restricted();
            assert!(refresh.as_mut().poll(&mut task).is_pending());
        }
        ready.store(true, Ordering::SeqCst);
        let report = {
            let _wide = cx.clone().set_current_restricted();
            let result = match refresh.as_mut().poll(&mut task) {
                Poll::Ready(result) => result.unwrap(),
                Poll::Pending => panic!("ready custom probe did not complete"),
            };
            assert_eq!(Cx::current().unwrap().runtime_mask, CapMask::all());
            result
        };
        assert_eq!((report.probed, report.healthy), (1, 1));
        assert!(observed.lock().len() >= 7);
        assert!(observed.lock().iter().all(|mask| *mask == IoTime::MASK));
        drop(refresh);
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }
}

#[test]
fn health_restricted_poll_keeps_same_poll_poller_cancellation_visible_before_publication() {
    use crate::cx::cap::{CapSet, CapSetRuntimeMask};
    type IoTime = CapSet<false, true, false, true, false>;

    let (runtime, _clock, cx) = fixture();
    let poller = context(&cx, cx.timer_driver().unwrap(), 191, Budget::INFINITE);
    let cancel_poller = poller.clone();
    let ready = Arc::new(AtomicBool::new(false));
    let probe_ready = ready.clone();
    let health = AsyncHealthDiscovery::new(&cx, Source::new(vec![1]), policy(),
        move |_: Cx, _: usize, _: HealthProbeKind| {
            let ready = probe_ready.clone();
            let cancel = cancel_poller.clone();
            poll_fn(move |_| {
                assert_eq!(Cx::current().unwrap().runtime_mask, IoTime::MASK);
                if ready.load(Ordering::SeqCst) {
                    cancel.cancel_with_reason(CancelReason::user("poller cancelled inside readiness callback"));
                    Poll::Ready(ProbeOutcome::Healthy)
                } else {
                    Poll::Pending
                }
            })
        },
    ).unwrap();
    let mut refresh = Box::pin(health.refresh(&cx));
    let mut task = Context::from_waker(Waker::noop());
    {
        let _initial = cx.restrict::<IoTime>().set_current_restricted();
        assert!(refresh.as_mut().poll(&mut task).is_pending());
    }
    ready.store(true, Ordering::SeqCst);
    {
        let _later = poller.clone().set_current_restricted();
        assert!(matches!(refresh.as_mut().poll(&mut task), Poll::Ready(Err(AsyncHealthDiscoveryError::Cancelled))));
    }
    drop(refresh);
    assert!(health.endpoints().is_empty());
    let endpoint = health.endpoint_health(&1).unwrap();
    assert_eq!(endpoint.probe_count, 0);
    assert_eq!(endpoint.status, EndpointHealthStatus::Unknown);
    assert!(!cx.is_cancel_requested());
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn continuous_health_follows_probe_backoff_and_skips_missed_ticks() {
    let (_runtime, clock, cx) = fixture();
    let calls = Arc::new(Mutex::new(HashMap::<usize, usize>::new()));
    let observed = calls.clone();
    let health = AsyncHealthDiscovery::new(&cx, Source::new(vec![1, 2]), policy(),
        move |_: Cx, key: usize, _: HealthProbeKind| {
            let mut calls = observed.lock();
            let count = calls.entry(key).or_default();
            *count += 1;
            ready(if key == 2 && *count <= 2 { ProbeOutcome::Unhealthy } else { ProbeOutcome::Healthy })
        },
    ).unwrap();
    let timer = cx.timer_driver().unwrap();
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(wake.clone());
    let mut task = Context::from_waker(&waker);
    let mut runner = Box::pin(health.run(&cx, Duration::from_secs(30)));
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&runner);
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert_eq!(health.endpoints(), vec![1]);
    assert_eq!(timer.next_deadline(), Some(Time::from_secs(12)));
    for (seconds, next_deadline) in [(2, 16), (4, 20)] {
        wake.0.store(0, Ordering::SeqCst);
        clock.advance(seconds * 1_000_000_000);
        assert!(timer.process_timers() > 0);
        assert!(wake.0.load(Ordering::SeqCst) > 0, "due probe did not wake its owner");
        assert!(runner.as_mut().poll(&mut task).is_pending());
        assert!(runner.as_mut().poll(&mut task).is_pending());
        assert_eq!(timer.next_deadline(), Some(Time::from_secs(next_deadline)));
    }
    assert_eq!(health.endpoints(), vec![1, 2]);
    assert_eq!(*calls.lock(), HashMap::from([(1, 1), (2, 3)]));
    clock.advance(200_000_000_000);
    assert!(timer.process_timers() > 0);
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert_eq!(*calls.lock(), HashMap::from([(1, 2), (2, 4)]), "missed intervals were replayed");
    assert_eq!(timer.next_deadline(), Some(Time::from_secs(226)));
    drop(runner);
    assert_eq!(timer.pending_count(), 0);
    assert_eq!(health.invalidated.waiter_count(), 0);
    assert_eq!(health.running.available_permits(), 1);
}

#[test]
fn continuous_health_polls_empty_topology_and_withdraws_removed_endpoints() {
    let (_runtime, clock, cx) = fixture();
    let source = Source::new(Vec::new());
    let health = AsyncHealthDiscovery::new(&cx, source.clone(), policy(),
        |_: Cx, _: usize, _: HealthProbeKind| ready(ProbeOutcome::Healthy),
    ).unwrap();
    let timer = cx.timer_driver().unwrap();
    let mut task = Context::from_waker(Waker::noop());
    let mut runner = Box::pin(health.run(&cx, Duration::from_secs(5)));
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert_eq!(timer.next_deadline(), Some(Time::from_secs(15)));
    let polls = source.polls.load(Ordering::SeqCst);
    source.replace(vec![1]);
    clock.advance(4_000_000_000);
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert_eq!(source.polls.load(Ordering::SeqCst), polls);
    clock.advance(1_000_000_000);
    assert!(timer.process_timers() > 0);
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert_eq!(health.poll_discover().unwrap(), vec![Change::Insert(1)]);
    assert_eq!(timer.next_deadline(), Some(Time::from_secs(20)));
    source.replace(Vec::new());
    clock.advance(5_000_000_000);
    assert!(timer.process_timers() > 0);
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert_eq!(health.poll_discover().unwrap(), vec![Change::Remove(1)]);
    assert!(health.endpoint_health(&1).is_none());
    drop(runner);
    assert_eq!(timer.pending_count(), 0);
}

#[test]
fn continuous_health_retains_invalidation_during_an_empty_topology_round() {
    struct UpdatingSource {
        source: Source,
        reads: AtomicUsize,
        update: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>,
    }

    impl Discover for UpdatingSource {
        type Key = usize;
        type Error = std::io::Error;

        fn poll_discover(&self) -> Result<Vec<Change<usize>>, Self::Error> {
            self.source.poll_discover()
        }

        fn endpoints(&self) -> Vec<usize> {
            let snapshot = self.source.endpoints();
            if self.reads.fetch_add(1, Ordering::SeqCst) == 1 {
                let update = self.update.lock().clone().unwrap();
                update();
            }
            snapshot
        }
    }

    let (_runtime, _clock, cx) = fixture();
    let source = Source::new(Vec::new());
    let update = Arc::new(Mutex::new(None));
    let health = Arc::new(AsyncHealthDiscovery::new(&cx,
        UpdatingSource { source: source.clone(), reads: AtomicUsize::new(0), update: update.clone() },
        policy(), |_: Cx, _: usize, _: HealthProbeKind| ready(ProbeOutcome::Healthy),
    ).unwrap());
    let weak = Arc::downgrade(&health);
    let changed = source.clone();
    *update.lock() = Some(Arc::new(move || {
        changed.replace(vec![1]);
        weak.upgrade().unwrap().invalidate();
    }));
    let mut runner = Box::pin(health.run(&cx, Duration::from_secs(60)));
    let mut task = Context::from_waker(Waker::noop());
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert!(health.endpoints().is_empty(), "first accepted snapshot was not empty");
    assert_eq!(source.endpoints(), vec![1], "invalidation did not occur during the round");
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert_eq!(health.endpoints(), vec![1], "invalidation was lost until the next topology tick");
    drop(runner);
    assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
    assert_eq!(health.invalidated.waiter_count(), 0);
}

#[test]
fn continuous_health_source_failure_releases_runner_and_retains_last_snapshot() {
    let (_runtime, _clock, cx) = fixture();
    let source = Source::new(vec![1]);
    let health = AsyncHealthDiscovery::new(&cx, source.clone(), policy(),
        |_: Cx, _: usize, _: HealthProbeKind| ready(ProbeOutcome::Healthy),
    ).unwrap();
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(wake.clone());
    let mut task = Context::from_waker(&waker);
    let mut runner = Box::pin(health.run(&cx, Duration::from_secs(60)));
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert_eq!(health.endpoints(), vec![1]);
    source.state.lock().fail = true;
    wake.0.store(0, Ordering::SeqCst);
    health.invalidate();
    assert!(wake.0.load(Ordering::SeqCst) > 0, "idle runner did not observe invalidation");
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert!(matches!(runner.as_mut().poll(&mut task), Poll::Ready(Err(AsyncHealthDiscoveryError::Discover(_)))));
    drop(runner);
    assert_eq!(health.endpoints(), vec![1]);
    assert_eq!(health.endpoint_health(&1).unwrap().probe_count, 1);
    assert_eq!(health.running.available_permits(), 1);
    assert_eq!(health.refreshing.available_permits(), 1);
    assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
    source.state.lock().fail = false;
    let mut resumed = Box::pin(health.run(&cx, Duration::from_secs(60)));
    assert!(resumed.as_mut().poll(&mut task).is_pending());
    assert_eq!(health.endpoint_health(&1).unwrap().probe_count, 2);
    drop(resumed);
}

#[test]
fn continuous_health_runner_admission_cancellation_and_drop_release_owned_work() {
    let (_runtime, _clock, cx) = fixture();
    let gates = Arc::new(Gates::default());
    let health = AsyncHealthDiscovery::new(&cx, Source::new(vec![1, 2]), policy(), GateProbe(gates.clone())).unwrap();
    assert!(matches!(immediate(health.run(&cx, Duration::ZERO)), Err(AsyncHealthDiscoveryError::InvalidConfig(_))));
    let mut task = Context::from_waker(Waker::noop());
    let mut first = Box::pin(health.run(&cx, Duration::from_secs(5)));
    assert!(first.as_mut().poll(&mut task).is_pending());
    assert_eq!(gates.active.load(Ordering::SeqCst), 2);
    let queued_cx = context(&cx, cx.timer_driver().unwrap(), 192, Budget::INFINITE);
    let mut queued = Box::pin(health.run(&queued_cx, Duration::from_secs(5)));
    assert!(queued.as_mut().poll(&mut task).is_pending());
    assert_eq!(gates.started.load(Ordering::SeqCst), 2, "second runner bypassed admission");
    queued_cx.cancel_with_reason(CancelReason::user("queued runner cancelled"));
    assert!(matches!(queued.as_mut().poll(&mut task), Poll::Ready(Err(AsyncHealthDiscoveryError::Cancelled))));
    drop(queued);
    assert_eq!(gates.active.load(Ordering::SeqCst), 2);
    drop(first);
    assert_eq!(gates.active.load(Ordering::SeqCst), 0);
    assert_eq!(gates.dropped.load(Ordering::SeqCst), 2);
    assert_eq!(health.running.available_permits(), 1);
    assert_eq!(health.refreshing.available_permits(), 1);
    assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
    let mut next = Box::pin(health.run(&cx, Duration::from_secs(5)));
    assert!(next.as_mut().poll(&mut task).is_pending());
    assert_eq!(gates.started.load(Ordering::SeqCst), 4);
    drop(next);
    assert_eq!(gates.active.load(Ordering::SeqCst), 0);
}

#[test]
fn continuous_health_retains_capabilities_and_poller_cancellation_while_idle() {
    use crate::cx::cap::{CapSet, CapSetRuntimeMask};
    type IoTime = CapSet<false, true, false, true, false>;

    for same_inner in [false, true] {
        let (_runtime, _clock, cx) = fixture();
        let ambient = if same_inner { cx.clone() } else {
            context(&cx, cx.timer_driver().unwrap(), 193, Budget::INFINITE)
        };
        let poller = context(&cx, cx.timer_driver().unwrap(), 194, Budget::INFINITE);
        let health = AsyncHealthDiscovery::new(&cx, Source::new(vec![1]), policy(),
            |probe_cx: Cx, _: usize, _: HealthProbeKind| {
                assert_eq!(probe_cx.runtime_mask, IoTime::MASK);
                assert_eq!(Cx::current().unwrap().runtime_mask, IoTime::MASK);
                ready(ProbeOutcome::Healthy)
            },
        ).unwrap();
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(wake.clone());
        let mut task = Context::from_waker(&waker);
        let mut runner = Box::pin(health.run(&cx, Duration::from_secs(60)));
        {
            let _initial = ambient.restrict::<IoTime>().set_current_restricted();
            assert!(runner.as_mut().poll(&mut task).is_pending());
        }
        {
            let _later = poller.clone().set_current_restricted();
            assert!(runner.as_mut().poll(&mut task).is_pending());
            health.invalidate();
            assert!(runner.as_mut().poll(&mut task).is_pending());
            assert!(runner.as_mut().poll(&mut task).is_pending());
            assert_eq!(health.endpoint_health(&1).unwrap().probe_count, 2);
            assert_eq!(Cx::current().unwrap().runtime_mask, CapMask::all());
            wake.0.store(0, Ordering::SeqCst);
            poller.cancel_with_reason(CancelReason::user("poller stopped while readiness was idle"));
            assert!(wake.0.load(Ordering::SeqCst) > 0);
            assert!(matches!(runner.as_mut().poll(&mut task), Poll::Ready(Err(AsyncHealthDiscoveryError::Cancelled))));
            assert_eq!(Cx::current().unwrap().runtime_mask, CapMask::all());
        }
        drop(runner);
        assert!(!cx.is_cancel_requested());
        assert_eq!(health.endpoint_health(&1).unwrap().probe_count, 2);
        assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
        assert_eq!(health.invalidated.waiter_count(), 0);
    }
}

#[test]
fn continuous_health_idle_deadline_wakes_without_a_probe_or_topology_tick() {
    let (_runtime, clock, native) = fixture();
    let cx = context(&native, native.timer_driver().unwrap(), 195,
        Budget::INFINITE.with_deadline(Time::from_secs(12)));
    let health = AsyncHealthDiscovery::new(&cx, Source::new(vec![1]), policy(),
        |_: Cx, _: usize, _: HealthProbeKind| ready(ProbeOutcome::Healthy),
    ).unwrap();
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(wake.clone());
    let mut task = Context::from_waker(&waker);
    let mut runner = Box::pin(health.run(&cx, Duration::from_secs(60)));
    assert!(runner.as_mut().poll(&mut task).is_pending());
    assert_eq!(health.endpoint_health(&1).unwrap().next_probe_at, Some(Time::from_secs(20)));
    wake.0.store(0, Ordering::SeqCst);
    clock.advance(2_000_000_000);
    assert!(cx.timer_driver().unwrap().process_timers() > 0);
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert!(matches!(runner.as_mut().poll(&mut task), Poll::Ready(Err(AsyncHealthDiscoveryError::Cancelled))));
    drop(runner);
    assert_eq!(health.endpoint_health(&1).unwrap().probe_count, 1);
    assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
    assert_eq!(health.running.available_permits(), 1);
}

#[test]
fn native_continuous_health_updates_routes_and_drains_on_both_runtime_flavors() {
    for workers in [1, 2] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let runtime = runtime(workers);
        runtime.block_on(async {
            let native = Cx::current().unwrap();
            let timer = native.timer_driver().unwrap();
            let deadline = timer.now() + Duration::from_secs(5);
            let cx = context(&native, timer, 196, Budget::INFINITE.with_deadline(deadline));
            let health = AsyncHealthDiscovery::new(&cx, StaticList::new(vec![endpoint]), policy(), TcpHealthProbe).unwrap();
            let balancer = LoadBalancer::empty(RoundRobin::new());
            let mut listener = Some(listener);
            let mut runner = std::pin::pin!(health.run(&cx, Duration::from_secs(60)));
            poll_fn(|task| {
                assert!(runner.as_mut().poll(task).is_pending(), "readiness ended before the network transition");
                if listener.is_some() && !health.endpoints().is_empty() {
                    balancer.update_from_discover(&health).unwrap();
                    assert_eq!(balancer.len(), 1);
                    drop(listener.take());
                    health.invalidate();
                }
                if health.endpoint_health(&endpoint).is_some_and(|entry| entry.probe_count == 2) {
                    assert_eq!(health.endpoint_health(&endpoint).unwrap().status, EndpointHealthStatus::Unhealthy);
                    balancer.update_from_discover(&health).unwrap();
                    assert!(balancer.is_empty());
                    cx.cancel_with_reason(CancelReason::user("readiness owner complete"));
                    assert!(matches!(runner.as_mut().poll(task), Poll::Ready(Err(AsyncHealthDiscoveryError::Cancelled))));
                    return Poll::Ready(());
                }
                Poll::Pending
            }).await;
            assert_eq!(health.running.available_permits(), 1);
            assert_eq!(health.refreshing.available_permits(), 1);
            assert_eq!(health.invalidated.waiter_count(), 0);
        });
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }
}
