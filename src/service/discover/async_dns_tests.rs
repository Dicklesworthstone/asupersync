#![allow(clippy::pedantic, clippy::nursery, clippy::future_not_send)]

use super::*;
use crate::runtime::{Runtime, RuntimeBuilder};
use crate::service::{
    ActiveHealthConfig, ActiveHealthDiscovery, EndpointHealthStatus, HealthProbeKind, LoadBalancer,
    ProbeOutcome, RoundRobin,
};
use crate::time::VirtualClock;
use crate::types::{Budget, CancelReason, RegionId, TaskId};
use std::future::{pending, ready};
use std::net::{Ipv6Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Wake, Waker};

fn runtime(workers: usize) -> Runtime {
    let builder = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread().worker_threads(workers)
    };
    builder
        .with_reactor(crate::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap()
}

fn context(native: &Cx, timer: TimerDriverHandle, task: TaskId, budget: Budget) -> Cx {
    Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        task,
        budget,
        None,
        native.io_driver_handle(),
        None,
        Some(timer),
        None,
    )
}

fn fixture() -> (Runtime, Arc<VirtualClock>, Cx) {
    let runtime = runtime(1);
    let native = runtime.request_cx_with_budget(Budget::INFINITE);
    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(10)));
    let cx = context(
        &native,
        TimerDriverHandle::with_virtual_clock(clock.clone()),
        TaskId::new_for_test(80, 0),
        Budget::INFINITE,
    );
    (runtime, clock, cx)
}

fn config() -> AsyncDnsDiscoveryConfig {
    let mut config = AsyncDnsDiscoveryConfig::new(
        "service.example",
        8443,
        ResolverConfig {
            nameservers: vec!["127.0.0.1:9".parse().unwrap()],
            timeout: Duration::from_secs(3),
            retries: 0,
            ..ResolverConfig::default()
        },
    );
    config.poll_interval = Duration::from_secs(10);
    config.retry_interval = Duration::from_secs(2);
    config
}

fn lookup(addresses: &[&str], seconds: u64) -> LookupIp {
    LookupIp::new(
        addresses.iter().map(|address| address.parse().unwrap()).collect(),
        Duration::from_secs(seconds),
    )
}

fn endpoint(address: &str) -> SocketAddr {
    SocketAddr::new(address.parse().unwrap(), 8443)
}

fn immediate<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("expected this operation to complete without parking"),
    }
}

fn forbidden_lookup() -> impl Future<Output = Result<LookupIp, DnsError>> {
    async {
        panic!("a cached, denied, or coalesced refresh must not start DNS");
    }
}

fn cancel_tokens(cx: &Cx) -> Vec<u64> {
    let mut tokens: Vec<_> = cx
        .inner
        .read()
        .cancel_waker_registrations
        .iter()
        .map(|registration| registration.token)
        .collect();
    tokens.sort_unstable();
    tokens
}

#[derive(Default)]
struct CountWake(AtomicUsize);

impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn ttl_starts_at_completion_and_refresh_cap_does_not_extend_dns_lifetime() {
    let (_runtime, clock, cx) = fixture();
    let discovery = AsyncDnsServiceDiscovery::new(&cx, config()).unwrap();
    assert!(immediate(discovery.refresh_with_lookup(&cx, async {
        clock.advance(7_000_000_000);
        Ok(lookup(&["192.0.2.2", "192.0.2.1", "192.0.2.2"], 2))
    }))
    .unwrap());
    assert_eq!(
        discovery.poll_discover().unwrap(),
        vec![
            Change::Insert(endpoint("192.0.2.1")),
            Change::Insert(endpoint("192.0.2.2")),
        ]
    );

    clock.advance(1_000_000_000);
    assert!(!immediate(discovery.refresh_with_lookup(&cx, forbidden_lookup())).unwrap());
    clock.advance(1_000_000_000);
    assert!(immediate(discovery.refresh_with_lookup(
        &cx,
        ready(Ok(lookup(&["192.0.2.3"], 300))),
    ))
    .unwrap());
    assert_eq!(
        discovery.poll_discover().unwrap(),
        vec![
            Change::Insert(endpoint("192.0.2.3")),
            Change::Remove(endpoint("192.0.2.1")),
            Change::Remove(endpoint("192.0.2.2")),
        ]
    );

    clock.advance(9_000_000_000);
    assert!(!immediate(discovery.refresh_with_lookup(&cx, forbidden_lookup())).unwrap());
    clock.advance(1_000_000_000);
    assert!(immediate(discovery.refresh_with_lookup(
        &cx,
        ready(Ok(lookup(&["192.0.2.4"], 0))),
    ))
    .unwrap());
    // A zero TTL makes the next call eligible, without advancing the clock.
    assert!(immediate(discovery.refresh_with_lookup(
        &cx,
        ready(Ok(lookup(&["192.0.2.5", "192.0.2.5"], 30))),
    ))
    .unwrap());
    // Intermediate updates collapse to the net change since the last delivery.
    assert_eq!(
        discovery.poll_discover().unwrap(),
        vec![
            Change::Insert(endpoint("192.0.2.5")),
            Change::Remove(endpoint("192.0.2.3")),
        ]
    );
    assert_eq!(discovery.endpoints(), vec![endpoint("192.0.2.5")]);
    assert!(discovery.poll_discover().unwrap().is_empty());
    assert_eq!(discovery.resolve_count(), 4);
}

#[test]
fn failures_and_empty_answers_retain_routes_and_use_only_the_error_cooldown() {
    let (_runtime, clock, cx) = fixture();
    let discovery = AsyncDnsServiceDiscovery::new(&cx, config()).unwrap();
    immediate(discovery.refresh_with_lookup(
        &cx,
        ready(Ok(lookup(&["192.0.2.10"], 30))),
    ))
    .unwrap();
    discovery.poll_discover().unwrap();

    discovery.invalidate();
    assert!(matches!(
        immediate(discovery.refresh_with_lookup(&cx, ready(Err(DnsError::Timeout)))),
        Err(AsyncDnsDiscoveryError::Resolve(DnsError::Timeout))
    ));
    assert_eq!(discovery.endpoints(), vec![endpoint("192.0.2.10")]);
    assert!(discovery.poll_discover().unwrap().is_empty());
    assert!(!immediate(discovery.refresh_with_lookup(&cx, forbidden_lookup())).unwrap());

    clock.advance(2_000_000_000);
    assert!(matches!(
        immediate(discovery.refresh_with_lookup(&cx, ready(Ok(lookup(&[], 30))))),
        Err(AsyncDnsDiscoveryError::Resolve(DnsError::NoRecords(_)))
    ));
    assert_eq!(discovery.endpoints(), vec![endpoint("192.0.2.10")]);
    assert!(discovery.poll_discover().unwrap().is_empty());
    assert_eq!(discovery.error_count(), 2);

    discovery.invalidate();
    assert!(matches!(
        immediate(discovery.refresh_with_lookup(&cx, ready(Err(DnsError::Cancelled)))),
        Err(AsyncDnsDiscoveryError::Resolve(DnsError::Cancelled))
    ));
    // Cancellation installs neither an error cooldown nor a new topology.
    assert!(immediate(discovery.refresh_with_lookup(
        &cx,
        ready(Ok(lookup(&["192.0.2.20"], 30))),
    ))
    .unwrap());
    assert_eq!(discovery.error_count(), 2);
    assert_eq!(
        discovery.poll_discover().unwrap(),
        vec![
            Change::Insert(endpoint("192.0.2.20")),
            Change::Remove(endpoint("192.0.2.10")),
        ]
    );
}

#[test]
fn concurrent_refreshes_coalesce_and_cached_discovery_never_waits_for_dns() {
    let (_runtime, _clock, cx) = fixture();
    let discovery = AsyncDnsServiceDiscovery::new(&cx, config()).unwrap();
    let baseline = cancel_tokens(&cx);
    let complete = AtomicBool::new(false);
    let mut leader = Box::pin(discovery.refresh_with_lookup(
        &cx,
        poll_fn(|_| {
            if complete.load(Ordering::SeqCst) {
                Poll::Ready(Ok(lookup(&["192.0.2.1"], 30)))
            } else {
                Poll::Pending
            }
        }),
    ));
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(wake.clone());
    let mut task = Context::from_waker(&waker);
    assert!(leader.as_mut().poll(&mut task).is_pending());
    let mut follower = Box::pin(discovery.refresh_with_lookup(&cx, forbidden_lookup()));
    assert!(follower.as_mut().poll(&mut task).is_pending());

    assert!(discovery.endpoints().is_empty());
    assert!(discovery.poll_discover().unwrap().is_empty());
    let balancer = LoadBalancer::empty(RoundRobin::new());
    balancer.update_from_discover(&discovery).unwrap();
    assert!(balancer.is_empty());

    complete.store(true, Ordering::SeqCst);
    let before = wake.0.load(Ordering::SeqCst);
    assert!(matches!(
        leader.as_mut().poll(&mut task),
        Poll::Ready(Ok(true))
    ));
    assert!(wake.0.load(Ordering::SeqCst) > before);
    assert!(matches!(
        follower.as_mut().poll(&mut task),
        Poll::Ready(Ok(false))
    ));
    drop(leader);
    drop(follower);
    assert_eq!(cancel_tokens(&cx), baseline);
    assert_eq!(discovery.resolve_count(), 1);
    balancer.update_from_discover(&discovery).unwrap();
    assert_eq!(balancer.remove(0), Some(endpoint("192.0.2.1")));
}

#[test]
fn cancelling_a_waiter_cannot_release_the_leader_and_dropping_leader_wakes_the_next() {
    for deadline in [false, true] {
        let (_runtime, clock, cx) = fixture();
        let discovery = AsyncDnsServiceDiscovery::new(&cx, config()).unwrap();
        let timer = cx.timer_driver().unwrap();
        let waiting = context(
            &cx,
            timer.clone(),
            TaskId::new_for_test(81, 0),
            if deadline {
                Budget::INFINITE.with_deadline(Time::from_secs(12))
            } else {
                Budget::INFINITE
            },
        );
        let mut leader =
            Box::pin(discovery.refresh_with_lookup(&cx, pending::<Result<LookupIp, DnsError>>()));
        let mut cancelled = Box::pin(discovery.refresh_with_lookup(&waiting, forbidden_lookup()));
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(wake.clone());
        let mut task = Context::from_waker(&waker);
        assert!(leader.as_mut().poll(&mut task).is_pending());
        assert!(cancelled.as_mut().poll(&mut task).is_pending());

        let before = wake.0.load(Ordering::SeqCst);
        if deadline {
            clock.advance(2_000_000_000);
            let _ = timer.process_timers();
        } else {
            waiting.cancel_with_reason(CancelReason::user("stop waiting for DNS"));
        }
        assert!(wake.0.load(Ordering::SeqCst) > before);
        assert!(matches!(
            cancelled.as_mut().poll(&mut task),
            Poll::Ready(Err(AsyncDnsDiscoveryError::Resolve(DnsError::Cancelled)))
        ));
        drop(cancelled);
        assert!(cancel_tokens(&waiting).is_empty());
        assert_eq!(discovery.refreshing.available_permits(), 0);

        let mut next = Box::pin(discovery.refresh_with_lookup(
            &cx,
            ready(Ok(lookup(&["192.0.2.3"], 30))),
        ));
        assert!(next.as_mut().poll(&mut task).is_pending());
        let before = wake.0.load(Ordering::SeqCst);
        drop(leader);
        assert!(wake.0.load(Ordering::SeqCst) > before);
        assert!(matches!(next.as_mut().poll(&mut task), Poll::Ready(Ok(true))));
        drop(next);
        assert_eq!(discovery.endpoints(), vec![endpoint("192.0.2.3")]);
        assert!(cancel_tokens(&cx).is_empty());
        assert_eq!(timer.pending_count(), 0);
    }
}

#[test]
fn invalidation_during_lookup_is_not_lost_when_that_lookup_publishes() {
    let (_runtime, _clock, cx) = fixture();
    let discovery = AsyncDnsServiceDiscovery::new(&cx, config()).unwrap();
    let complete = AtomicBool::new(false);
    let mut leader = Box::pin(discovery.refresh_with_lookup(
        &cx,
        poll_fn(|_| {
            if complete.load(Ordering::SeqCst) {
                Poll::Ready(Ok(lookup(&["192.0.2.1"], 30)))
            } else {
                Poll::Pending
            }
        }),
    ));
    let mut task = Context::from_waker(Waker::noop());
    assert!(leader.as_mut().poll(&mut task).is_pending());
    discovery.invalidate();
    complete.store(true, Ordering::SeqCst);
    assert!(matches!(leader.as_mut().poll(&mut task), Poll::Ready(Ok(true))));
    drop(leader);
    assert!(immediate(discovery.refresh_with_lookup(
        &cx,
        ready(Ok(lookup(&["192.0.2.2"], 30))),
    ))
    .unwrap());
    assert_eq!(
        discovery.poll_discover().unwrap(),
        vec![Change::Insert(endpoint("192.0.2.2"))]
    );
}

#[test]
fn final_lookup_poll_cannot_publish_after_cancelling_the_original_ambient_owner() {
    let (_runtime, _clock, cx) = fixture();
    let timer = cx.timer_driver().unwrap();
    let ambient = context(
        &cx,
        timer.clone(),
        TaskId::new_for_test(82, 0),
        Budget::INFINITE,
    );
    let later_poller = context(
        &cx,
        timer,
        TaskId::new_for_test(83, 0),
        Budget::INFINITE,
    );
    let discovery = AsyncDnsServiceDiscovery::new(&cx, config()).unwrap();
    immediate(discovery.refresh_with_lookup(
        &cx,
        ready(Ok(lookup(&["192.0.2.1"], 30))),
    ))
    .unwrap();
    discovery.poll_discover().unwrap();
    discovery.invalidate();
    let mut first = true;
    let mut refresh = Box::pin(discovery.refresh_with_lookup(
        &cx,
        poll_fn(|_| {
            if first {
                first = false;
                Poll::Pending
            } else {
                ambient.cancel_with_reason(CancelReason::user("original polling task stopped"));
                Poll::Ready(Ok(lookup(&["192.0.2.2"], 30)))
            }
        }),
    ));
    let mut task = Context::from_waker(Waker::noop());
    {
        let _current = ambient.clone().set_current_restricted();
        assert!(refresh.as_mut().poll(&mut task).is_pending());
    }
    {
        let _current = later_poller.clone().set_current_restricted();
        assert!(matches!(
            refresh.as_mut().poll(&mut task),
            Poll::Ready(Err(AsyncDnsDiscoveryError::Resolve(DnsError::Cancelled)))
        ));
    }
    drop(refresh);
    assert_eq!(discovery.endpoints(), vec![endpoint("192.0.2.1")]);
    assert!(discovery.poll_discover().unwrap().is_empty());
    assert_eq!(discovery.resolve_count(), 1);
    assert_eq!(discovery.error_count(), 0);
    for owner in [&cx, &ambient, &later_poller] {
        assert!(cancel_tokens(owner).is_empty());
    }
    // The cancelled attempt must not leave an admission permit or cooldown.
    assert!(immediate(discovery.refresh_with_lookup(
        &cx,
        ready(Ok(lookup(&["192.0.2.3"], 30))),
    ))
    .unwrap());
}

#[test]
fn current_capability_restriction_and_cancellation_precede_cached_refreshes() {
    let (_runtime, _clock, cx) = fixture();
    let discovery = AsyncDnsServiceDiscovery::new(&cx, config()).unwrap();
    for cached in [false, true] {
        if cached {
            immediate(discovery.refresh_with_lookup(
                &cx,
                ready(Ok(lookup(&["192.0.2.1"], 30))),
            ))
            .unwrap();
        }
        let _current = cx.clone().set_current_restricted();
        let _restriction = Cx::push_restriction(CapMask::none());
        assert!(matches!(
            immediate(discovery.refresh_with_lookup(&cx, forbidden_lookup())),
            Err(AsyncDnsDiscoveryError::Authority(_))
        ));
    }
    let cancelled = context(
        &cx,
        cx.timer_driver().unwrap(),
        TaskId::new_for_test(84, 0),
        Budget::INFINITE,
    );
    cancelled.cancel_with_reason(CancelReason::user("cached refresh caller stopped"));
    assert!(matches!(
        immediate(discovery.refresh_with_lookup(&cancelled, forbidden_lookup())),
        Err(AsyncDnsDiscoveryError::Resolve(DnsError::Cancelled))
    ));
    let other_clock = TimerDriverHandle::with_virtual_clock(Arc::new(VirtualClock::starting_at(
        Time::from_secs(10),
    )));
    let other = context(
        &cx,
        other_clock,
        TaskId::new_for_test(85, 0),
        Budget::INFINITE,
    );
    assert!(matches!(
        immediate(discovery.refresh_with_lookup(&other, forbidden_lookup())),
        Err(AsyncDnsDiscoveryError::Authority(_))
    ));
    assert_eq!(discovery.endpoints(), vec![endpoint("192.0.2.1")]);
}

#[test]
fn numeric_addresses_need_no_nameserver_and_invalid_configuration_fails_before_lookup() {
    let (_runtime, _clock, cx) = fixture();
    for (host, expected) in [
        ("192.0.2.10", "192.0.2.10"),
        ("2001:db8::1", "2001:db8::1"),
        ("[2001:db8::1]", "2001:db8::1"),
    ] {
        let discovery = AsyncDnsServiceDiscovery::new(
            &cx,
            AsyncDnsDiscoveryConfig::new(host, 8443, ResolverConfig::default()),
        )
        .unwrap();
        let refresh = discovery.refresh(&cx);
        fn assert_send<T: Send>(_: &T) {}
        assert_send(&refresh);
        assert!(immediate(refresh).unwrap());
        assert_eq!(discovery.endpoints(), vec![endpoint(expected)]);
        assert!(!immediate(discovery.refresh(&cx)).unwrap());
    }
    for host in ["", ".example", "bad..example", "[not-an-ip]", "host:80"] {
        let mut invalid = config();
        invalid.hostname = host.to_owned();
        assert!(AsyncDnsServiceDiscovery::new(&cx, invalid).is_err());
    }
    for field in 0..5 {
        let mut invalid = config();
        match field {
            0 => invalid.port = 0,
            1 => invalid.poll_interval = Duration::ZERO,
            2 => invalid.retry_interval = Duration::ZERO,
            3 => invalid.resolver.timeout = Duration::ZERO,
            _ => invalid.resolver.nameservers.clear(),
        }
        assert!(matches!(
            AsyncDnsServiceDiscovery::new(&cx, invalid),
            Err(AsyncDnsDiscoveryError::InvalidConfig(_))
        ));
    }
    assert!(matches!(
        AsyncDnsServiceDiscovery::new(&Cx::for_testing(), config()),
        Err(AsyncDnsDiscoveryError::Authority(_))
    ));
}

fn query_kind(query: &[u8]) -> (u16, usize) {
    let mut end = 12;
    while query[end] != 0 {
        end += 1 + usize::from(query[end]);
    }
    let kind = u16::from_be_bytes([query[end + 1], query[end + 2]]);
    (kind, end + 5)
}

fn response(query: &[u8], stage: usize) -> Vec<u8> {
    let (kind, question_end) = query_kind(query);
    let records: Vec<Vec<u8>> = match (stage, kind) {
        (0, 1) => vec![vec![192, 0, 2, 20], vec![192, 0, 2, 10], vec![192, 0, 2, 10]],
        (0, 28) => vec![Ipv6Addr::LOCALHOST.octets().to_vec()],
        (1, 1) => vec![vec![192, 0, 2, 30]],
        (1, 28) | (2, 1 | 28) => Vec::new(),
        _ => panic!("unexpected query kind {kind} at stage {stage}"),
    };
    let mut answer = query[..question_end].to_vec();
    let flags: u16 = if stage == 2 { 0x8182 } else { 0x8180 };
    answer[2..4].copy_from_slice(&flags.to_be_bytes());
    answer[6..8].copy_from_slice(&u16::try_from(records.len()).unwrap().to_be_bytes());
    answer[8..12].fill(0);
    for record in records {
        answer.extend_from_slice(&[0xc0, 0x0c]);
        answer.extend_from_slice(&kind.to_be_bytes());
        answer.extend_from_slice(&1u16.to_be_bytes());
        answer.extend_from_slice(&300u32.to_be_bytes());
        answer.extend_from_slice(&u16::try_from(record.len()).unwrap().to_be_bytes());
        answer.extend_from_slice(&record);
    }
    answer
}

#[test]
fn native_dns_drives_real_load_balancer_and_health_discovery_topology() {
    for workers in [1, 2] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        socket.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let nameserver = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let observed = queries.clone();
        let peer = std::thread::spawn(move || {
            for stage in 0..3 {
                let mut kinds = HashSet::new();
                for _ in 0..2 {
                    let mut packet = [0u8; 1024];
                    let (count, source) = socket.recv_from(&mut packet).unwrap();
                    let query = &packet[..count];
                    kinds.insert(query_kind(query).0);
                    observed.fetch_add(1, Ordering::SeqCst);
                    socket.send_to(&response(query, stage), source).unwrap();
                }
                assert_eq!(kinds, HashSet::from([1, 28]));
            }
        });
        let runtime = runtime(workers);
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let baseline = cancel_tokens(&cx);
            let mut policy = config();
            policy.resolver.nameservers = vec![nameserver];
            // Adapter invalidation must bypass the resolver's normal 300s cache.
            policy.resolver.cache_enabled = true;
            let discovery = AsyncDnsServiceDiscovery::new(&cx, policy).unwrap();
            let balancer = LoadBalancer::empty(RoundRobin::new());
            assert!(discovery.refresh(&cx).await.unwrap());
            balancer.update_from_discover(&discovery).unwrap();
            assert_eq!(balancer.len(), 3);
            let expected = vec![
                endpoint("192.0.2.10"),
                endpoint("192.0.2.20"),
                endpoint("::1"),
            ];
            assert_eq!(discovery.endpoints(), expected);
            for address in &expected {
                assert_eq!(balancer.remove(0), Some(*address));
            }
            // Consumers may rebuild from the snapshot after changes were drained.
            balancer.update_from_discover(&discovery).unwrap();
            assert_eq!(balancer.len(), 3);
            assert!(!discovery.refresh(&cx).await.unwrap());
            assert_eq!(queries.load(Ordering::SeqCst), 2);

            let health = ActiveHealthDiscovery::new(
                &discovery,
                ActiveHealthConfig::new(HealthProbeKind::Tcp)
                    .with_time_getter(|| Time::ZERO),
                |address: &SocketAddr, _: &HealthProbeKind| {
                    if address.is_ipv4() {
                        ProbeOutcome::Healthy
                    } else {
                        ProbeOutcome::Unhealthy
                    }
                },
            );
            let healthy = LoadBalancer::empty(RoundRobin::new());
            healthy.update_from_discover(&health).unwrap();
            assert_eq!(healthy.len(), 2);
            assert_eq!(
                health.endpoint_health(&endpoint("::1")).unwrap().status,
                EndpointHealthStatus::Unhealthy
            );

            discovery.invalidate();
            assert!(discovery.refresh(&cx).await.unwrap());
            balancer.update_from_discover(&discovery).unwrap();
            healthy.update_from_discover(&health).unwrap();
            assert_eq!(queries.load(Ordering::SeqCst), 4);
            assert_eq!(discovery.endpoints(), vec![endpoint("192.0.2.30")]);
            assert_eq!(balancer.len(), 1);
            assert_eq!(healthy.len(), 1);
            assert!(health.endpoint_health(&endpoint("::1")).is_none());
            assert_eq!(balancer.remove(0), Some(endpoint("192.0.2.30")));
            balancer.update_from_discover(&discovery).unwrap();

            discovery.invalidate();
            assert!(matches!(
                discovery.refresh(&cx).await,
                Err(AsyncDnsDiscoveryError::Resolve(_))
            ));
            balancer.update_from_discover(&discovery).unwrap();
            healthy.update_from_discover(&health).unwrap();
            assert_eq!(balancer.len(), 1);
            assert_eq!(healthy.len(), 1);
            assert_eq!(balancer.remove(0), Some(endpoint("192.0.2.30")));
            assert_eq!(healthy.remove(0), Some(endpoint("192.0.2.30")));
            assert!(!discovery.refresh(&cx).await.unwrap());
            assert_eq!(queries.load(Ordering::SeqCst), 6);
            assert_eq!(cancel_tokens(&cx), baseline);
        });
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }
}
