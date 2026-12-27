use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Wake};

#[test]
fn configured_resolver_clones_share_cache_but_new_policy_isolates_idle_pool() {
    let base = Http2Client::new()
        .reuse_connections_bounded(2, 7)
        .max_concurrent_requests(NonZeroUsize::new(3).expect("nonzero admission"));
    let original_pool = Arc::clone(base.pool.as_ref().expect("reuse is on"));
    let configured = base.clone().dns_resolver(crate::net::dns::Resolver::new());
    let configured_pool = configured.pool.as_ref().expect("reuse remains on");

    assert!(base.dns_resolver.is_none());
    assert!(!Arc::ptr_eq(&original_pool, configured_pool));
    assert_eq!(configured_pool.max_idle, 2);
    assert_eq!(configured_pool.max_idle_total, Some(7));
    assert!(Arc::ptr_eq(
        base.admission.as_ref().expect("base admission"),
        configured.admission.as_ref().expect("shared admission"),
    ));

    let cloned = configured.clone();
    assert!(Arc::ptr_eq(
        configured.dns_resolver.as_ref().expect("resolver"),
        cloned.dns_resolver.as_ref().expect("shared resolver cache"),
    ));
    assert!(Arc::ptr_eq(
        configured_pool,
        cloned.pool.as_ref().expect("shared idle pool"),
    ));

    let rerouted = cloned.dns_resolver(crate::net::dns::Resolver::new());
    assert!(!Arc::ptr_eq(
        configured.dns_resolver.as_ref().expect("original resolver"),
        rerouted.dns_resolver.as_ref().expect("new resolver"),
    ));
    assert!(!Arc::ptr_eq(
        configured_pool,
        rerouted.pool.as_ref().expect("new idle pool"),
    ));
    assert!(Arc::ptr_eq(
        &original_pool,
        base.pool.as_ref().expect("original client is unchanged"),
    ));
    assert_eq!(rerouted.pool.as_ref().expect("new pool").max_idle, 2);
    assert_eq!(
        rerouted.pool.as_ref().expect("new pool").max_idle_total,
        Some(7)
    );
    assert!(
        Http2Client::new()
            .dns_resolver(crate::net::dns::Resolver::new())
            .pool
            .is_none(),
        "configuring DNS must not implicitly enable connection retention"
    );
}

/// mu5yhv finding 1: clones share the pool, keyed by scheme, host and
/// port only. A clone given another connector (another client identity
/// or trust policy) took connections authenticated under the first one.
#[cfg(feature = "tls")]
#[test]
fn a_clone_given_another_tls_connector_gets_its_own_pool() {
    let connector = || {
        let certs = crate::tls::Certificate::from_pem(include_bytes!(
            "../../../tests/fixtures/tls/server.crt"
        ))
        .expect("test certificate");
        crate::tls::TlsConnectorBuilder::new()
            .add_root_certificates(certs)
            .alpn_h2()
            .build()
            .expect("test connector")
    };
    let pool = |client: &Http2Client| Arc::clone(client.pool.as_ref().expect("reuse is on"));

    let base = Http2Client::new().reuse_connections(2);
    let a = base.clone().tls_connector(connector());
    let b = base.clone().tls_connector(connector());
    assert!(
        !Arc::ptr_eq(&pool(&a), &pool(&b)),
        "clones with different connectors must not share idle connections"
    );
    assert!(!Arc::ptr_eq(&pool(&base), &pool(&a)));
    assert_eq!(pool(&a).max_idle, 2);

    let a_again = a.clone();
    assert!(
        Arc::ptr_eq(&pool(&a), &pool(&a_again)),
        "a clone that keeps its connector still shares"
    );
    assert!(Http2Client::new().tls_connector(connector()).pool.is_none());

    let bounded = Http2Client::new().reuse_connections_bounded(2, 7);
    let isolated = bounded.clone().tls_connector(connector());
    assert!(!Arc::ptr_eq(&pool(&bounded), &pool(&isolated)));
    assert_eq!(pool(&isolated).max_idle, 2);
    assert_eq!(pool(&isolated).max_idle_total, Some(7));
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

fn foreign_clock_context(now: Time) -> (Cx, TimerDriverHandle) {
    use crate::types::{Budget, RegionId, TaskId};

    let clock = Arc::new(crate::time::VirtualClock::starting_at(now));
    let timer = TimerDriverHandle::with_virtual_clock(clock);
    let cx = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(86, 0),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(timer.clone()),
        None,
    );
    (cx, timer)
}

#[test]
fn driverless_request_capture_and_pool_age_ignore_foreign_clocks() {
    for ahead in [false, true] {
        let owner = Cx::for_testing();
        let wall = {
            let _owner = Cx::set_current(Some(owner.clone()));
            crate::time::wall_now()
        };
        let budget_deadline = wall + Duration::from_secs(3600);
        owner.inner.write().budget.deadline = Some(budget_deadline);
        let foreign_now = if ahead {
            wall + Duration::from_secs(86_400)
        } else {
            Time::ZERO
        };
        let (foreign, timer) = foreign_clock_context(foreign_now);
        let _current = Cx::set_current(Some(foreign.clone()));
        let mut control = RequestControl::new(&owner, Duration::from_secs(7200));

        assert!(
            control.driver.is_none(),
            "a driverless owner keeps its own clock"
        );
        assert!(control.deadline > wall);
        assert!(
            control.deadline <= budget_deadline,
            "the owner budget still tightens the timeout"
        );
        let age_now = context_now(&owner);
        assert!(
            age_now >= wall && age_now < budget_deadline,
            "pool aging must use wall time, not the foreign epoch"
        );
        let mut task = Context::from_waker(Waker::noop());
        control
            .check(&mut task)
            .expect("the owner's budget is live");
        assert!(
            !owner.is_cancel_requested(),
            "checking a foreign clock must not cancel the owner"
        );
        assert_eq!(
            timer.pending_count(),
            0,
            "the request cannot register on the foreign timer"
        );
        assert!(
            Arc::ptr_eq(&Cx::current().unwrap().inner, &foreign.inner),
            "clock reads must restore the polling context"
        );
        drop(control);
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        assert!(foreign.inner.read().cancel_waker_registrations.is_empty());
    }
}

#[test]
fn retained_driverless_ambient_budget_is_checked_on_its_own_clock() {
    let ambient = Cx::for_testing();
    let wall = {
        let _ambient = Cx::set_current(Some(ambient.clone()));
        crate::time::wall_now()
    };
    ambient.inner.write().budget.deadline = Some(wall + Duration::from_secs(3600));
    let (owner, owner_timer) = foreign_clock_context(Time::from_secs(10));
    let mut control = {
        let _ambient = Cx::set_current(Some(ambient.clone()));
        RequestControl::new(&owner, Duration::from_secs(30))
    };
    assert_eq!(control.deadline, Time::from_secs(40));
    let (later, later_timer) = foreign_clock_context(wall + Duration::from_secs(86_400));
    let _later = Cx::set_current(Some(later));
    let mut task = Context::from_waker(Waker::noop());

    control
        .check(&mut task)
        .expect("both captured budgets remain live");
    assert!(
        !ambient.is_cancel_requested(),
        "a later poller cannot expire the captured ambient budget"
    );
    assert_eq!(owner_timer.pending_count(), 1);
    assert_eq!(later_timer.pending_count(), 0);
    drop(control);
    assert_eq!(owner_timer.pending_count(), 0);
    assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    assert!(ambient.inner.read().cancel_waker_registrations.is_empty());
}

#[test]
fn restricted_time_budgets_keep_their_clock_without_granting_timer_authority() {
    use crate::cx::cap::CapMask;
    use crate::types::CancelKind;

    for restricted_caller in [false, true] {
        let hidden_origin = crate::time::raw_wall_now() + Duration::from_secs(86_400);
        let (unrestricted, timer) = foreign_clock_context(hidden_origin);
        unrestricted.inner.write().budget.deadline = Some(hidden_origin + Duration::from_secs(60));
        let restricted = {
            let _owner = Cx::set_current(Some(unrestricted.clone()));
            let _restriction = Cx::push_restriction(CapMask::none());
            Cx::current().expect("restricted context")
        };
        assert!(restricted.timer_driver().is_none());
        assert!(
            restricted.has_timer(),
            "its budget still has a virtual clock"
        );
        let (caller, ambient) = if restricted_caller {
            (restricted.clone(), Cx::for_testing())
        } else {
            (Cx::for_testing(), restricted.clone())
        };
        let _ambient = Cx::set_current(Some(ambient.clone()));
        let before = crate::time::raw_wall_now();
        let mut control = RequestControl::new(&caller, Duration::from_secs(120));
        let after = crate::time::raw_wall_now();

        assert!(control.driver.is_none());
        assert!(control.deadline >= before + Duration::from_secs(60));
        assert!(
            control.deadline <= after + Duration::from_secs(60),
            "translate the hidden clock's remaining minute into the operation's wall clock"
        );
        let mut task = Context::from_waker(Waker::noop());
        control.check(&mut task).expect("both budgets remain live");
        assert!(!restricted.is_cancel_requested());
        assert_eq!(
            timer.pending_count(),
            0,
            "TIME remains unavailable for registration"
        );
        let current = Cx::current().expect("polling context restored");
        assert!(Arc::ptr_eq(&current.inner, &ambient.inner));
        assert_eq!(current.runtime_mask, ambient.runtime_mask);

        unrestricted.inner.write().budget.deadline = Some(hidden_origin);
        assert!(matches!(
            control.check(&mut task),
            Err(Http2ClientError::Cancelled(reason)) if reason.is_kind(CancelKind::Deadline)
        ));
        assert_eq!(timer.pending_count(), 0);
        drop(control);
        assert!(caller.inner.read().cancel_waker_registrations.is_empty());
        assert!(ambient.inner.read().cancel_waker_registrations.is_empty());
    }
}

struct SilentTransport(Arc<AtomicUsize>);

impl Drop for SilentTransport {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl AsyncRead for SilentTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut crate::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for SilentTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A transport that accepts writes and whose reads fail with the given
/// kind, or end the stream (`None`).
struct FailingReadTransport(Option<io::ErrorKind>);

impl AsyncRead for FailingReadTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut crate::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(match self.0 {
            Some(kind) => Err(io::Error::new(kind, "transport read failed")),
            None => Ok(()),
        })
    }
}

impl AsyncWrite for FailingReadTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// br-asupersync-h2-client-audit-6hvls9 LOW 3: a failed transport read
/// came back as Protocol(INTERNAL_ERROR), and a peer that closed the
/// connection mid-response as Protocol too. Io is documented as the
/// transport failure, so a retry policy keyed on it misread both.
#[test]
fn transport_read_failure_and_eof_are_reported_as_io() {
    for (transport, expected) in [
        (
            FailingReadTransport(Some(io::ErrorKind::ConnectionReset)),
            io::ErrorKind::ConnectionReset,
        ),
        (FailingReadTransport(None), io::ErrorKind::UnexpectedEof),
    ] {
        let caller = Cx::for_testing();
        let waker = Waker::from(Arc::new(CountWake::default()));
        let mut task = Context::from_waker(&waker);
        let mut future = Box::pin(
            Http2Client::new()
                .get("http://localhost/")
                .send_on(&caller, transport),
        );
        match future.as_mut().poll(&mut task) {
            Poll::Ready(Err(Http2ClientError::Io(error))) => {
                assert_eq!(error.kind(), expected);
            }
            other => panic!("expected an I/O error of kind {expected:?}, got {other:?}"),
        }
    }
}

#[test]
fn explicit_caller_cancellation_wakes_and_drops_owned_transport() {
    let caller = Cx::for_testing();
    let ambient = Cx::for_testing();
    let _current = Cx::set_current(Some(ambient.clone()));
    let dropped = Arc::new(AtomicUsize::new(0));
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    let mut task = Context::from_waker(&waker);
    let mut future = Box::pin(
        Http2Client::new()
            .get("http://localhost/")
            .send_on(&caller, SilentTransport(Arc::clone(&dropped))),
    );
    assert!(future.as_mut().poll(&mut task).is_pending());
    let before = wake.0.load(Ordering::SeqCst);
    let reason = CancelReason::deadline().with_cause(CancelReason::user("HTTP ingress stopped"));
    caller.cancel_with_reason(reason.clone());
    assert!(wake.0.load(Ordering::SeqCst) > before);
    match future.as_mut().poll(&mut task) {
        Poll::Ready(Err(Http2ClientError::Cancelled(actual))) => assert_eq!(actual, reason),
        other => panic!("caller cancellation was not returned: {other:?}"),
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert!(ambient.checkpoint().is_ok());
    let before = wake.0.load(Ordering::SeqCst);
    ambient.cancel_with_reason(CancelReason::shutdown());
    assert_eq!(
        wake.0.load(Ordering::SeqCst),
        before,
        "completed request retained its ambient registration"
    );
}

#[test]
fn buffered_request_preserves_a_driverless_owner_after_poller_handoff() {
    let owner = Cx::for_testing();
    let _owner = Cx::set_current(Some(owner.clone()));
    let wall = crate::time::wall_now();
    owner.inner.write().budget.deadline = Some(wall + Duration::from_secs(3600));
    let dropped = Arc::new(AtomicUsize::new(0));
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(wake.clone());
    let mut task = Context::from_waker(&waker);
    let mut future = Box::pin(
        Http2Client::new()
            .timeout(Duration::from_secs(3600))
            .get("http://localhost/")
            .send_on(&owner, SilentTransport(dropped.clone())),
    );
    assert!(
        future.as_mut().poll(&mut task).is_pending(),
        "the response read is parked"
    );

    let (foreign, timer) = foreign_clock_context(wall + Duration::from_secs(86_400));
    let _foreign = Cx::set_current(Some(foreign.clone()));
    assert!(
        future.as_mut().poll(&mut task).is_pending(),
        "a live owner deadline cannot expire when the response moves to another clock"
    );
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    assert_eq!(timer.pending_count(), 0);
    assert!(!owner.is_cancel_requested());

    let reason = CancelReason::user("request owner stopped after handoff");
    let before = wake.0.load(Ordering::SeqCst);
    owner.cancel_with_reason(reason.clone());
    assert!(
        wake.0.load(Ordering::SeqCst) > before,
        "the parked request retained its owner cancellation wake"
    );
    match future.as_mut().poll(&mut task) {
        Poll::Ready(Err(Http2ClientError::Cancelled(actual))) => assert_eq!(actual, reason),
        other => panic!("owner cancellation must survive the clock handoff: {other:?}"),
    }
    drop(future);
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    assert!(foreign.inner.read().cancel_waker_registrations.is_empty());
}

#[test]
fn masked_ambient_cancellation_does_not_self_wake_a_parked_request() {
    let caller = Cx::for_testing();
    let ambient = Cx::for_testing();
    let _current = Cx::set_current(Some(ambient.clone()));
    let dropped = Arc::new(AtomicUsize::new(0));
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    let mut task = Context::from_waker(&waker);
    let mut future = Box::pin(
        Http2Client::new()
            .get("http://localhost/")
            .send_on(&caller, SilentTransport(Arc::clone(&dropped))),
    );
    ambient.cancel_with_reason(CancelReason::shutdown());
    ambient.masked(|| {
        let before = wake.0.load(Ordering::SeqCst);
        assert!(future.as_mut().poll(&mut task).is_pending());
        assert!(future.as_mut().poll(&mut task).is_pending());
        assert_eq!(
            wake.0.load(Ordering::SeqCst),
            before,
            "masked cancellation turned the deadline timer into a busy loop"
        );
    });
    assert!(matches!(
        future.as_mut().poll(&mut task),
        Poll::Ready(Err(Http2ClientError::Cancelled(_)))
    ));
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

#[test]
fn request_validation_and_authority_are_applied_before_io() {
    let client = Http2Client::new();
    for builder in [
        client.get("http://localhost/").header(":path", "/override"),
        client
            .get("http://localhost/")
            .header("connection", "close"),
        client
            .get("http://localhost/")
            .header("host", "attacker.invalid"),
        client
            .post("http://localhost/")
            .header("content-length", "2")
            .body("x"),
        client
            .post("http://localhost/")
            .header("content-length", "0")
            .header("content-length", "0"),
        client.get("http://localhost/a\rb"),
        // asupersync-e427ys: RFC 9113 §8.2.1 malformed field values.
        client.get("http://localhost/").header("x-pad", " leading"),
        client
            .get("http://localhost/")
            .header("x-pad", "trailing\t"),
        client.request(Method::Extension("G ET".into()), "http://localhost/"),
        client.request(Method::Connect, "http://localhost/"),
    ] {
        assert!(matches!(
            builder.prepare(),
            Err(Http2ClientError::InvalidRequest(_))
        ));
    }
    let request = client.get("http://[::1]?x=1#secret").prepare().unwrap();
    assert_eq!(request.url.path, "/?x=1");
    assert_eq!(request.url.authority(), "[::1]");
    assert!(
        client
            .clone()
            .max_request_body(0)
            .post("http://localhost/")
            .body("x")
            .prepare()
            .is_err()
    );
}

#[test]
fn response_metadata_and_framing_are_bounded() {
    let mut state = ResponseState::new(false, 3);
    assert!(
        !state
            .headers(
                vec![Header::new(":status", "103"), Header::new("link", "</a>")],
                false
            )
            .unwrap()
    );
    assert!(
        !state
            .headers(
                vec![
                    Header::new(":status", "200"),
                    Header::new("content-length", "3")
                ],
                false
            )
            .unwrap()
    );
    assert!(!state.data(b"abc", false).unwrap());
    assert!(
        state
            .headers(vec![Header::new("x-checksum", "yes")], true)
            .unwrap()
    );
    assert_eq!(state.response.body.as_ref(), b"abc");
    assert_eq!(state.response.trailers[0].value, "yes");
    let mut head = ResponseState::new(true, 0);
    assert!(
        head.headers(
            vec![
                Header::new(":status", "200"),
                Header::new("content-length", "900000")
            ],
            true
        )
        .unwrap()
    );
    let mut truncated = ResponseState::new(false, 10);
    truncated
        .headers(
            vec![
                Header::new(":status", "200"),
                Header::new("content-length", "3"),
            ],
            false,
        )
        .unwrap();
    assert!(truncated.data(b"ab", true).is_err());
    let mut metadata = ResponseState::new(false, 10);
    let information = vec![
        Header::new(":status", "103"),
        Header::new("link", "x".repeat(HEADER_LIMIT / 2)),
    ];
    assert!(metadata.headers(information.clone(), false).is_ok());
    assert!(metadata.headers(information, false).is_err());
}

/// asupersync-mu5yhv (d0's LOW 1): an idle connection was closed only
/// when a later request went to its own origin, so a client that reached
/// many hosts kept a socket to each. Putting any connection back now
/// closes the expired ones of every origin.
#[test]
fn putting_a_connection_back_closes_the_expired_idle_ones_of_every_origin() {
    let pool = ConnectionPool::<u32> {
        max_idle: 4,
        max_idle_total: None,
        idle: Mutex::new(HashMap::new()),
    };
    let origin = |host: &str| -> Origin { (false, host.to_owned(), 80) };
    let entry = |host: &str, conn: u32| (host.to_owned(), conn);
    let pooled = |pool: &ConnectionPool<u32>| {
        let mut pooled: Vec<(String, u32)> = pool
            .idle
            .lock()
            .iter()
            .flat_map(|((_, host, _), conns)| conns.iter().map(|(_, c)| (host.clone(), *c)))
            .collect();
        pooled.sort();
        pooled
    };
    pool.put(origin("a"), 1, Time::from_secs(0));
    pool.put(origin("b"), 2, Time::from_secs(10));
    // 30 s idle is the limit itself: "a" is still kept.
    pool.put(origin("c"), 3, Time::from_secs(30));
    assert_eq!(
        pooled(&pool),
        vec![entry("a", 1), entry("b", 2), entry("c", 3)]
    );
    // 31 s idle: "a" is closed and its origin dropped, though no request
    // went to "a" again.
    pool.put(origin("c"), 4, Time::from_secs(31));
    assert_eq!(
        pooled(&pool),
        vec![entry("b", 2), entry("c", 3), entry("c", 4)]
    );
    assert!(!pool.idle.lock().contains_key(&origin("a")));
    pool.put(origin("d"), 5, Time::from_secs(62));
    assert_eq!(pooled(&pool), vec![entry("d", 5)]);
    // take still answers with the newest live connection of its origin.
    pool.put(origin("d"), 6, Time::from_secs(63));
    assert_eq!(pool.take(&origin("d"), Time::from_secs(63)), Some(6));
}

/// br-asupersync-server-stack-hardening-eeexl1: bound retained sockets across
/// hosts without changing existing clients' per-origin-only configuration.
#[test]
fn bounded_reuse_is_opt_in_and_either_zero_limit_disables_it() {
    let legacy = Http2Client::new().reuse_connections(2);
    assert_eq!(legacy.pool.as_ref().unwrap().max_idle_total, None);
    let bounded = Http2Client::new().reuse_connections_bounded(2, 5);
    let shared = bounded.clone();
    let pool = bounded.pool.as_ref().unwrap();
    assert_eq!(pool.max_idle, 2);
    assert_eq!(pool.max_idle_total, Some(5));
    assert!(Arc::ptr_eq(pool, shared.pool.as_ref().unwrap()));
    for (per_origin, total) in [(0, 0), (0, 5), (2, 0)] {
        let disabled = bounded.clone().reuse_connections_bounded(per_origin, total);
        assert!(disabled.pool.is_none());
        assert_eq!(disabled.close_idle_connections(), 0);
    }
    let legacy_again = bounded.reuse_connections(2);
    assert_eq!(legacy_again.pool.as_ref().unwrap().max_idle_total, None);
}

#[test]
fn bounded_pool_retires_oldest_across_origins_without_displacing_full_origins() {
    let pool = ConnectionPool::<u32> {
        max_idle: 2,
        max_idle_total: Some(3),
        idle: Mutex::new(HashMap::new()),
    };
    let origin = |host: &str| -> Origin { (false, host.to_owned(), 80) };
    pool.put(origin("a"), 1, Time::from_secs(0));
    pool.put(origin("b"), 2, Time::from_secs(1));
    pool.put(origin("a"), 3, Time::from_secs(2));
    pool.put(origin("c"), 4, Time::from_secs(3));
    // The oldest entry, not the most recently used entry of "a", retires.
    assert_eq!(
        pool.idle.lock()[&origin("a")],
        vec![(Time::from_secs(2), 3)]
    );
    pool.put(origin("a"), 5, Time::from_secs(4));
    assert!(!pool.idle.lock().contains_key(&origin("b")));
    // "a" is now full. Returning another connection must not evict "c".
    pool.put(origin("a"), 6, Time::from_secs(5));
    assert_eq!(pool.take(&origin("c"), Time::from_secs(5)), Some(4));
    assert_eq!(pool.take(&origin("a"), Time::from_secs(5)), Some(5));
    assert_eq!(pool.take(&origin("a"), Time::from_secs(5)), Some(3));
    assert!(pool.idle.lock().is_empty());

    for conn in 0..100 {
        pool.put(origin(&format!("host-{conn}")), conn, Time::from_secs(6));
        let idle = pool.idle.lock();
        assert_eq!(
            idle.values().map(Vec::len).sum::<usize>(),
            (conn as usize + 1).min(3)
        );
        assert!(idle.values().all(|conns| !conns.is_empty()));
    }
}

#[test]
fn bounded_pool_reclaims_expired_connections_before_evicting_live_ones() {
    let pool = ConnectionPool::<u32> {
        max_idle: 2,
        max_idle_total: Some(2),
        idle: Mutex::new(HashMap::new()),
    };
    let origin = |host: &str| -> Origin { (false, host.to_owned(), 80) };
    pool.put(origin("expired"), 1, Time::ZERO);
    pool.put(origin("live"), 2, Time::from_secs(20));
    pool.put(origin("new"), 3, Time::from_secs(31));
    assert!(!pool.idle.lock().contains_key(&origin("expired")));
    assert_eq!(pool.take(&origin("live"), Time::from_secs(31)), Some(2));
    assert_eq!(pool.take(&origin("new"), Time::from_secs(31)), Some(3));
}

#[test]
fn bounded_pool_equal_age_eviction_uses_origin_then_insertion_order() {
    let pool = ConnectionPool::<u32> {
        max_idle: 2,
        max_idle_total: Some(3),
        idle: Mutex::new(HashMap::new()),
    };
    let origin = |host: &str| -> Origin { (false, host.to_owned(), 80) };
    pool.put(origin("b"), 1, Time::ZERO);
    pool.put(origin("a"), 2, Time::ZERO);
    pool.put(origin("a"), 3, Time::ZERO);
    pool.put(origin("c"), 4, Time::ZERO);
    assert_eq!(pool.take(&origin("a"), Time::ZERO), Some(3));
    assert_eq!(pool.take(&origin("a"), Time::ZERO), None);
    assert_eq!(pool.take(&origin("b"), Time::ZERO), Some(1));
    assert_eq!(pool.take(&origin("c"), Time::ZERO), Some(4));
}

#[test]
fn pool_eviction_rejection_expiry_and_clear_drop_transports_outside_lock() {
    struct DropProbe {
        pool: std::sync::Weak<ConnectionPool<Self>>,
        dropped: Arc<AtomicUsize>,
    }
    impl Drop for DropProbe {
        fn drop(&mut self) {
            if let Some(pool) = self.pool.upgrade() {
                assert!(
                    pool.idle.try_lock().is_some(),
                    "transport destructor ran while the pool was locked"
                );
            }
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    let pool = Arc::new(ConnectionPool {
        max_idle: 1,
        max_idle_total: Some(2),
        idle: Mutex::new(HashMap::new()),
    });
    let dropped = Arc::new(AtomicUsize::new(0));
    let put = |host: &str, seconds| {
        pool.put(
            (false, host.to_owned(), 80),
            DropProbe {
                pool: Arc::downgrade(&pool),
                dropped: Arc::clone(&dropped),
            },
            Time::from_secs(seconds),
        );
    };
    put("a", 0);
    put("b", 1);
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    put("a", 2); // Per-origin rejection.
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    put("c", 3); // Global eviction of "a".
    assert_eq!(dropped.load(Ordering::SeqCst), 2);
    put("d", 32); // Expiry of "b" before total-cap eviction.
    assert_eq!(dropped.load(Ordering::SeqCst), 3);
    assert_eq!(pool.clear(), 2);
    assert_eq!(dropped.load(Ordering::SeqCst), 5);
    assert!(pool.idle.lock().is_empty());
    assert_eq!(pool.clear(), 0);
}

#[test]
fn closing_idle_connections_on_a_clone_releases_sockets_but_keeps_checked_out_ones() {
    use std::io::Read;
    use std::net::{TcpListener, TcpStream as StdTcpStream};

    let pair = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = StdTcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let conn = Http2Conn {
            wire: Framed::new(
                ReadErrorTap {
                    inner: Http2ClientIo::Plain(TcpStream::from_std(client).unwrap()),
                    read_error: None,
                },
                FrameCodec::new(),
            ),
            connection: Connection::client(Settings::client()),
            overhead_frames: 0,
            max_overhead_frames: DEFAULT_MAX_OVERHEAD_FRAMES,
            settings_acked: false,
        };
        (conn, peer)
    };
    let client = Http2Client::new().reuse_connections_bounded(1, 2);
    let shared = client.clone();
    let pool = client.pool.as_ref().unwrap();
    let active_origin = (false, "active".to_owned(), 80);
    let idle_origin = (false, "idle".to_owned(), 80);
    let (active, mut active_peer) = pair();
    let (idle, mut idle_peer) = pair();
    pool.put(active_origin.clone(), active, Time::ZERO);
    pool.put(idle_origin, idle, Time::ZERO);
    let checked_out = pool.take(&active_origin, Time::ZERO).unwrap();

    assert_eq!(shared.close_idle_connections(), 1);
    assert_eq!(idle_peer.read(&mut [0]).unwrap(), 0);
    active_peer.set_nonblocking(true).unwrap();
    assert_eq!(
        active_peer.read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    active_peer.set_nonblocking(false).unwrap();
    // Cleanup does not disable reuse: a checked-out connection may return.
    pool.put(active_origin, checked_out, Time::ZERO);
    assert_eq!(client.close_idle_connections(), 1);
    assert_eq!(active_peer.read(&mut [0]).unwrap(), 0);
    assert_eq!(shared.close_idle_connections(), 0);
}

struct ScriptedTransport {
    incoming: crate::bytes::BytesMut,
}

impl ScriptedTransport {
    fn new(incoming: crate::bytes::BytesMut) -> Self {
        Self { incoming }
    }
}

impl AsyncRead for ScriptedTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut crate::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.incoming.is_empty() {
            return Poll::Pending;
        }
        let n = buf.remaining().min(this.incoming.len());
        let chunk = this.incoming.split_to(n);
        buf.put_slice(&chunk);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ScriptedTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn drive_exchange(
    builder: Http2RequestBuilder,
    incoming: crate::bytes::BytesMut,
) -> Result<Http2Response, Http2ClientError> {
    let caller = Cx::for_testing();
    let waker = Waker::from(Arc::new(CountWake::default()));
    let mut task = Context::from_waker(&waker);
    let mut future = Box::pin(builder.send_on(&caller, ScriptedTransport::new(incoming)));
    for _ in 0..100 {
        if let Poll::Ready(result) = future.as_mut().poll(&mut task) {
            return result;
        }
    }
    panic!("scripted exchange did not complete in bounded poll steps");
}

/// The bytes a scripted server sends: `frames`, encoded in order.
fn server_frames(frames: impl IntoIterator<Item = Frame>) -> crate::bytes::BytesMut {
    let mut incoming = crate::bytes::BytesMut::new();
    for frame in frames {
        frame
            .encode(&mut incoming)
            .expect("encode a scripted frame");
    }
    incoming
}

/// A complete bodyless `:status 200` response on `stream_id` (HPACK
/// static index 8 is (:status, 200), encoded as 0x88).
fn ok_response(stream_id: u32) -> Frame {
    Frame::Headers(crate::http::h2::frame::HeadersFrame::new(
        stream_id,
        Bytes::from_static(&[0x88]),
        true,
        true,
    ))
}

/// `count` PINGs, as a server sending keepalives would.
fn pings(count: usize) -> Vec<Frame> {
    vec![Frame::Ping(crate::http::h2::frame::PingFrame::new([7; 8])); count]
}

/// Queue `frames` on a scripted connection's transport, after whatever it
/// has not read yet.
fn feed(conn: &mut Http2Conn<ScriptedTransport>, frames: impl IntoIterator<Item = Frame>) {
    let bytes = server_frames(frames);
    conn.wire.get_mut().inner.incoming.extend_from_slice(&bytes);
}

/// Poll `future` to completion in bounded steps. A scripted transport
/// answers Pending only once its queued bytes are used up, so a step that
/// still needs more of them never completes.
fn complete<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(CountWake::default()));
    let mut task = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    for _ in 0..100 {
        if let Poll::Ready(output) = future.as_mut().poll(&mut task) {
            return output;
        }
    }
    panic!("scripted connection step did not complete in bounded poll steps");
}

#[derive(Clone, Copy)]
enum FinalRequestWrite {
    Partial,
    PendingFlush,
    Complete,
}

/// A peer answers only after the final request frame reaches the transport.
/// It can answer while that frame is partly written, or while a buffered
/// transport has accepted it but has not finished flushing.
struct EarlyResponseTransport {
    incoming: crate::bytes::BytesMut,
    response: crate::bytes::BytesMut,
    mode: FinalRequestWrite,
    final_write_seen: bool,
    final_flush_finished: bool,
}

impl AsyncRead for EarlyResponseTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut crate::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let input = if !this.incoming.is_empty() {
            &mut this.incoming
        } else if this.final_write_seen {
            &mut this.response
        } else {
            return Poll::Pending;
        };
        if input.is_empty() {
            return Poll::Pending;
        }
        let count = buf.remaining().min(input.len());
        buf.put_slice(&input.split_to(count));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for EarlyResponseTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.final_write_seen && matches!(this.mode, FinalRequestWrite::Partial) {
            return Poll::Pending;
        }
        // All writes before the tested frame are accepted in full. A DATA
        // frame, or HEADERS for an empty request, carries END_STREAM (0x1).
        if bytes.len() >= 9 && matches!(bytes[3], 0 | 1) && bytes[4] & 1 != 0 {
            assert!(!this.final_write_seen, "only one request is sent");
            this.final_write_seen = true;
            if matches!(this.mode, FinalRequestWrite::Partial) {
                return Poll::Ready(Ok(bytes.len() / 2));
            }
        }
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.final_write_seen {
            if matches!(this.mode, FinalRequestWrite::PendingFlush) {
                return Poll::Pending;
            }
            this.final_flush_finished = true;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn early_response_after_final_request_write(
    mode: FinalRequestWrite,
    with_body: bool,
) -> (Http2Conn<EarlyResponseTransport>, bool) {
    use crate::http::h2::frame::{DataFrame, HeadersFrame, SettingsFrame};

    let mut response_headers = crate::bytes::BytesMut::new();
    crate::http::h2::hpack::Encoder::new().encode(
        &[
            Header::new(":status", "413"),
            Header::new("content-length", "6"),
        ],
        &mut response_headers,
    );
    let transport = EarlyResponseTransport {
        incoming: server_frames([Frame::Settings(SettingsFrame::new(vec![]))]),
        response: server_frames([
            Frame::Headers(HeadersFrame::new(1, response_headers.freeze(), false, true)),
            Frame::Data(DataFrame::new(1, Bytes::from_static(b"denied"), true)),
        ]),
        mode,
        final_write_seen: false,
        final_flush_finished: false,
    };
    let body = if with_body {
        Bytes::from_static(b"request-payload")
    } else {
        Bytes::new()
    };
    let request = Http2Client::new()
        .post("http://localhost/upload")
        .body(body.clone())
        .prepare()
        .unwrap();
    let mut conn = complete(Http2Conn::start(transport, DEFAULT_BODY_LIMIT, 100))
        .expect("write client preface");
    let (response, reusable) = complete(conn.request(request, body, DEFAULT_BODY_LIMIT))
        .map_err(|failure| failure.error)
        .expect("an early final response must remain visible");
    assert_eq!(response.status, 413);
    assert_eq!(response.body.as_ref(), b"denied");
    assert!(
        conn.wire.get_mut().inner.final_write_seen,
        "the test must reach the final outgoing frame before the peer answers"
    );
    (conn, reusable)
}

#[test]
fn buffered_client_does_not_reuse_a_partly_written_upload_after_an_early_response() {
    let (mut conn, reusable) =
        early_response_after_final_request_write(FinalRequestWrite::Partial, true);
    assert!(
        !conn.wire.write_buffer().is_empty(),
        "the upload suffix must still be owned by Framed"
    );
    assert!(!conn.wire.get_mut().inner.final_flush_finished);
    assert!(
        !reusable,
        "a subsequent request must not inherit the rejected upload's pending suffix"
    );
}

#[test]
fn buffered_client_does_not_reuse_a_transport_with_a_pending_final_flush() {
    for with_body in [false, true] {
        let (mut conn, reusable) =
            early_response_after_final_request_write(FinalRequestWrite::PendingFlush, with_body);
        assert!(
            conn.wire.write_buffer().is_empty(),
            "the transport accepted the frame: checking Framed's buffer alone is insufficient"
        );
        assert!(!conn.wire.get_mut().inner.final_flush_finished);
        assert!(!reusable, "the last transport flush is still pending");
    }
}

#[test]
fn buffered_client_can_reuse_a_fully_flushed_request() {
    for with_body in [false, true] {
        let (mut conn, reusable) =
            early_response_after_final_request_write(FinalRequestWrite::Complete, with_body);
        assert!(conn.wire.write_buffer().is_empty());
        assert!(conn.wire.get_mut().inner.final_flush_finished);
        assert!(reusable, "a completely flushed request remains poolable");
        assert!(conn.reusable());
    }
}

#[test]
fn max_overhead_frames_enforces_empty_data_flood() {
    use crate::bytes::BytesMut;
    use crate::http::h2::frame::{DataFrame, HeadersFrame, SettingsFrame};

    let mut incoming = BytesMut::new();
    Frame::Settings(SettingsFrame::new(vec![]))
        .encode(&mut incoming)
        .unwrap();
    // Response headers must precede DATA frames
    Frame::Headers(HeadersFrame::new(
        1,
        Bytes::from_static(&[0x88]),
        false,
        true,
    ))
    .encode(&mut incoming)
    .unwrap();
    for _ in 0..3 {
        Frame::Data(DataFrame::new(1, Bytes::new(), false))
            .encode(&mut incoming)
            .unwrap();
    }

    let client = Http2Client::new();
    let res = drive_exchange(
        client.get("http://localhost/").max_overhead_frames(2),
        incoming,
    );
    match res {
        Err(Http2ClientError::Protocol(err)) => {
            assert_eq!(err.code, ErrorCode::EnhanceYourCalm);
            assert!(err.message.contains("overhead limit exceeded"));
        }
        other => panic!("expected EnhanceYourCalm protocol error, got {other:?}"),
    }
}

#[test]
fn max_overhead_frames_enforces_ping_flood() {
    use crate::bytes::BytesMut;
    use crate::http::h2::frame::{PingFrame, SettingsFrame};

    let mut incoming = BytesMut::new();
    Frame::Settings(SettingsFrame::new(vec![]))
        .encode(&mut incoming)
        .unwrap();
    for i in 0..4 {
        Frame::Ping(PingFrame::new([i as u8; 8]))
            .encode(&mut incoming)
            .unwrap();
    }

    let client = Http2Client::new();
    let res = drive_exchange(
        client.get("http://localhost/").max_overhead_frames(3),
        incoming,
    );
    match res {
        Err(Http2ClientError::Protocol(err)) => {
            assert_eq!(err.code, ErrorCode::EnhanceYourCalm);
            assert!(err.message.contains("overhead limit exceeded"));
        }
        other => panic!("expected EnhanceYourCalm protocol error, got {other:?}"),
    }
}

/// Unsolicited SETTINGS (each forces a queued ACK) and PRIORITY share the
/// budget. Until review r31-e8 of 3ba51cd7e (br-asupersync-r96ybl) this
/// test flooded SETTINGS ACKs, which are the server's mandatory reply to
/// the client's own SETTINGS and are no longer counted.
#[test]
fn max_overhead_frames_enforces_unsolicited_settings_and_priority_flood() {
    use crate::bytes::BytesMut;
    use crate::http::h2::frame::{PriorityFrame, PrioritySpec, SettingsFrame};

    let mut incoming = BytesMut::new();
    // The connection-preface SETTINGS is exempt.
    Frame::Settings(SettingsFrame::new(vec![]))
        .encode(&mut incoming)
        .unwrap();
    Frame::Settings(SettingsFrame::new(vec![]))
        .encode(&mut incoming)
        .unwrap();
    Frame::Priority(PriorityFrame {
        stream_id: 1,
        priority: PrioritySpec {
            exclusive: false,
            dependency: 0,
            weight: 16,
        },
    })
    .encode(&mut incoming)
    .unwrap();
    Frame::Settings(SettingsFrame::new(vec![]))
        .encode(&mut incoming)
        .unwrap();

    let client = Http2Client::new();
    let res = drive_exchange(
        client.get("http://localhost/").max_overhead_frames(2),
        incoming,
    );
    match res {
        Err(Http2ClientError::Protocol(err)) => {
            assert_eq!(err.code, ErrorCode::EnhanceYourCalm);
            assert!(err.message.contains("overhead limit exceeded"));
        }
        other => panic!("expected EnhanceYourCalm protocol error, got {other:?}"),
    }
}

#[test]
fn overhead_frames_within_budget_succeed() {
    use crate::bytes::BytesMut;
    use crate::http::h2::frame::{DataFrame, HeadersFrame, PingFrame, SettingsFrame};

    let mut incoming = BytesMut::new();
    Frame::Settings(SettingsFrame::new(vec![]))
        .encode(&mut incoming)
        .unwrap();
    Frame::Ping(PingFrame::new([1; 8]))
        .encode(&mut incoming)
        .unwrap();
    // HPACK static index 8 is (:status, 200), encoded as 0x88.
    Frame::Headers(HeadersFrame::new(
        1,
        Bytes::from_static(&[0x88]),
        false,
        true,
    ))
    .encode(&mut incoming)
    .unwrap();
    Frame::Data(DataFrame::new(1, Bytes::new(), false))
        .encode(&mut incoming)
        .unwrap();
    Frame::Data(DataFrame::new(1, Bytes::from_static(b"ok"), true))
        .encode(&mut incoming)
        .unwrap();

    let client = Http2Client::new();
    let response = drive_exchange(
        client.get("http://localhost/").max_overhead_frames(5),
        incoming,
    )
    .expect("request should succeed when overhead is within budget");

    assert_eq!(response.status, 200);
    assert_eq!(response.body.as_ref(), b"ok");
}

#[test]
fn terminal_empty_data_is_not_counted_as_overhead() {
    use crate::bytes::BytesMut;
    use crate::http::h2::frame::{DataFrame, HeadersFrame, SettingsFrame};

    let mut incoming = BytesMut::new();
    Frame::Settings(SettingsFrame::new(vec![]))
        .encode(&mut incoming)
        .unwrap();
    // Response headers without end_stream
    Frame::Headers(HeadersFrame::new(
        1,
        Bytes::from_static(&[0x88]),
        false,
        true,
    ))
    .encode(&mut incoming)
    .unwrap();
    // Terminal empty DATA frame (end_stream: true)
    Frame::Data(DataFrame::new(1, Bytes::new(), true))
        .encode(&mut incoming)
        .unwrap();

    let client = Http2Client::new();
    // Even with max_overhead_frames = 0, a terminal empty DATA frame is not overhead.
    let response = drive_exchange(
        client.get("http://localhost/").max_overhead_frames(0),
        incoming,
    )
    .expect("terminal empty DATA frame must not be charged as overhead");

    assert_eq!(response.status, 200);
}

#[test]
fn non_terminal_empty_data_with_zero_budget_fails() {
    use crate::bytes::BytesMut;
    use crate::http::h2::frame::{DataFrame, SettingsFrame};

    let mut incoming = BytesMut::new();
    Frame::Settings(SettingsFrame::new(vec![]))
        .encode(&mut incoming)
        .unwrap();
    Frame::Data(DataFrame::new(1, Bytes::new(), false))
        .encode(&mut incoming)
        .unwrap();

    let client = Http2Client::new();
    let res = drive_exchange(
        client.get("http://localhost/").max_overhead_frames(0),
        incoming,
    );
    match res {
        Err(Http2ClientError::Protocol(err)) => {
            assert_eq!(err.code, ErrorCode::EnhanceYourCalm);
            assert!(err.message.contains("overhead limit exceeded"));
        }
        other => panic!("expected EnhanceYourCalm protocol error, got {other:?}"),
    }
}

#[test]
fn client_default_max_overhead_frames() {
    let client = Http2Client::new();
    assert_eq!(client.max_overhead_frames, DEFAULT_MAX_OVERHEAD_FRAMES);
    assert_eq!(DEFAULT_MAX_OVERHEAD_FRAMES, 10_000);

    let custom = client.max_overhead_frames(500);
    assert_eq!(custom.max_overhead_frames, 500);
}

/// Review r31-e8 of 3ba51cd7e (br-asupersync-r96ybl) MEDIUM-1: the
/// overhead budget counted over the connection's whole life, so a pooled
/// connection to a server that sends a few PINGs per request (keepalive)
/// eventually failed a healthy request with ENHANCE_YOUR_CALM, which is
/// not retried. This drives one connection the way the pool does (start
/// and request; then refresh and request for each reuse) with `LIMIT - 1`
/// PINGs in every use. On the old code the second request fails with
/// ENHANCE_YOUR_CALM, since 2 * (LIMIT - 1) >= LIMIT. The last two uses
/// show that frames received while idle count toward the next use, and
/// that a use which takes the whole budget retires the connection.
#[test]
fn overhead_budget_is_per_use_not_per_connection_lifetime() {
    use crate::http::h2::frame::SettingsFrame;

    const LIMIT: usize = 3;
    let request = Http2Client::new()
        .get("http://localhost/")
        .prepare()
        .expect("valid request");
    let run = |conn: &mut Http2Conn<ScriptedTransport>| {
        complete(conn.request(request.clone(), Bytes::new(), DEFAULT_BODY_LIMIT))
            .map(|(response, _)| response.status)
            .map_err(|failure| failure.error)
    };
    let mut conn = complete(Http2Conn::start(
        ScriptedTransport::new(crate::bytes::BytesMut::new()),
        DEFAULT_BODY_LIMIT,
        LIMIT,
    ))
    .expect("client preface");

    // Use 1, a fresh connection: the preface SETTINGS (exempt), LIMIT - 1
    // PINGs, and the response.
    feed(&mut conn, [Frame::Settings(SettingsFrame::new(vec![]))]);
    feed(&mut conn, pings(LIMIT - 1));
    feed(&mut conn, [ok_response(1)]);
    assert_eq!(run(&mut conn).expect("first use within budget"), 200);
    assert!(conn.reusable());

    // Use 2, reused: nothing arrived while idle, LIMIT - 1 PINGs during
    // the request.
    complete(conn.refresh()).expect("nothing arrived while idle");
    feed(&mut conn, pings(LIMIT - 1));
    feed(&mut conn, [ok_response(3)]);
    assert_eq!(
        run(&mut conn).expect("a reused connection starts a fresh budget"),
        200
    );
    assert!(conn.reusable());

    // Use 3: one keepalive PING while idle and LIMIT - 2 during the
    // request, LIMIT - 1 in all.
    feed(&mut conn, pings(1));
    complete(conn.refresh()).expect("an idle PING within budget");
    feed(&mut conn, pings(LIMIT - 2));
    feed(&mut conn, [ok_response(5)]);
    assert_eq!(run(&mut conn).expect("third use within budget"), 200);
    assert!(conn.reusable());

    // Use 4: one PING while idle and LIMIT - 1 during the request take the
    // whole budget. The request still succeeds, but the connection is not
    // reused; had refresh not charged the idle PING to this use, it would
    // be.
    feed(&mut conn, pings(1));
    complete(conn.refresh()).expect("an idle PING within budget");
    feed(&mut conn, pings(LIMIT - 1));
    feed(&mut conn, [ok_response(7)]);
    assert_eq!(run(&mut conn).expect("the budget admits its limit"), 200);
    assert!(
        !conn.reusable(),
        "a connection that used its whole budget must be retired"
    );
}

/// Review r31-e8 of 3ba51cd7e (br-asupersync-r96ybl) MEDIUM-2: the budget
/// counted the SETTINGS ACK, the server's mandatory reply to the client's
/// own SETTINGS, but not an unsolicited SETTINGS, each of which forces
/// the client to queue an ACK (CVE-2019-9515). On the old code the first
/// exchange fails with ENHANCE_YOUR_CALM (a conforming server's ACK
/// breached a limit of 0), and the flood below completes with 200
/// instead of being stopped.
#[test]
fn settings_ack_is_not_overhead_but_unsolicited_settings_are() {
    use crate::http::h2::frame::SettingsFrame;

    let settings = || Frame::Settings(SettingsFrame::new(vec![]));
    let ack = || Frame::Settings(SettingsFrame::ack());
    let client = Http2Client::new();

    // A conforming server: its preface SETTINGS, the ACK of the client's
    // SETTINGS, and the response. Neither counts, so even 0 admits it.
    let response = drive_exchange(
        client.get("http://localhost/").max_overhead_frames(0),
        server_frames([settings(), ack(), ok_response(1)]),
    )
    .expect("the preface SETTINGS and the SETTINGS ACK are not overhead");
    assert_eq!(response.status, 200);

    // After the preface, a limit of 2 admits two unsolicited SETTINGS...
    let response = drive_exchange(
        client.get("http://localhost/").max_overhead_frames(2),
        server_frames([settings(), settings(), settings(), ack(), ok_response(1)]),
    )
    .expect("two unsolicited SETTINGS are within a limit of 2");
    assert_eq!(response.status, 200);

    // ...and the third fails the request before its response is read.
    match drive_exchange(
        client.get("http://localhost/").max_overhead_frames(2),
        server_frames([
            settings(),
            settings(),
            settings(),
            settings(),
            ok_response(1),
        ]),
    ) {
        Err(Http2ClientError::Protocol(error)) => {
            assert_eq!(error.code, ErrorCode::EnhanceYourCalm);
            assert!(error.message.contains("overhead limit exceeded"));
        }
        other => panic!("an unsolicited SETTINGS flood must be stopped, got {other:?}"),
    }
}

/// Fresh-eyes review of dd16a63d6 (br-asupersync-r96ybl) LOW-2.2: every
/// SETTINGS ACK became free, but the client sends SETTINGS once, so only
/// the first ACK answers it. On the old code the repeated ACKs below are
/// never counted and the exchange completes with 200.
#[test]
fn only_the_first_settings_ack_is_free() {
    use crate::http::h2::frame::SettingsFrame;

    let settings = || Frame::Settings(SettingsFrame::new(vec![]));
    let ack = || Frame::Settings(SettingsFrame::ack());
    let client = Http2Client::new();

    let response = drive_exchange(
        client.get("http://localhost/").max_overhead_frames(1),
        server_frames([settings(), ack(), ack(), ok_response(1)]),
    )
    .expect("one repeated ACK is within a limit of 1");
    assert_eq!(response.status, 200);

    match drive_exchange(
        client.get("http://localhost/").max_overhead_frames(1),
        server_frames([settings(), ack(), ack(), ack(), ok_response(1)]),
    ) {
        Err(Http2ClientError::Protocol(error)) => {
            assert_eq!(error.code, ErrorCode::EnhanceYourCalm);
        }
        other => panic!("a SETTINGS ACK flood must be stopped, got {other:?}"),
    }
}

/// Fresh-eyes review of dd16a63d6 (br-asupersync-r96ybl) LOW-2.1: with a
/// budget of 0, a connection that received no overhead frame at all was
/// still "out of budget", so it was never pooled, and a request using the
/// override 0 emptied its origin's pool. On the old code `reusable` is
/// false here.
#[test]
fn a_zero_budget_connection_without_overhead_is_reused() {
    use crate::http::h2::frame::SettingsFrame;

    let request = Http2Client::new()
        .get("http://localhost/")
        .prepare()
        .expect("valid request");
    let mut conn = complete(Http2Conn::start(
        ScriptedTransport::new(crate::bytes::BytesMut::new()),
        DEFAULT_BODY_LIMIT,
        0,
    ))
    .expect("client preface");
    feed(
        &mut conn,
        [
            Frame::Settings(SettingsFrame::new(vec![])),
            Frame::Settings(SettingsFrame::ack()),
            ok_response(1),
        ],
    );
    let (response, _) = complete(conn.request(request, Bytes::new(), DEFAULT_BODY_LIMIT))
        .map_err(|failure| failure.error)
        .expect("no overhead frame arrived");
    assert_eq!(response.status, 200);
    assert!(conn.reusable(), "no overhead frame was received");
    complete(conn.refresh()).expect("nothing arrived while idle");
    feed(&mut conn, pings(1));
    assert!(
        complete(conn.refresh()).is_err(),
        "a budget of 0 still refuses one idle PING"
    );
}

#[cfg(feature = "http2-streaming")]
mod streaming_authority {
    use super::*;
    use crate::bytes::{Buf, BytesCursor};
    use crate::cx::cap::CapMask;
    use crate::http::body::{Body, Frame as BodyFrame, HeaderMap, HeaderName, HeaderValue, SizeHint};
    use crate::types::{Budget, RegionId, TaskId};

    #[derive(Clone, Copy)]
    enum CompletionFlushFailure {
        None,
        BeforeResponse,
        AfterResponse,
    }

    #[derive(Default)]
    struct CompletionObservation {
        final_frame_kind: Option<u8>,
        final_write_seen: bool,
        final_flush_finished: bool,
        failed_flushes: usize,
        retired: usize,
    }

    struct CompletionTransport {
        inner: EarlyResponseTransport,
        failure: CompletionFlushFailure,
        observed: Arc<Mutex<CompletionObservation>>,
    }

    impl AsyncRead for CompletionTransport {
        fn poll_read(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
            buf: &mut crate::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(task, buf)
        }
    }

    impl AsyncWrite for CompletionTransport {
        fn poll_write(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if bytes.len() >= 9 && matches!(bytes[3], 0 | 1) && bytes[4] & 1 != 0 {
                this.observed.lock().final_frame_kind = Some(bytes[3]);
            }
            Pin::new(&mut this.inner).poll_write(task, bytes)
        }

        fn poll_flush(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.inner.final_write_seen {
                let fail = match this.failure {
                    CompletionFlushFailure::None => false,
                    CompletionFlushFailure::BeforeResponse => true,
                    CompletionFlushFailure::AfterResponse => {
                        // The final response is available only after the final
                        // request frame was written. Keep its flush parked until
                        // that response reaches the client's frame decoder.
                        if !this.inner.response.is_empty() {
                            return Poll::Pending;
                        }
                        true
                    }
                };
                if fail {
                    this.observed.lock().failed_flushes += 1;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "completion fixture flush failed",
                    )));
                }
            }
            Pin::new(&mut this.inner).poll_flush(task)
        }

        fn poll_shutdown(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(task)
        }
    }

    impl Drop for CompletionTransport {
        fn drop(&mut self) {
            let mut observed = self.observed.lock();
            observed.final_write_seen = self.inner.final_write_seen;
            observed.final_flush_finished = self.inner.final_flush_finished;
            observed.retired += 1;
        }
    }

    fn completion_transport(
        mode: FinalRequestWrite,
        failure: CompletionFlushFailure,
        trailers: bool,
    ) -> (CompletionTransport, Arc<Mutex<CompletionObservation>>) {
        use crate::http::h2::frame::{DataFrame, HeadersFrame, SettingsFrame};

        let mut encoder = crate::http::h2::hpack::Encoder::new();
        let mut headers = crate::bytes::BytesMut::new();
        encoder.encode(
            &[
                Header::new(":status", "413"),
                Header::new("content-length", "6"),
            ],
            &mut headers,
        );
        let mut frames = vec![
            Frame::Headers(HeadersFrame::new(1, headers.freeze(), false, true)),
            Frame::Data(DataFrame::new(1, Bytes::from_static(b"denied"), !trailers)),
        ];
        if trailers {
            let mut fields = crate::bytes::BytesMut::new();
            encoder.encode(&[Header::new("x-completion", "complete")], &mut fields);
            frames.push(Frame::Headers(HeadersFrame::new(
                1,
                fields.freeze(),
                true,
                true,
            )));
        }
        let observed = Arc::new(Mutex::new(CompletionObservation::default()));
        (
            CompletionTransport {
                inner: EarlyResponseTransport {
                    incoming: server_frames([Frame::Settings(SettingsFrame::new(vec![]))]),
                    response: server_frames(frames),
                    mode,
                    final_write_seen: false,
                    final_flush_finished: false,
                },
                failure,
                observed: observed.clone(),
            },
            observed,
        )
    }

    fn drain_completed_response<B>(
        mut response: Http2StreamingResponse<CompletionTransport, B>,
        trailers: bool,
    ) where
        B: Body,
        B::Error: fmt::Display,
    {
        assert_eq!(response.status, 413);
        let mut bytes = Vec::new();
        let mut saw_trailers = false;
        while let Some(frame) =
            complete(poll_fn(|task| Pin::new(&mut response.body).poll_frame(task)))
        {
            match frame.expect("a complete response must survive an unfinished upload") {
                BodyFrame::Data(mut data) => {
                    assert!(!saw_trailers, "DATA must precede trailers");
                    let length = data.remaining();
                    bytes.extend_from_slice(&data.copy_to_bytes(length));
                }
                BodyFrame::Trailers(fields) => {
                    assert!(!saw_trailers, "one terminal trailer block");
                    assert_eq!(
                        fields
                            .get(&HeaderName::from_string("x-completion"))
                            .and_then(|value| value.to_str().ok()),
                        Some("complete")
                    );
                    saw_trailers = true;
                }
            }
        }
        assert_eq!(bytes, b"denied");
        assert_eq!(saw_trailers, trailers);
        assert!(response.body.is_end_stream());
        let mut task = Context::from_waker(Waker::noop());
        assert!(
            matches!(
                Pin::new(&mut response.body).poll_frame(&mut task),
                Poll::Ready(None)
            ),
            "the terminal body remains fused"
        );
    }

    #[test]
    fn streaming_client_finishes_when_final_request_write_or_flush_is_parked() {
        for mode in [
            FinalRequestWrite::Partial,
            FinalRequestWrite::PendingFlush,
            FinalRequestWrite::Complete,
        ] {
            for trailers in [false, true] {
                let owner = Cx::for_testing();
                let _current = Cx::set_current(Some(owner.clone()));
                let (transport, observed) =
                    completion_transport(mode, CompletionFlushFailure::None, trailers);
                let response = complete(
                    Http2Client::new()
                        .post("http://localhost/upload")
                        .body(Bytes::from_static(b"upload"))
                        .send_streaming_on(&owner, transport),
                )
                .expect("the peer has returned final response headers");
                drain_completed_response(response, trailers);
                let observed = observed.lock();
                assert!(observed.final_write_seen, "the upload reached END_STREAM");
                assert_eq!(observed.final_frame_kind, Some(0), "final request DATA");
                assert_eq!(
                    observed.final_flush_finished,
                    matches!(mode, FinalRequestWrite::Complete)
                );
                assert_eq!(observed.retired, 1, "no unfinished transport is retained");
                assert_eq!(observed.failed_flushes, 0);
                assert!(owner.inner.read().cancel_waker_registrations.is_empty());
            }
        }
    }

    struct TrailerUpload(bool);

    impl Body for TrailerUpload {
        type Data = BytesCursor;
        type Error = io::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
            if std::mem::replace(&mut self.get_mut().0, true) {
                return Poll::Ready(None);
            }
            let mut trailers = HeaderMap::new();
            trailers.append(
                HeaderName::from_string("x-upload-complete"),
                HeaderValue::from_string("yes".to_owned()),
            );
            Poll::Ready(Some(Ok(BodyFrame::Trailers(trailers))))
        }

        fn size_hint(&self) -> SizeHint {
            SizeHint::with_exact(0)
        }
    }

    #[test]
    fn streaming_client_preserves_response_trailers_after_partial_request_trailers() {
        for mode in [FinalRequestWrite::Partial, FinalRequestWrite::PendingFlush] {
            let owner = Cx::for_testing();
            let _current = Cx::set_current(Some(owner.clone()));
            let (transport, observed) =
                completion_transport(mode, CompletionFlushFailure::None, true);
            let response = complete(
                Http2Client::new()
                    .post("http://localhost/upload")
                    .send_with_body_on(&owner, transport, TrailerUpload(false)),
            )
            .expect("the final request HEADERS write precedes the response");
            drain_completed_response(response, true);
            let observed = observed.lock();
            assert!(observed.final_write_seen);
            assert_eq!(observed.final_frame_kind, Some(1), "final request HEADERS");
            assert!(!observed.final_flush_finished);
            assert_eq!(observed.retired, 1);
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        }
    }

    #[test]
    fn streaming_client_keeps_completed_response_before_a_late_flush_error() {
        let owner = Cx::for_testing();
        let _current = Cx::set_current(Some(owner.clone()));
        let (transport, observed) = completion_transport(
            FinalRequestWrite::PendingFlush,
            CompletionFlushFailure::AfterResponse,
            false,
        );
        let response = complete(
            Http2Client::new()
                .post("http://localhost/upload")
                .send_streaming_on(&owner, transport),
        )
        .expect("response headers precede the late flush failure");
        drain_completed_response(response, false);
        let observed = observed.lock();
        assert!(observed.final_write_seen);
        assert!(!observed.final_flush_finished);
        assert_eq!(observed.retired, 1);
        assert_eq!(
            observed.failed_flushes, 0,
            "the terminal response must stop outbound polling before BrokenPipe"
        );
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    }

    #[test]
    fn streaming_client_reports_a_flush_error_before_response_completion() {
        let owner = Cx::for_testing();
        let _current = Cx::set_current(Some(owner.clone()));
        let (transport, observed) = completion_transport(
            FinalRequestWrite::Complete,
            CompletionFlushFailure::BeforeResponse,
            false,
        );
        let error = complete(
            Http2Client::new()
                .post("http://localhost/upload")
                .send_streaming_on(&owner, transport),
        )
        .expect_err("a write failure before a response remains an error");
        match error {
            Http2ClientError::Io(error) => {
                assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
                assert_eq!(error.to_string(), "completion fixture flush failed");
            }
            other => panic!("the pre-response flush failure must remain an I/O error: {other:?}"),
        }
        let observed = observed.lock();
        assert!(observed.final_write_seen);
        assert!(!observed.final_flush_finished);
        assert_eq!(observed.failed_flushes, 1);
        assert_eq!(observed.retired, 1);
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    }

    type Events = Arc<Mutex<Vec<(&'static str, CapMask)>>>;

    fn record(events: &Events, event: &'static str) {
        events.lock().push((
            event,
            Cx::current().expect("callback has an owner").runtime_mask,
        ));
    }

    fn restricted(owner: &Cx) -> Cx {
        let _current = Cx::set_current(Some(owner.clone()));
        let _restriction = Cx::push_restriction(CapMask::none());
        Cx::current().unwrap()
    }

    struct ObservedBody(Events);

    impl Body for ObservedBody {
        type Data = BytesCursor;
        type Error = io::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
            record(&self.0, "body_poll");
            Poll::Pending
        }

        fn size_hint(&self) -> SizeHint {
            record(&self.0, "size_hint");
            SizeHint::new()
        }
    }

    impl Drop for ObservedBody {
        fn drop(&mut self) {
            record(&self.0, "body_drop");
        }
    }

    struct ParkedPreface(Events);

    impl AsyncRead for ParkedPreface {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut crate::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            record(&self.0, "transport_read");
            Poll::Pending
        }
    }

    impl AsyncWrite for ParkedPreface {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            assert_eq!(bytes, CLIENT_PREFACE, "the request parked in setup");
            record(&self.0, "transport_write");
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            record(&self.0, "transport_flush");
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            record(&self.0, "transport_shutdown");
            Poll::Ready(Ok(()))
        }
    }

    impl Drop for ParkedPreface {
        fn drop(&mut self) {
            record(&self.0, "transport_drop");
        }
    }

    #[test]
    fn unpolled_streaming_sends_drop_owned_values_under_the_explicit_authority() {
        let ambient = Cx::for_testing();
        let owner = restricted(&ambient);
        let _current = Cx::set_current(Some(ambient));
        let events: Events = Arc::new(Mutex::new(Vec::new()));

        let native = Http2Client::new()
            .post("http://127.0.0.1:1/upload")
            .send_with_body(&owner, ObservedBody(events.clone()));
        assert!(
            events.lock().is_empty(),
            "constructing a future polls no producer"
        );
        drop(native);
        assert_eq!(*events.lock(), vec![("body_drop", CapMask::none())]);

        events.lock().clear();
        let supplied = Http2Client::new()
            .post("http://127.0.0.1:1/upload")
            .send_with_body_on(
                &owner,
                ParkedPreface(events.clone()),
                ObservedBody(events.clone()),
            );
        assert!(events.lock().is_empty());
        drop(supplied);
        assert_eq!(
            *events.lock(),
            vec![
                ("transport_drop", CapMask::none()),
                ("body_drop", CapMask::none()),
            ],
            "even an unpolled future retires the transport before its producer",
        );
    }

    #[test]
    fn supplied_streaming_setup_scopes_transport_poll_and_parked_drop() {
        let ambient = Cx::for_testing();
        let owner = restricted(&ambient);
        let _current = Cx::set_current(Some(ambient.clone()));
        let events: Events = Arc::new(Mutex::new(Vec::new()));
        let mut future = Box::pin(
            Http2Client::new()
                .post("http://localhost/upload")
                .send_with_body_on(
                    &owner,
                    ParkedPreface(events.clone()),
                    ObservedBody(events.clone()),
                ),
        );
        let mut task = Context::from_waker(Waker::noop());

        assert!(future.as_mut().poll(&mut task).is_pending());
        assert_eq!(
            *events.lock(),
            vec![
                ("size_hint", CapMask::none()),
                ("transport_write", CapMask::none()),
            ],
            "the preface is parked before any producer frame is polled",
        );
        assert_eq!(Cx::current().unwrap().runtime_mask, CapMask::all());
        assert!(!owner.inner.read().cancel_waker_registrations.is_empty());
        drop(future);
        assert_eq!(
            *events.lock(),
            vec![
                ("size_hint", CapMask::none()),
                ("transport_write", CapMask::none()),
                ("transport_drop", CapMask::none()),
                ("body_drop", CapMask::none()),
            ],
        );
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        assert!(ambient.inner.read().cancel_waker_registrations.is_empty());
        assert_eq!(Cx::current().unwrap().runtime_mask, CapMask::all());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_streaming_refuses_either_missing_authority_before_size_hint() {
        let runtime = crate::runtime::RuntimeBuilder::current_thread()
            .with_reactor(crate::runtime::reactor::create_reactor().unwrap())
            .build()
            .unwrap();
        let privileged = runtime.request_cx_with_budget(Budget::INFINITE);
        let narrow = restricted(&privileged);
        for (owner, poller) in [
            (privileged.clone(), narrow.clone()),
            (narrow.clone(), privileged.clone()),
        ] {
            let events: Events = Arc::new(Mutex::new(Vec::new()));
            let _current = Cx::set_current(Some(poller));
            let mut future = Box::pin(
                Http2Client::new()
                    .post("http://127.0.0.1:1/upload")
                    .send_with_body(&owner, ObservedBody(events.clone())),
            );
            let mut task = Context::from_waker(Waker::noop());
            assert!(matches!(
                future.as_mut().poll(&mut task),
                Poll::Ready(Err(Http2ClientError::MissingIoCapability)),
            ));
            drop(future);
            assert_eq!(
                *events.lock(),
                vec![("body_drop", owner.runtime_mask)],
                "denial precedes both size_hint and poll_frame user callbacks",
            );
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        }
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }

    #[test]
    fn driverless_request_control_rejects_a_later_pollers_foreign_clock() {
        let owner = Cx::for_testing();
        assert!(owner.timer_driver().is_none());
        let mut control = {
            let _current = Cx::set_current(Some(owner.clone()));
            RequestControl::new(&owner, Duration::from_secs(3600))
        };
        assert!(control.driver.is_none());
        let clock = Arc::new(crate::time::VirtualClock::starting_at(
            control.deadline + Duration::from_secs(3600),
        ));
        let timer = TimerDriverHandle::with_virtual_clock(clock);
        let foreign = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(83, 0),
            Budget::INFINITE,
            None,
            None,
            None,
            Some(timer.clone()),
            None,
        );
        let _current = Cx::set_current(Some(foreign));
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(wake.clone());
        let mut task = Context::from_waker(&waker);
        control
            .check(&mut task)
            .expect("the owner's wall deadline is still live");
        assert_eq!(
            wake.0.load(Ordering::SeqCst),
            0,
            "a foreign clock cannot cause an early ready/reset wake loop"
        );
        assert_eq!(timer.process_timers(), 0);
        drop(control);
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    }

    #[test]
    fn request_control_translates_initial_budgets_between_clock_domains() {
        for (owner_origin, ambient_origin) in [(1_000_000u64, 10u64), (10, 1_000_000)] {
            let owner_clock = Arc::new(crate::time::VirtualClock::starting_at(Time::from_nanos(
                owner_origin,
            )));
            let owner_timer = TimerDriverHandle::with_virtual_clock(owner_clock.clone());
            let owner = Cx::new_with_drivers(
                RegionId::new_for_test(0, 1),
                TaskId::new_for_test(84, 0),
                Budget::INFINITE.with_deadline(Time::from_nanos(owner_origin + 100)),
                None,
                None,
                None,
                Some(owner_timer),
                None,
            );
            let ambient_clock = Arc::new(crate::time::VirtualClock::starting_at(Time::from_nanos(
                ambient_origin,
            )));
            let ambient_timer = TimerDriverHandle::with_virtual_clock(ambient_clock);
            let ambient = Cx::new_with_drivers(
                RegionId::new_for_test(0, 1),
                TaskId::new_for_test(85, 0),
                Budget::INFINITE.with_deadline(Time::from_nanos(ambient_origin + 7)),
                None,
                None,
                None,
                Some(ambient_timer.clone()),
                None,
            );
            let _current = Cx::set_current(Some(ambient.clone()));
            let mut control = RequestControl::new(&owner, Duration::from_nanos(500));
            assert_eq!(
                control.deadline,
                Time::from_nanos(owner_origin + 7),
                "the shortest remaining duration is translated to the captured owner clock"
            );
            let mut task = Context::from_waker(Waker::noop());
            control.check(&mut task).expect("seven owner ticks remain");
            owner_clock.advance(6);
            control.check(&mut task).expect("one owner tick remains");
            owner_clock.advance(1);
            assert!(matches!(
                control.check(&mut task),
                Err(Http2ClientError::DeadlineExceeded)
            ));
            assert_eq!(ambient_timer.process_timers(), 0);
            drop(control);
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
            assert!(ambient.inner.read().cancel_waker_registrations.is_empty());
        }
    }

    #[test]
    fn streaming_body_keeps_driverless_owner_deadline_after_handoff() {
        use crate::http::h2::frame::{HeadersFrame, SettingsFrame};

        let owner = Cx::for_testing();
        let _owner = Cx::set_current(Some(owner.clone()));
        let wall = crate::time::wall_now();
        owner.inner.write().budget.deadline = Some(wall + Duration::from_secs(3600));
        let transport = ScriptedTransport::new(server_frames([
            Frame::Settings(SettingsFrame::new(vec![])),
            Frame::Headers(HeadersFrame::new(
                1,
                Bytes::from_static(&[0x88]),
                false,
                true,
            )),
        ]));
        let mut response = complete(
            Http2Client::new()
                .timeout(Duration::from_secs(3600))
                .get("http://localhost/stream")
                .send_streaming_on(&owner, transport),
        )
        .expect("response headers arrive before the body");
        assert_eq!(response.status, 200);
        let mut task = Context::from_waker(Waker::noop());
        assert!(
            Pin::new(&mut response.body)
                .poll_frame(&mut task)
                .is_pending(),
            "the body has no DATA or END_STREAM and must park"
        );

        let (foreign, timer) = foreign_clock_context(wall + Duration::from_secs(86_400));
        let _foreign = Cx::set_current(Some(foreign.clone()));
        assert!(
            Pin::new(&mut response.body)
                .poll_frame(&mut task)
                .is_pending(),
            "the foreign poller must not expire a live driverless deadline"
        );
        assert!(!owner.is_cancel_requested());
        assert_eq!(timer.pending_count(), 0);

        let reason = CancelReason::user("streaming owner stopped after handoff");
        owner.cancel_with_reason(reason.clone());
        match Pin::new(&mut response.body).poll_frame(&mut task) {
            Poll::Ready(Some(Err(Http2ClientError::Cancelled(actual)))) => {
                assert_eq!(actual, reason);
            }
            other => panic!("the body must preserve its owner's cancellation: {other:?}"),
        }
        assert!(response.body.is_end_stream());
        assert!(matches!(
            Pin::new(&mut response.body).poll_frame(&mut task),
            Poll::Ready(None)
        ));
        drop(response);
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        assert!(foreign.inner.read().cancel_waker_registrations.is_empty());
    }

    struct CapturedTransport {
        scripted: ScriptedTransport,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for CapturedTransport {
        fn poll_read(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
            buf: &mut crate::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().scripted).poll_read(task, buf)
        }
    }

    impl AsyncWrite for CapturedTransport {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.written.lock().extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn continuously_ready_response_data_does_not_starve_the_upload() {
        use crate::bytes::{Buf, BytesMut};
        use crate::codec::Decoder;
        use crate::http::h2::frame::{DataFrame, HeadersFrame, SettingsFrame};

        let mut frames = vec![
            Frame::Settings(SettingsFrame::new(vec![])),
            Frame::Headers(HeadersFrame::new(
                1,
                Bytes::from_static(&[0x88]),
                false,
                true,
            )),
        ];
        for index in 0u8..16 {
            frames.push(Frame::Data(DataFrame::new(
                1,
                Bytes::from(vec![index]),
                index == 15,
            )));
        }
        let written = Arc::new(Mutex::new(Vec::new()));
        let transport = CapturedTransport {
            scripted: ScriptedTransport::new(server_frames(frames)),
            written: written.clone(),
        };
        let owner = Cx::for_testing();
        let _current = Cx::set_current(Some(owner.clone()));
        let upload = b"upload-before-download-finishes";
        let mut response = complete(
            Http2Client::new()
                .post("http://localhost/duplex")
                .send_with_body_on(&owner, transport, Bytes::from_static(upload)),
        )
        .expect("streaming response headers");
        assert_eq!(response.status, 200);
        for expected in 0u8..8 {
            let frame = complete(poll_fn(|task| {
                Pin::new(&mut response.body).poll_frame(task)
            }))
            .expect("response is still open")
            .expect("valid response data");
            let BodyFrame::Data(data) = frame else {
                panic!("the scripted response has no trailers");
            };
            assert_eq!(data.chunk(), &[expected]);
        }
        assert!(
            !response.body.is_end_stream(),
            "half the download remains unread"
        );
        let written = written.lock();
        assert!(written.starts_with(CLIENT_PREFACE));
        let mut bytes = BytesMut::from(&written[CLIENT_PREFACE.len()..]);
        let mut codec = FrameCodec::new();
        let mut sent = Vec::new();
        while let Some(frame) = codec.decode(&mut bytes).expect("valid client frame") {
            if let Frame::Data(data) = frame {
                sent.extend_from_slice(&data.data);
            }
        }
        assert_eq!(
            sent.as_slice(),
            upload.as_slice(),
            "stream WINDOW_UPDATE traffic must leave room for the upload to advance"
        );
        drop(written);
        drop(response);
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    }
}

#[test]
fn a_connection_sends_without_nagle() {
    crate::test_utils::run_test_with_cx(|cx| async move {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("local_addr");
        let target = ParsedUrl::parse(&format!("http://{address}/")).expect("URL");
        let io = Http2Client::new()
            .connect_transport(&cx, &target)
            .await
            .expect("connect");
        assert!(matches!(&io, Http2ClientIo::Plain(stream) if stream.sends_at_once()));
    });
}
