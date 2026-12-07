#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::expect_fun_call,
    clippy::map_unwrap_or,
    clippy::cast_possible_wrap,
    clippy::future_not_send
)]
use super::*;
use crate::conformance::{ConformanceTarget, LabRuntimeTarget, TestConfig};
use crate::observability::{LogCollector, LogEntry, LogLevel};
use crate::runtime::yield_now;
use crate::types::Budget;
use futures_lite::future::block_on;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

fn init_test(name: &str) {
    crate::test_utils::init_test_logging();
    crate::test_phase!(name);
}

fn db_pool_stats_snapshot(stats: &DbPoolStats) -> serde_json::Value {
    json!({
        "idle": stats.idle,
        "active": stats.active,
        "total": stats.total,
        "max_size": stats.max_size,
        "total_acquisitions": stats.total_acquisitions,
        "total_creates": stats.total_creates,
        "total_discards": stats.total_discards,
        "total_timeouts": stats.total_timeouts,
        "total_validation_failures": stats.total_validation_failures,
    })
}

fn db_pool_inventory_snapshot(stats: &DbPoolStats) -> serde_json::Value {
    json!({
        "idle": stats.idle,
        "active": stats.active,
        "total": stats.total,
        "max_size": stats.max_size,
    })
}

// ================================================================
// Test connection manager
// ================================================================

/// A simple in-memory connection for testing.
#[derive(Debug)]
struct TestConnection {
    id: usize,
    valid: Arc<AtomicBool>,
}

#[derive(Clone)]
struct TestManager {
    next_id: Arc<AtomicUsize>,
    valid: Arc<AtomicBool>,
    creates: Arc<AtomicUsize>,
    disconnects: Arc<AtomicUsize>,
    fail_connect: Arc<AtomicBool>,
}

impl TestManager {
    fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicUsize::new(1)),
            valid: Arc::new(AtomicBool::new(true)),
            creates: Arc::new(AtomicUsize::new(0)),
            disconnects: Arc::new(AtomicUsize::new(0)),
            fail_connect: Arc::new(AtomicBool::new(false)),
        }
    }

    fn disconnects(&self) -> usize {
        self.disconnects.load(Ordering::SeqCst)
    }

    fn set_fail_connect(&self, fail: bool) {
        self.fail_connect.store(fail, Ordering::SeqCst);
    }

    fn set_valid(&self, valid: bool) {
        self.valid.store(valid, Ordering::SeqCst);
    }
}

#[derive(Debug)]
struct TestError(String);

impl fmt::Display for TestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for TestError {}

impl ConnectionManager for TestManager {
    type Connection = TestConnection;
    type Error = TestError;

    fn connect(&self) -> Result<Self::Connection, Self::Error> {
        if self.fail_connect.load(Ordering::SeqCst) {
            return Err(TestError("connection refused".to_string()));
        }
        self.creates.fetch_add(1, Ordering::SeqCst);
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        Ok(TestConnection {
            id,
            valid: self.valid.clone(),
        })
    }

    fn is_valid(&self, conn: &Self::Connection) -> bool {
        conn.valid.load(Ordering::SeqCst)
    }

    fn disconnect(&self, _conn: Self::Connection) {
        self.disconnects.fetch_add(1, Ordering::SeqCst);
    }
}

// br-asupersync-c5d0q: a connection manager whose reported authentication
// state can be driven to drift between return-time and the next checkout,
// with a toggle for clear_authentication_state success. This exercises the
// two auth-validation failure arms of the sync `get_for_client` that
// previously leaked a pool capacity slot (the connection is taken out of the
// ValidationGuard, so the guard's Drop rollback no longer applies).
struct AuthDriftManager {
    next_id: Arc<AtomicUsize>,
    auth_state: Arc<Mutex<Option<String>>>,
    clear_ok: Arc<AtomicBool>,
    disconnects: Arc<AtomicUsize>,
}

impl AuthDriftManager {
    fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicUsize::new(1)),
            auth_state: Arc::new(Mutex::new(None)),
            clear_ok: Arc::new(AtomicBool::new(true)),
            disconnects: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn set_auth_state(&self, state: Option<&str>) {
        *self.auth_state.lock() = state.map(str::to_string);
    }

    fn set_clear_ok(&self, ok: bool) {
        self.clear_ok.store(ok, Ordering::SeqCst);
    }
}

impl ConnectionManager for AuthDriftManager {
    type Connection = TestConnection;
    type Error = TestError;

    fn connect(&self) -> Result<Self::Connection, Self::Error> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        Ok(TestConnection {
            id,
            valid: Arc::new(AtomicBool::new(true)),
        })
    }

    fn is_valid(&self, _conn: &Self::Connection) -> bool {
        true
    }

    fn disconnect(&self, _conn: Self::Connection) {
        self.disconnects.fetch_add(1, Ordering::SeqCst);
    }

    fn authentication_state(&self, _conn: &Self::Connection) -> Option<String> {
        self.auth_state.lock().clone()
    }

    fn clear_authentication_state(&self, _conn: &mut Self::Connection) -> bool {
        self.clear_ok.load(Ordering::SeqCst)
    }
}

#[test]
fn db_pool_stats_reports_pending_async_waiter_depth() {
    // br-asupersync-eeexl1.5 AC3: DbPoolStats surfaces the async FIFO
    // waiter-queue depth so saturation / no-thundering-herd is observable.
    init_test("db_pool_stats_reports_pending_async_waiter_depth");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());

    // Fresh pool: nothing parked in the FIFO waiter queue.
    assert_eq!(pool.stats().pending_waiters, 0);
    let baseline = pool.stats();

    // Park three acquirers (white-box mirror of the saturated acquire path,
    // which pushes one Arc<AsyncPoolWaiter> per blocked caller).
    {
        let mut inner = pool.inner.lock();
        for _ in 0..3 {
            inner.waiters.push_back(Arc::new(AsyncPoolWaiter::new()));
        }
    }
    let saturated = pool.stats();
    assert_eq!(
        saturated.pending_waiters, 3,
        "stats().pending_waiters must reflect the live waiter-queue length"
    );
    // Waiter accounting is independent of connection inventory.
    assert_eq!(saturated.idle, baseline.idle, "idle unaffected by waiters");
    assert_eq!(
        saturated.active, baseline.active,
        "active unaffected by waiters"
    );
    assert_eq!(
        saturated.total, baseline.total,
        "total unaffected by waiters"
    );

    // Waking the FIFO head (pop_front) decrements the reported depth — the
    // field tracks the live queue, not a monotonic counter.
    {
        let mut inner = pool.inner.lock();
        inner.waiters.pop_front();
    }
    assert_eq!(pool.stats().pending_waiters, 2);
}

#[test]
fn get_for_client_auth_mismatch_does_not_leak_capacity_slot() {
    init_test("get_for_client_auth_mismatch_does_not_leak_capacity_slot");
    let pool = DbPool::new(
        AuthDriftManager::new(),
        DbPoolConfig::with_max_size(1)
            .validate_on_checkout(true)
            .validate_authentication_state(true),
    );

    // Seed the idle list with a connection authenticated for "c1" (return
    // records manager.authentication_state()).
    pool.manager.set_auth_state(Some("c1"));
    {
        let _conn = pool
            .get_for_client("c1")
            .expect("first acquire creates a connection");
    }
    assert_eq!(pool.stats().idle, 1, "connection should return to idle");
    assert_eq!(pool.stats().total, 1);

    // Auth state drifts to a different client between return and checkout.
    pool.manager.set_auth_state(Some("c2"));
    let err = pool
        .get_for_client("c1")
        .expect_err("auth-state mismatch must be rejected");
    assert!(
        matches!(err, DbPoolError::AuthenticationMismatch { .. }),
        "expected AuthenticationMismatch, got {err:?}"
    );

    // Regression: the rejected connection must free its capacity slot. With
    // the leak, total stays pinned at max_size with zero live connections,
    // so every later acquire fails with Full forever.
    assert_eq!(
        pool.stats().total,
        0,
        "auth-mismatch rejection must not leak a pool capacity slot"
    );
    pool.manager.set_auth_state(Some("c1"));
    assert!(
        pool.get_for_client("c1").is_ok(),
        "pool must be usable again after an auth-mismatch rejection"
    );
    crate::test_complete!("get_for_client_auth_mismatch_does_not_leak_capacity_slot");
}

#[test]
fn get_for_client_clear_auth_failure_does_not_leak_capacity_slot() {
    init_test("get_for_client_clear_auth_failure_does_not_leak_capacity_slot");
    let pool = DbPool::new(
        AuthDriftManager::new(),
        DbPoolConfig::with_max_size(1)
            .validate_on_checkout(true)
            .validate_authentication_state(true),
    );

    // Seed the idle list with a connection that has no recorded auth client
    // (authenticated_for = None).
    pool.manager.set_auth_state(None);
    {
        let _conn = pool
            .get_for_client("c1")
            .expect("first acquire creates a connection");
    }
    assert_eq!(pool.stats().total, 1);

    // On checkout the connection now reports an unexpected client and the
    // manager cannot scrub it, driving the clear-auth-failure discard arm.
    // (The auth state is read at validation time; the idle conn's recorded
    // authenticated_for is None, so the (Some, None) clear arm fires.)
    pool.manager.set_auth_state(Some("intruder"));
    pool.manager.set_clear_ok(false);

    // With the slot leaked, the retry inside get_for_client observes a full
    // pool (total == max_size) and returns Full forever. With the slot
    // freed, the retry takes the create path (which does not re-validate
    // auth) and succeeds.
    let result = pool.get_for_client("c1");
    assert!(
        result.is_ok(),
        "clear-auth-failure discard must free the slot so the pool stays usable, got {:?}",
        result.err()
    );
    crate::test_complete!("get_for_client_clear_auth_failure_does_not_leak_capacity_slot");
}

#[test]
fn explicit_return_to_pool_and_discard_release_client_quota_slot() {
    init_test("explicit_return_to_pool_and_discard_release_client_quota_slot");
    let pool = DbPool::new(
        TestManager::new(),
        DbPoolConfig::with_max_size(4)
            .max_connections_per_client(Some(1))
            .enforce_client_quotas(true),
    );

    // Acquire under client "c1" and explicitly return it. The per-client
    // quota slot must be released. The prior code took the connection out
    // of the guard and called `return_connection` directly, so the guard's
    // Drop (which owns the quota decrement) saw `None` and the slot leaked —
    // the second acquire then failed with ClientQuotaExceeded forever.
    {
        let conn = pool.get_for_client("c1").expect("first acquire");
        conn.return_to_pool();
    }
    pool.get_for_client("c1")
        .expect("return_to_pool must free the client quota slot")
        .return_to_pool();

    // Same for discard(): the sync path previously called
    // `discard_connection` with no client id, so the per-client slot leaked.
    {
        let conn = pool.get_for_client("c1").expect("acquire before discard");
        conn.discard();
    }
    pool.get_for_client("c1")
        .expect("discard must free the client quota slot")
        .return_to_pool();

    crate::test_complete!("explicit_return_to_pool_and_discard_release_client_quota_slot");
}

struct AsyncTestManager {
    next_id: AtomicUsize,
    valid: Arc<AtomicBool>,
    creates: AtomicUsize,
    disconnects: AtomicUsize,
    fail_connect: AtomicBool,
}

impl AsyncTestManager {
    fn new() -> Self {
        Self {
            next_id: AtomicUsize::new(1),
            valid: Arc::new(AtomicBool::new(true)),
            creates: AtomicUsize::new(0),
            disconnects: AtomicUsize::new(0),
            fail_connect: AtomicBool::new(false),
        }
    }

    fn always_failing() -> Self {
        let manager = Self::new();
        manager.fail_connect.store(true, Ordering::SeqCst);
        manager
    }
}

impl AsyncConnectionManager for AsyncTestManager {
    type Connection = TestConnection;
    type Error = TestError;

    async fn connect(&self, _cx: &Cx) -> Outcome<Self::Connection, Self::Error> {
        if self.fail_connect.load(Ordering::SeqCst) {
            return Outcome::Err(TestError("connection refused".to_string()));
        }

        self.creates.fetch_add(1, Ordering::SeqCst);
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        Outcome::Ok(TestConnection {
            id,
            valid: self.valid.clone(),
        })
    }

    async fn is_valid(&self, _cx: &Cx, conn: &mut Self::Connection) -> bool {
        conn.valid.load(Ordering::SeqCst)
    }

    fn disconnect(&self, _conn: Self::Connection) {
        self.disconnects.fetch_add(1, Ordering::SeqCst);
    }
}

/// Records lock availability before re-entering public pool methods. The
/// old wake-under-lock implementation fails assertions instead of hanging.
struct PoolWakeProbe<M: AsyncConnectionManager> {
    pool: std::sync::Weak<AsyncDbPool<M>>,
    wakes: AtomicUsize,
    saw_locked_pool: AtomicBool,
    observations: Mutex<Vec<(DbPoolStats, usize, bool)>>,
    panic_on_wake: bool,
}

impl<M: AsyncConnectionManager> PoolWakeProbe<M> {
    fn new(pool: &Arc<AsyncDbPool<M>>, panic_on_wake: bool) -> Arc<Self> {
        Arc::new(Self {
            pool: Arc::downgrade(pool),
            wakes: AtomicUsize::new(0),
            saw_locked_pool: AtomicBool::new(false),
            observations: Mutex::new(Vec::new()),
            panic_on_wake,
        })
    }

    fn assert_woken_unlocked(&self) {
        assert_eq!(self.wakes.load(Ordering::SeqCst), 1);
        assert!(
            !self.saw_locked_pool.load(Ordering::SeqCst),
            "pool notification ran while the pool mutex was held"
        );
        assert_eq!(self.observations.lock().len(), 1);
    }
}

impl<M: AsyncConnectionManager> std::task::Wake for PoolWakeProbe<M> {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        if let Some(pool) = self.pool.upgrade() {
            if let Some(inner) = pool.inner.try_lock() {
                let clients = inner.client_connections.values().sum();
                drop(inner);
                // These public methods acquire the same mutex again.
                let stats = pool.stats();
                let closed = pool.is_closed();
                self.observations.lock().push((stats, clients, closed));
            } else {
                self.saw_locked_pool.store(true, Ordering::SeqCst);
            }
        }
        assert!(!self.panic_on_wake, "pool notification panic sentinel");
    }
}

/// Register directly so these boundary tests have no timer-driven wakes.
/// Public acquire/return operations still perform the actual handoff.
fn queued_pool_waiter<M: AsyncConnectionManager>(pool: &AsyncDbPool<M>) -> Arc<AsyncPoolWaiter> {
    let waiter = Arc::new(AsyncPoolWaiter::new());
    pool.inner.lock().waiters.push_back(Arc::clone(&waiter));
    waiter
}

fn has_pool_lifecycle_entry(
    entries: &[LogEntry],
    operation: &str,
    outcome: &str,
    client_scope: &str,
) -> bool {
    entries.iter().any(|entry| {
        entry.message() == "database.pool.lifecycle"
            && entry.get_field("component") == Some("database")
            && entry.get_field("resource") == Some("pool")
            && entry.get_field("pool_kind") == Some("async")
            && entry.get_field("operation") == Some(operation)
            && entry.get_field("outcome") == Some(outcome)
            && entry.get_field("client_scope") == Some(client_scope)
    })
}

struct ControlledAsyncPoolManager {
    connect_outcome: Outcome<(), &'static str>,
    pause_connect: AtomicBool,
    pause_validation: AtomicBool,
    connect_calls: AtomicUsize,
    validation_calls: AtomicUsize,
    disconnects: AtomicUsize,
}

impl ControlledAsyncPoolManager {
    fn new(connect_outcome: Outcome<(), &'static str>) -> Self {
        Self {
            connect_outcome,
            pause_connect: AtomicBool::new(false),
            pause_validation: AtomicBool::new(false),
            connect_calls: AtomicUsize::new(0),
            validation_calls: AtomicUsize::new(0),
            disconnects: AtomicUsize::new(0),
        }
    }
}

impl AsyncConnectionManager for ControlledAsyncPoolManager {
    type Connection = TestConnection;
    type Error = TestError;

    async fn connect(&self, _cx: &Cx) -> Outcome<Self::Connection, Self::Error> {
        let id = self.connect_calls.fetch_add(1, Ordering::SeqCst) + 1;
        std::future::poll_fn(|_| {
            if self.pause_connect.load(Ordering::SeqCst) {
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(())
            }
        })
        .await;
        self.connect_outcome
            .clone()
            .map(|()| TestConnection {
                id,
                valid: Arc::new(AtomicBool::new(true)),
            })
            .map_err(|message| TestError(message.to_string()))
    }

    async fn is_valid(&self, _cx: &Cx, conn: &mut Self::Connection) -> bool {
        self.validation_calls.fetch_add(1, Ordering::SeqCst);
        std::future::poll_fn(|_| {
            if self.pause_validation.load(Ordering::SeqCst) {
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(conn.valid.load(Ordering::SeqCst))
            }
        })
        .await
    }

    fn disconnect(&self, _conn: Self::Connection) {
        self.disconnects.fetch_add(1, Ordering::SeqCst);
    }
}

fn attributed_pool_cancel_reason() -> crate::types::CancelReason {
    use crate::types::{CancelKind, CancelReason, RegionId, TaskId};

    CancelReason::with_origin(
        CancelKind::ParentCancelled,
        RegionId::new_for_test(17, 2),
        Time::from_nanos(123_456),
    )
    .with_task(TaskId::new_for_test(23, 3))
    .with_message("pool caller stopped")
    .with_cause(CancelReason::shutdown().with_message("service shutdown"))
}

mod acquisition_deadline_tests {
    use super::*;
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{CancelKind, RegionId, TaskId};
    use std::future::Future;
    use std::task::{Context, Poll, Wake, Waker};

    #[derive(Clone, Copy, Debug)]
    enum Entry {
        Anonymous,
        Client,
        Retry,
    }

    const ENTRIES: [Entry; 3] = [Entry::Anonymous, Entry::Client, Entry::Retry];

    fn virtual_owner(budget: Budget) -> (Cx, Arc<VirtualClock>, TimerDriverHandle) {
        let clock = Arc::new(VirtualClock::new());
        let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let cx = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 0),
            budget,
            None,
            None,
            None,
            Some(driver.clone()),
            None,
        );
        (cx, clock, driver)
    }

    async fn acquire<'a, M: AsyncConnectionManager>(
        pool: &'a AsyncDbPool<M>,
        cx: &Cx,
        entry: Entry,
        deadline: Time,
    ) -> Outcome<AsyncPooledConnection<'a, M>, DbPoolError<M::Error>> {
        match entry {
            Entry::Anonymous => pool.get_with_deadline_outcome(cx, deadline).await,
            Entry::Client => {
                pool.get_for_client_with_deadline_outcome(cx, "client", deadline)
                    .await
            }
            Entry::Retry => {
                pool.get_with_retry_and_deadline_outcome(cx, &RetryPolicy::immediate(3), deadline)
                    .await
            }
        }
    }

    fn assert_retired<M: AsyncConnectionManager>(pool: &AsyncDbPool<M>, cx: &Cx) {
        let stats = pool.stats();
        assert_eq!(
            (stats.total, stats.active, stats.idle, stats.pending_waiters),
            (0, 0, 0, 0)
        );
        assert!(pool.inner.lock().client_connections.is_empty());
        assert!(cx.inner.read().cancel_waker_registrations.is_empty());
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

    struct ReadyBoundaryManager {
        inner: ControlledAsyncPoolManager,
        clock: Arc<VirtualClock>,
        cancellation: Option<CancelReason>,
    }

    impl AsyncConnectionManager for ReadyBoundaryManager {
        type Connection = TestConnection;
        type Error = TestError;

        async fn connect(&self, cx: &Cx) -> Outcome<Self::Connection, Self::Error> {
            let connection = self.inner.connect(cx).await;
            if let Some(reason) = &self.cancellation {
                cx.cancel_with_reason(reason.clone());
            } else {
                self.clock.advance_to(Time::from_millis(101));
            }
            connection
        }

        async fn is_valid(&self, cx: &Cx, connection: &mut Self::Connection) -> bool {
            self.inner.is_valid(cx, connection).await
        }

        fn disconnect(&self, connection: Self::Connection) {
            self.inner.disconnect(connection);
        }
    }

    #[test]
    fn ready_manager_crossing_deadline_or_cancellation_discards_before_handoff() {
        for entry in ENTRIES {
            for cancel in [false, true] {
                let (cx, clock, driver) = virtual_owner(Budget::INFINITE);
                let reason = attributed_pool_cancel_reason();
                let pool = AsyncDbPool::new(
                    ReadyBoundaryManager {
                        inner: ControlledAsyncPoolManager::new(Outcome::Ok(())),
                        clock,
                        cancellation: cancel.then(|| reason.clone()),
                    },
                    DbPoolConfig::with_max_size(1),
                );
                let mut acquisition = Box::pin(acquire(&pool, &cx, entry, Time::from_millis(100)));
                let mut task = Context::from_waker(Waker::noop());
                match (acquisition.as_mut().poll(&mut task), cancel) {
                    (Poll::Ready(Outcome::Cancelled(actual)), true) => {
                        assert_eq!(actual, reason);
                    }
                    (Poll::Ready(Outcome::Err(DbPoolError::AcquireTimeout)), false) => {}
                    (actual, _) => panic!("{entry:?} handed off a late connection: {actual:?}"),
                }
                assert_eq!(pool.manager.inner.connect_calls.load(Ordering::SeqCst), 1);
                assert_eq!(pool.manager.inner.disconnects.load(Ordering::SeqCst), 1);
                assert_eq!(pool.stats().total_discards, 1);
                assert_eq!(pool.stats().total_timeouts, u64::from(!cancel));
                assert_retired(&pool, &cx);
                assert!(driver.is_empty());
                // Even a retained completed future owns no connection.
            }
        }
    }

    #[test]
    fn expired_deadline_never_starts_work_and_preserves_legacy_zero_wait() {
        for entry in ENTRIES {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(Outcome::Ok(())),
                DbPoolConfig::with_max_size(1).connection_timeout(Duration::ZERO),
            );
            let (cx, _, driver) = virtual_owner(Budget::INFINITE);
            assert!(matches!(
                block_on(acquire(&pool, &cx, entry, Time::ZERO)),
                Outcome::Err(DbPoolError::AcquireTimeout)
            ));
            assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 0);
            assert_eq!(pool.stats().total_timeouts, 1);
            assert_retired(&pool, &cx);
            assert!(driver.is_empty());

            // A zero legacy wait budget still permits immediate creation.
            block_on(pool.get(&cx))
                .expect("legacy zero-wait checkout")
                .discard();
            assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 1);
            assert_retired(&pool, &cx);
        }
    }

    #[test]
    fn parked_connect_uses_the_owner_clock_and_cleans_up_before_returning() {
        for entry in ENTRIES {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(Outcome::Ok(())),
                DbPoolConfig::with_max_size(1),
            );
            pool.manager.pause_connect.store(true, Ordering::SeqCst);
            let (cx, clock, driver) = virtual_owner(Budget::INFINITE);
            let (ambient, ambient_clock, ambient_driver) = virtual_owner(Budget::INFINITE);
            ambient_clock.advance_to(Time::from_secs(100));
            ambient.cancel_fast(CancelKind::User);
            let _current = Cx::set_current(Some(ambient));
            let counter = Arc::new(CountWake::default());
            let waker = Waker::from(Arc::clone(&counter));
            let mut task = Context::from_waker(&waker);
            let mut acquisition = Box::pin(acquire(&pool, &cx, entry, Time::from_millis(100)));

            assert!(acquisition.as_mut().poll(&mut task).is_pending());
            assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 1);
            assert_eq!(pool.stats().active, 1);
            assert_eq!(driver.next_deadline(), Some(Time::from_millis(100)));
            assert!(ambient_driver.is_empty());
            clock.advance_to(Time::from_millis(100));
            assert_eq!(driver.process_timers(), 1);
            assert!(counter.0.load(Ordering::SeqCst) > 0);
            assert!(matches!(
                acquisition.as_mut().poll(&mut task),
                Poll::Ready(Outcome::Err(DbPoolError::AcquireTimeout))
            ));
            assert_eq!(pool.stats().total_timeouts, 1);
            assert_retired(&pool, &cx);
            assert!(driver.is_empty());
            assert!(ambient_driver.is_empty());
            // The completed future remains alive through these assertions.
        }
    }

    #[test]
    fn fifo_validation_replacement_and_connect_share_the_original_deadline() {
        for entry in ENTRIES {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(Outcome::Ok(())),
                DbPoolConfig::with_max_size(1),
            );
            let (cx, clock, driver) = virtual_owner(Budget::INFINITE);
            let holder = block_on(pool.get(&cx)).expect("occupy the only slot");
            let (ambient, ambient_clock, ambient_driver) = virtual_owner(Budget::INFINITE);
            ambient_clock.advance_to(Time::from_secs(100));
            let _current = Cx::set_current(Some(ambient));
            let mut task = Context::from_waker(Waker::noop());
            let mut acquisition = Box::pin(acquire(&pool, &cx, entry, Time::from_millis(100)));
            assert!(acquisition.as_mut().poll(&mut task).is_pending());
            assert_eq!(pool.stats().pending_waiters, 1);
            assert!(ambient_driver.is_empty(), "FIFO timers belong to the owner");

            clock.advance_to(Time::from_millis(40));
            holder.valid.store(false, Ordering::SeqCst);
            holder.return_to_pool();
            pool.manager.pause_connect.store(true, Ordering::SeqCst);
            assert!(acquisition.as_mut().poll(&mut task).is_pending());
            assert_eq!(pool.manager.validation_calls.load(Ordering::SeqCst), 1);
            assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 2);
            assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 1);
            assert_eq!(pool.stats().pending_waiters, 0);
            assert_eq!(driver.next_deadline(), Some(Time::from_millis(100)));

            clock.advance_to(Time::from_millis(100));
            assert_eq!(driver.process_timers(), 1);
            assert!(matches!(
                acquisition.as_mut().poll(&mut task),
                Poll::Ready(Outcome::Err(DbPoolError::AcquireTimeout))
            ));
            assert_retired(&pool, &cx);
            assert_eq!(pool.stats().total_timeouts, 1);
            assert!(driver.is_empty());
            assert!(ambient_driver.is_empty());
        }
    }

    #[test]
    fn owner_budget_cancels_without_becoming_an_acquisition_timeout() {
        let pool = AsyncDbPool::new(
            ControlledAsyncPoolManager::new(Outcome::Ok(())),
            DbPoolConfig::with_max_size(1),
        );
        pool.manager.pause_connect.store(true, Ordering::SeqCst);
        let (cx, clock, driver) = virtual_owner(Budget::new().with_deadline(Time::from_millis(10)));
        let mut task = Context::from_waker(Waker::noop());
        let mut acquisition = Box::pin(acquire(&pool, &cx, Entry::Client, Time::from_millis(100)));
        assert!(acquisition.as_mut().poll(&mut task).is_pending());
        clock.advance_to(Time::from_millis(10));
        assert_eq!(driver.process_timers(), 1);
        match acquisition.as_mut().poll(&mut task) {
            Poll::Ready(Outcome::Cancelled(reason)) => {
                assert_eq!(reason.kind, CancelKind::Deadline);
                assert_eq!(Some(reason), cx.cancel_reason());
            }
            other => panic!("owner budget must preserve cancellation: {other:?}"),
        }
        assert_eq!(pool.stats().total_timeouts, 0);
        assert_retired(&pool, &cx);
        assert!(driver.is_empty());
    }

    #[test]
    fn masked_owner_deadline_rearms_once_and_explicit_deadline_still_expires() {
        for already_expired in [false, true] {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(Outcome::Ok(())),
                DbPoolConfig::with_max_size(1),
            );
            pool.manager.pause_connect.store(true, Ordering::SeqCst);
            let (cx, clock, driver) =
                virtual_owner(Budget::new().with_deadline(Time::from_millis(10)));
            if already_expired {
                clock.advance_to(Time::from_millis(20));
            }
            let counter = Arc::new(CountWake::default());
            let waker = Waker::from(Arc::clone(&counter));
            let mut task = Context::from_waker(&waker);
            let mut acquisition =
                Box::pin(acquire(&pool, &cx, Entry::Client, Time::from_millis(100)));
            cx.masked(|| {
                assert!(acquisition.as_mut().poll(&mut task).is_pending());
                if !already_expired {
                    clock.advance_to(Time::from_millis(10));
                    assert_eq!(driver.process_timers(), 1);
                    assert!(acquisition.as_mut().poll(&mut task).is_pending());
                }
                let wakes = counter.0.load(Ordering::SeqCst);
                for _ in 0..3 {
                    assert!(acquisition.as_mut().poll(&mut task).is_pending());
                    assert_eq!(driver.next_deadline(), Some(Time::from_millis(100)));
                    assert_eq!(driver.pending_count(), 1);
                    assert_eq!(driver.process_timers(), 0);
                    assert_eq!(counter.0.load(Ordering::SeqCst), wakes);
                }
                clock.advance_to(Time::from_millis(100));
                assert_eq!(driver.process_timers(), 1);
                assert!(matches!(
                    acquisition.as_mut().poll(&mut task),
                    Poll::Ready(Outcome::Err(DbPoolError::AcquireTimeout))
                ));
            });
            assert_eq!(pool.stats().total_timeouts, 1);
            assert_retired(&pool, &cx);
            assert!(driver.is_empty());
        }
    }

    #[test]
    fn masked_cancellation_keeps_the_owner_subscription_through_unmask() {
        for (entry, backoff) in [
            (Entry::Anonymous, false),
            (Entry::Client, false),
            (Entry::Retry, false),
            (Entry::Retry, true),
        ] {
            let terminal = if backoff {
                Outcome::Err("retry while masked")
            } else {
                Outcome::Ok(())
            };
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(terminal),
                DbPoolConfig::with_max_size(1),
            );
            pool.manager.pause_connect.store(!backoff, Ordering::SeqCst);
            let (cx, _, driver) = virtual_owner(Budget::INFINITE);
            let (ambient, ambient_clock, ambient_driver) = virtual_owner(Budget::INFINITE);
            ambient_clock.advance_to(Time::from_secs(100));
            let _current = Cx::set_current(Some(ambient));
            let counter = Arc::new(CountWake::default());
            let waker = Waker::from(Arc::clone(&counter));
            let mut task = Context::from_waker(&waker);
            let policy = RetryPolicy::fixed_delay(Duration::from_secs(1), 3);
            let mut acquisition = Box::pin(async {
                if matches!(entry, Entry::Retry) {
                    pool.get_with_retry_and_deadline_outcome(&cx, &policy, Time::from_millis(100))
                        .await
                } else {
                    acquire(&pool, &cx, entry, Time::from_millis(100)).await
                }
            });
            let reason = attributed_pool_cancel_reason();

            let masked_wakes = cx.masked(|| {
                assert!(acquisition.as_mut().poll(&mut task).is_pending());
                if backoff {
                    // Advance past the between-attempt yield into the
                    // backoff timer, without advancing either clock.
                    assert!(acquisition.as_mut().poll(&mut task).is_pending());
                }
                cx.cancel_with_reason(reason.clone());
                assert!(acquisition.as_mut().poll(&mut task).is_pending());
                assert_eq!(cx.inner.read().cancel_waker_registrations.len(), 1);
                let wakes = counter.0.load(Ordering::SeqCst);
                for _ in 0..3 {
                    assert!(acquisition.as_mut().poll(&mut task).is_pending());
                    assert_eq!(counter.0.load(Ordering::SeqCst), wakes);
                }
                wakes
            });

            assert!(counter.0.load(Ordering::SeqCst) > masked_wakes);
            assert_eq!(cx.now(), Time::ZERO, "unmask must not need timer expiry");
            assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 1);
            match acquisition.as_mut().poll(&mut task) {
                Poll::Ready(Outcome::Cancelled(actual)) => assert_eq!(actual, reason),
                other => panic!("unmask must wake parked {entry:?}: {other:?}"),
            }
            assert_eq!(pool.stats().total_timeouts, 0);
            assert_retired(&pool, &cx);
            assert!(driver.is_empty());
            assert!(ambient_driver.is_empty());
        }
    }

    #[test]
    fn deadline_acquisition_preserves_manager_terminals_and_retry_policy() {
        for terminal in [
            Outcome::Err("connect refused"),
            Outcome::Cancelled(attributed_pool_cancel_reason()),
            Outcome::Panicked(crate::types::PanicPayload::new("bounded connect panic")),
        ] {
            for entry in ENTRIES {
                let pool = AsyncDbPool::new(
                    ControlledAsyncPoolManager::new(terminal.clone()),
                    DbPoolConfig::with_max_size(1),
                );
                let (cx, _, driver) = virtual_owner(Budget::INFINITE);
                let actual = block_on(acquire(&pool, &cx, entry, Time::from_millis(100)));
                match (actual, &terminal) {
                    (Outcome::Err(DbPoolError::Connect(actual)), Outcome::Err(expected)) => {
                        assert_eq!(actual.0, *expected);
                    }
                    (Outcome::Cancelled(actual), Outcome::Cancelled(expected)) => {
                        assert_eq!(&actual, expected);
                    }
                    (Outcome::Panicked(actual), Outcome::Panicked(expected)) => {
                        assert_eq!(&actual, expected);
                    }
                    (actual, expected) => {
                        panic!("{entry:?}: {actual:?}, expected {expected:?}");
                    }
                }
                let attempts =
                    if matches!(entry, Entry::Retry) && matches!(terminal, Outcome::Err(_)) {
                        3
                    } else {
                        1
                    };
                assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), attempts);
                assert_eq!(pool.stats().total_timeouts, 0);
                assert_retired(&pool, &cx);
                assert!(driver.is_empty());
            }
        }
    }

    #[test]
    fn retries_and_backoff_do_not_renew_the_deadline() {
        let pool = AsyncDbPool::new(
            ControlledAsyncPoolManager::new(Outcome::Err("retry me")),
            DbPoolConfig::with_max_size(1),
        );
        let (cx, clock, driver) = virtual_owner(Budget::INFINITE);
        let policy = RetryPolicy::fixed_delay(Duration::from_millis(30), 10);
        let mut acquisition =
            Box::pin(pool.get_with_retry_and_deadline_outcome(&cx, &policy, Time::from_millis(50)));
        let mut task = Context::from_waker(Waker::noop());
        // The first pending poll yields between attempts; the next arms
        // backoff without another connect.
        assert!(acquisition.as_mut().poll(&mut task).is_pending());
        assert!(acquisition.as_mut().poll(&mut task).is_pending());
        assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 1);
        clock.advance_to(Time::from_millis(30));
        assert_eq!(driver.process_timers(), 1);
        assert!(acquisition.as_mut().poll(&mut task).is_pending());
        assert!(acquisition.as_mut().poll(&mut task).is_pending());
        assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 2);

        clock.advance_to(Time::from_millis(50));
        let _ = driver.process_timers();
        assert!(matches!(
            acquisition.as_mut().poll(&mut task),
            Poll::Ready(Outcome::Err(DbPoolError::AcquireTimeout))
        ));
        assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 2);
        assert_eq!(pool.stats().total_timeouts, 1);
        assert_retired(&pool, &cx);
        assert!(driver.is_empty());
    }
}

/// Counts the release-time hooks; its reset can fail or never finish.
struct ResettingAsyncManager {
    keep_on_check: bool,
    reset_succeeds: bool,
    reset_parks: bool,
    release_checks: AtomicUsize,
    resets: AtomicUsize,
    disconnects: AtomicUsize,
}

impl ResettingAsyncManager {
    fn new(keep_on_check: bool, reset_succeeds: bool, reset_parks: bool) -> Self {
        Self {
            keep_on_check,
            reset_succeeds,
            reset_parks,
            release_checks: AtomicUsize::new(0),
            resets: AtomicUsize::new(0),
            disconnects: AtomicUsize::new(0),
        }
    }
}

impl AsyncConnectionManager for ResettingAsyncManager {
    type Connection = TestConnection;
    type Error = TestError;

    async fn connect(&self, _cx: &Cx) -> Outcome<Self::Connection, Self::Error> {
        Outcome::Ok(TestConnection {
            id: 1,
            valid: Arc::new(AtomicBool::new(true)),
        })
    }

    async fn is_valid(&self, _cx: &Cx, _conn: &mut Self::Connection) -> bool {
        true
    }

    fn release_check(&self, _conn: &mut Self::Connection) -> bool {
        self.release_checks.fetch_add(1, Ordering::SeqCst);
        self.keep_on_check
    }

    fn reset_on_return(
        &self,
        _cx: &Cx,
        _conn: &mut Self::Connection,
    ) -> impl std::future::Future<Output = bool> + Send {
        self.resets.fetch_add(1, Ordering::SeqCst);
        let (parks, succeeds) = (self.reset_parks, self.reset_succeeds);
        std::future::poll_fn(move |_| {
            if parks {
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(succeeds)
            }
        })
    }

    fn disconnect(&self, _conn: Self::Connection) {
        self.disconnects.fetch_add(1, Ordering::SeqCst);
    }
}

/// br-asupersync-qml5yb MEDIUM 4: reset_and_return awaits the manager's
/// reset before the connection is idle. A refused release check, a
/// failed reset and a cancelled reset discard it instead, and the
/// release check runs once. Dropping the guard still defers the reset.
#[test]
fn reset_and_return_resets_before_the_connection_goes_idle() {
    init_test("reset_and_return_resets_before_the_connection_goes_idle");
    let cx = Cx::for_testing();
    for (keep_on_check, reset_succeeds) in [(true, true), (true, false), (false, true)] {
        let pool = AsyncDbPool::new(
            ResettingAsyncManager::new(keep_on_check, reset_succeeds, false),
            DbPoolConfig::with_max_size(1),
        );
        let conn = block_on(pool.get(&cx)).expect("checkout");
        block_on(conn.reset_and_return(&cx));
        let pooled = keep_on_check && reset_succeeds;
        let case = format!("check={keep_on_check} reset={reset_succeeds}");
        let manager = &pool.manager;
        assert_eq!(manager.release_checks.load(Ordering::SeqCst), 1, "{case}");
        assert_eq!(
            manager.resets.load(Ordering::SeqCst),
            usize::from(keep_on_check),
            "{case}: only a connection the check keeps is reset"
        );
        assert_eq!(pool.stats().idle, usize::from(pooled), "{case}");
        assert_eq!(pool.stats().total, usize::from(pooled), "{case}");
        assert_eq!(
            manager.disconnects.load(Ordering::SeqCst),
            usize::from(!pooled),
            "{case}"
        );
        assert_eq!(
            pool.stats().total_discards,
            u64::from(!pooled),
            "{case}: a discarded connection is counted"
        );
    }

    // Dropping the guard keeps the deferred behavior: no reset runs.
    let pool = AsyncDbPool::new(
        ResettingAsyncManager::new(true, true, false),
        DbPoolConfig::with_max_size(1),
    );
    drop(block_on(pool.get(&cx)).expect("checkout"));
    assert_eq!(pool.manager.resets.load(Ordering::SeqCst), 0);
    assert_eq!(pool.manager.release_checks.load(Ordering::SeqCst), 1);
    assert_eq!(pool.stats().idle, 1);
    crate::test_complete!("reset_and_return_resets_before_the_connection_goes_idle");
}

/// A reset dropped before it completes leaves the session state
/// unknown: the connection is discarded, never pooled.
#[test]
fn a_cancelled_reset_and_return_discards_the_connection() {
    use std::future::Future;
    init_test("a_cancelled_reset_and_return_discards_the_connection");
    let cx = Cx::for_testing();
    let pool = AsyncDbPool::new(
        ResettingAsyncManager::new(true, true, true),
        DbPoolConfig::with_max_size(1),
    );
    let conn = block_on(pool.get(&cx)).expect("checkout");
    {
        let mut returning = std::pin::pin!(conn.reset_and_return(&cx));
        let mut task_cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(returning.as_mut().poll(&mut task_cx).is_pending());
        assert_eq!(
            pool.manager.resets.load(Ordering::SeqCst),
            1,
            "reset in flight"
        );
        assert_eq!(pool.stats().active, 1, "still borrowed while it resets");
    }
    assert_eq!(pool.stats().idle, 0, "a cancelled reset never pools it");
    assert_eq!(pool.stats().total, 0);
    assert_eq!(pool.stats().total_discards, 1, "and counts it discarded");
    assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 1);
    assert_eq!(pool.manager.release_checks.load(Ordering::SeqCst), 1);
    crate::test_complete!("a_cancelled_reset_and_return_discards_the_connection");
}

mod async_shutdown_tests {
    use super::*;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    fn assert_drained(stats: DbPoolStats) {
        assert_eq!(
            (stats.total, stats.active, stats.idle, stats.pending_waiters),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn shutdown_waits_for_borrowers_and_parked_acquisition_cleanup() {
        for client in [false, true] {
            let pool = Arc::new(AsyncDbPool::new(
                AsyncTestManager::new(),
                DbPoolConfig::with_max_size(1).max_connections_per_client(Some(1)),
            ));
            let cx = Cx::for_testing();
            let connection = block_on(pool.get(&cx)).expect("initial checkout");
            let mut acquisition = Box::pin(async {
                if client {
                    pool.get_for_client_outcome(&cx, "waiting").await
                } else {
                    pool.get_outcome(&cx).await
                }
            });
            let mut task = Context::from_waker(Waker::noop());
            assert!(acquisition.as_mut().poll(&mut task).is_pending());
            assert_eq!(pool.stats().pending_waiters, 1);

            let observer = Cx::for_testing();
            let wake = PoolWakeProbe::new(&pool, false);
            let waker = Waker::from(Arc::clone(&wake));
            let mut observer_task = Context::from_waker(&waker);
            let mut shutdown = Box::pin(pool.close_and_wait(&observer));
            assert!(shutdown.as_mut().poll(&mut observer_task).is_pending());
            assert!(pool.is_closed());
            assert!(matches!(block_on(pool.get(&cx)), Err(DbPoolError::Closed)));
            connection.return_to_pool();
            // Inventory is empty, but the previously parked caller still
            // owns its acquisition state until it observes closure or drops.
            assert_eq!(pool.stats().total, 0);
            assert!(shutdown.as_mut().poll(&mut observer_task).is_pending());
            assert_eq!(wake.wakes.load(Ordering::SeqCst), 0);
            drop(acquisition);
            wake.assert_woken_unlocked();
            match shutdown.as_mut().poll(&mut observer_task) {
                Poll::Ready(Outcome::Ok(stats)) => assert_drained(stats),
                other => panic!("retired pool must complete: {other:?}"),
            }
            assert!(pool.inner.lock().client_connections.is_empty());
            assert!(observer.inner.read().cancel_waker_registrations.is_empty());
            assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn shutdown_waits_for_pending_connect_validation_and_reset_owners() {
        for validating in [false, true] {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(Outcome::Ok(())),
                DbPoolConfig::with_max_size(1).max_connections_per_client(Some(1)),
            );
            let cx = Cx::for_testing();
            if validating {
                block_on(pool.get(&cx)).expect("seed idle").return_to_pool();
                pool.manager.pause_validation.store(true, Ordering::SeqCst);
            } else {
                pool.manager.pause_connect.store(true, Ordering::SeqCst);
            }
            let mut acquisition = Box::pin(pool.get_for_client_outcome(&cx, "client"));
            let mut task = Context::from_waker(Waker::noop());
            assert!(acquisition.as_mut().poll(&mut task).is_pending());
            let observer = Cx::for_testing();
            let mut shutdown = Box::pin(pool.close_and_wait(&observer));
            assert!(shutdown.as_mut().poll(&mut task).is_pending());
            drop(acquisition);
            match shutdown.as_mut().poll(&mut task) {
                Poll::Ready(Outcome::Ok(stats)) => assert_drained(stats),
                other => panic!("dropped manager future must retire: {other:?}"),
            }
            assert!(pool.inner.lock().client_connections.is_empty());
            assert_eq!(
                pool.manager.disconnects.load(Ordering::SeqCst),
                usize::from(validating)
            );
        }

        let pool = AsyncDbPool::new(
            ResettingAsyncManager::new(true, true, true),
            DbPoolConfig::with_max_size(1),
        );
        let cx = Cx::for_testing();
        let connection = block_on(pool.get(&cx)).expect("checkout to reset");
        let mut reset = Box::pin(connection.reset_and_return(&cx));
        let mut task = Context::from_waker(Waker::noop());
        assert!(reset.as_mut().poll(&mut task).is_pending());
        let observer = Cx::for_testing();
        let mut shutdown = Box::pin(pool.close_and_wait(&observer));
        assert!(shutdown.as_mut().poll(&mut task).is_pending());
        drop(reset);
        match shutdown.as_mut().poll(&mut task) {
            Poll::Ready(Outcome::Ok(stats)) => assert_drained(stats),
            other => panic!("dropped reset must retire: {other:?}"),
        }
        assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 1);
        assert_eq!(pool.manager.release_checks.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn shutdown_waits_for_acquisition_retry_backoff_with_no_reserved_connection() {
        for owner_clock in [false, true] {
            let pool = AsyncDbPool::with_manager(AsyncTestManager::always_failing());
            let owner = Cx::for_testing();
            let observer = Cx::for_testing();
            let policy = RetryPolicy::fixed_delay(Duration::from_secs(1), 3);
            let mut acquisition = Box::pin(async {
                if owner_clock {
                    pool.get_with_retry_and_deadline_outcome(
                        &owner,
                        &policy,
                        owner.now() + Duration::from_secs(30),
                    )
                    .await
                } else {
                    pool.get_with_retry_outcome(&owner, &policy).await
                }
            });
            let mut task = Context::from_waker(Waker::noop());
            assert!(acquisition.as_mut().poll(&mut task).is_pending());
            assert_eq!(pool.stats().total, 0, "failed attempt refunded its slot");
            let mut shutdown = Box::pin(pool.close_and_wait(&observer));
            assert!(shutdown.as_mut().poll(&mut task).is_pending());
            drop(acquisition);
            match shutdown.as_mut().poll(&mut task) {
                Poll::Ready(Outcome::Ok(stats)) => assert_drained(stats),
                other => panic!("retry future retirement must complete shutdown: {other:?}"),
            }
        }
    }

    #[test]
    fn cancelled_or_dropped_observers_leave_shutdown_resumable() {
        for cancel in [false, true] {
            let pool = AsyncDbPool::with_manager(AsyncTestManager::new());
            let owner = Cx::for_testing();
            let connection = block_on(pool.get(&owner)).expect("held checkout");
            let observer = Cx::for_testing();
            let mut shutdown = Box::pin(pool.close_and_wait(&observer));
            let mut task = Context::from_waker(Waker::noop());
            assert!(shutdown.as_mut().poll(&mut task).is_pending());
            if cancel {
                let reason = attributed_pool_cancel_reason();
                observer.cancel_with_reason(reason.clone());
                match shutdown.as_mut().poll(&mut task) {
                    Poll::Ready(Outcome::Cancelled(actual)) => assert_eq!(actual, reason),
                    other => panic!("observer cancellation must be retained: {other:?}"),
                }
            }
            drop(shutdown);
            assert!(observer.inner.read().cancel_waker_registrations.is_empty());
            assert!(pool.is_closed());
            assert_eq!(connection.id, 1);
            assert!(
                owner.checkpoint().is_ok(),
                "observation cannot cancel a borrower"
            );
            assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 0);
            drop(connection);
            let resumed = Cx::for_testing();
            match block_on(pool.close_and_wait(&resumed)) {
                Outcome::Ok(stats) => assert_drained(stats),
                other => panic!("fresh observer resumes shutdown: {other:?}"),
            }
        }
    }

    #[test]
    fn all_shutdown_observers_wake_after_the_last_owner_even_if_one_waker_panics() {
        let pool = Arc::new(AsyncDbPool::with_manager(AsyncTestManager::new()));
        let owner = Cx::for_testing();
        let connection = block_on(pool.get(&owner)).expect("held checkout");
        let first_cx = Cx::for_testing();
        let second_cx = Cx::for_testing();
        let first_wake = PoolWakeProbe::new(&pool, true);
        let second_wake = PoolWakeProbe::new(&pool, false);
        let first_waker = Waker::from(Arc::clone(&first_wake));
        let second_waker = Waker::from(Arc::clone(&second_wake));
        let mut first_task = Context::from_waker(&first_waker);
        let mut second_task = Context::from_waker(&second_waker);
        let mut first = Box::pin(pool.close_and_wait(&first_cx));
        let mut second = Box::pin(pool.close_and_wait(&second_cx));
        assert!(first.as_mut().poll(&mut first_task).is_pending());
        assert!(second.as_mut().poll(&mut second_task).is_pending());
        for _ in 0..3 {
            assert!(first.as_mut().poll(&mut first_task).is_pending());
            assert!(second.as_mut().poll(&mut second_task).is_pending());
        }
        assert_eq!(first_wake.wakes.load(Ordering::SeqCst), 0);
        assert_eq!(second_wake.wakes.load(Ordering::SeqCst), 0);
        drop(connection);
        first_wake.assert_woken_unlocked();
        second_wake.assert_woken_unlocked();
        assert!(matches!(
            first.as_mut().poll(&mut first_task),
            Poll::Ready(Outcome::Ok(_))
        ));
        assert!(matches!(
            second.as_mut().poll(&mut second_task),
            Poll::Ready(Outcome::Ok(_))
        ));
    }

    struct BlockingDisconnectManager {
        entered: std::sync::mpsc::SyncSender<()>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
        panic_after_release: bool,
    }

    impl AsyncConnectionManager for BlockingDisconnectManager {
        type Connection = ();
        type Error = TestError;

        async fn connect(&self, _cx: &Cx) -> Outcome<(), TestError> {
            Outcome::Ok(())
        }

        async fn is_valid(&self, _cx: &Cx, _conn: &mut ()) -> bool {
            true
        }

        fn disconnect(&self, _conn: ()) {
            self.entered.send(()).expect("disconnect witness");
            self.release.lock().recv().expect("disconnect release");
            assert!(!self.panic_after_release, "disconnect unwind witness");
        }
    }

    #[test]
    fn zero_inventory_cannot_publish_shutdown_before_disconnect_returns() {
        for panic_after_release in [false, true] {
            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
            let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
            let pool = Arc::new(AsyncDbPool::with_manager(BlockingDisconnectManager {
                entered: entered_tx,
                release: Mutex::new(release_rx),
                panic_after_release,
            }));
            let owner = Cx::for_testing();
            block_on(pool.get(&owner))
                .expect("seed idle")
                .return_to_pool();
            let closing_pool = Arc::clone(&pool);
            let closing = std::thread::spawn(move || closing_pool.close());
            let entered = entered_rx.recv_timeout(Duration::from_secs(5));
            let observer = Cx::for_testing();
            let mut shutdown = Box::pin(pool.close_and_wait(&observer));
            let mut task = Context::from_waker(Waker::noop());
            // Record observations before releasing the callback, but always
            // release and join before an assertion can unwind the test.
            let inventory = pool.stats().total;
            let pending = shutdown.as_mut().poll(&mut task).is_pending();
            release_tx.send(()).expect("allow disconnect to finish");
            closing.join().expect("safe close catches disconnect panic");
            assert!(entered.is_ok(), "disconnect must be running");
            assert_eq!(inventory, 0);
            assert!(pending, "inventory refund is not cleanup completion");
            match shutdown.as_mut().poll(&mut task) {
                Poll::Ready(Outcome::Ok(stats)) => {
                    assert_eq!(
                        stats.total_disconnect_failures,
                        u64::from(panic_after_release)
                    );
                    assert_drained(stats);
                }
                other => panic!("callback retirement completes shutdown: {other:?}"),
            }
        }
    }

    #[test]
    fn observer_deadline_and_masking_preserve_pool_owners() {
        use crate::time::{TimerDriverHandle, VirtualClock};
        use crate::types::{CancelKind, RegionId, TaskId};

        let pool = AsyncDbPool::with_manager(AsyncTestManager::new());
        let owner = Cx::for_testing();
        let connection = block_on(pool.get(&owner)).expect("held checkout");
        let clock = Arc::new(VirtualClock::new());
        let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let observer = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 0),
            Budget::new().with_deadline(Time::from_millis(10)),
            None,
            None,
            None,
            Some(driver.clone()),
            None,
        );
        let mut shutdown = Box::pin(pool.close_and_wait(&observer));
        let mut task = Context::from_waker(Waker::noop());
        assert!(shutdown.as_mut().poll(&mut task).is_pending());
        observer.masked(|| {
            clock.advance_to(Time::from_millis(10));
            assert_eq!(driver.process_timers(), 1);
            for _ in 0..3 {
                assert!(shutdown.as_mut().poll(&mut task).is_pending());
                assert!(driver.is_empty(), "expired masked deadline must not spin");
            }
        });
        match shutdown.as_mut().poll(&mut task) {
            Poll::Ready(Outcome::Cancelled(reason)) => {
                assert_eq!(reason.kind, CancelKind::Deadline)
            }
            other => panic!("unmasked observer must see its deadline: {other:?}"),
        }
        assert!(owner.checkpoint().is_ok());
        assert_eq!(pool.stats().active, 1);
        assert!(observer.inner.read().cancel_waker_registrations.is_empty());
        drop(connection);
        assert!(matches!(
            block_on(pool.close_and_wait(&owner)),
            Outcome::Ok(_)
        ));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_runtime_shutdown_observer_parks_until_a_borrower_returns() {
        for workers in [1, 2] {
            let builder = if workers == 1 {
                crate::runtime::RuntimeBuilder::current_thread()
            } else {
                crate::runtime::RuntimeBuilder::new().worker_threads(workers)
            };
            let runtime = builder.build().expect("native runtime");
            runtime.block_on(runtime.handle().spawn(async {
                let cx: Cx = Cx::current().expect("native task context");
                let pool = Arc::new(AsyncDbPool::with_manager(AsyncTestManager::new()));
                let holder = pool.get(&cx).await.expect("borrower");
                let parked = Arc::new(AtomicBool::new(false));
                let child_parked = Arc::clone(&parked);
                let child_pool = Arc::clone(&pool);
                let mut waiter = cx
                    .spawn(move |child_cx| async move {
                        let mut shutdown = std::pin::pin!(child_pool.close_and_wait(&child_cx));
                        std::future::poll_fn(|task| {
                            let result = shutdown.as_mut().poll(task);
                            if result.is_pending() {
                                child_parked.store(true, Ordering::Release);
                            }
                            result
                        })
                        .await
                    })
                    .expect("spawn shutdown observer");
                for _ in 0..512 {
                    if parked.load(Ordering::Acquire) {
                        break;
                    }
                    yield_now().await;
                }
                let reached_pending = parked.load(Ordering::Acquire);
                holder.return_to_pool();
                let joined =
                    crate::time::timeout(cx.now(), Duration::from_secs(2), waiter.join(&cx)).await;
                if joined.is_err() {
                    waiter.abort();
                    let _ = waiter.join(&cx).await;
                }
                assert!(
                    reached_pending,
                    "shutdown must actually park before release"
                );
                match joined {
                    Ok(Ok(Outcome::Ok(stats))) => assert_drained(stats),
                    other => panic!("last borrower must wake native observer: {other:?}"),
                }
                assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 1);
            }));
            let drain = runtime.shutdown_drained(Duration::from_secs(5));
            assert_eq!(drain.outcome, crate::runtime::RootDrainOutcome::Quiescent);
            assert_eq!(drain.live_tasks, 0);
            assert_eq!(drain.live_regions, 0);
            assert_eq!(drain.pending_obligations, 0);
            assert!(runtime.is_quiescent());
        }
    }
}

#[test]
fn async_pool_outcome_preserves_manager_terminals_without_retry() {
    init_test("async_pool_outcome_preserves_manager_terminals_without_retry");
    let expected = [
        Outcome::Cancelled(attributed_pool_cancel_reason()),
        Outcome::Panicked(crate::types::PanicPayload::new("connect panic sentinel")),
    ];

    for terminal in expected {
        for entry in ["anonymous", "client", "retry"] {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(terminal.clone()),
                DbPoolConfig::with_max_size(1).max_connections_per_client(Some(1)),
            );
            let cx = Cx::for_testing();
            let policy = RetryPolicy::immediate(4);
            let actual = match entry {
                "anonymous" => block_on(pool.get_outcome(&cx)),
                "client" => block_on(pool.get_for_client_outcome(&cx, "client")),
                "retry" => block_on(pool.get_with_retry_outcome(&cx, &policy)),
                _ => unreachable!(),
            };
            match (actual, &terminal) {
                (Outcome::Cancelled(actual), Outcome::Cancelled(expected)) => {
                    assert_eq!(&actual, expected, "{entry} must retain all attribution");
                }
                (Outcome::Panicked(actual), Outcome::Panicked(expected)) => {
                    assert_eq!(&actual, expected, "{entry} must retain the panic payload");
                }
                (actual, expected) => {
                    panic!("{entry} returned {actual:?}, expected {expected:?}");
                }
            }
            assert_eq!(
                pool.manager.connect_calls.load(Ordering::SeqCst),
                1,
                "{entry} must not retry cancellation or panic"
            );
            assert_eq!(pool.stats().total, 0, "{entry} leaked pool capacity");
            assert_eq!(pool.stats().active, 0, "{entry} leaked an active lease");
            assert!(pool.inner.lock().client_connections.is_empty());
        }
    }
    crate::test_complete!("async_pool_outcome_preserves_manager_terminals_without_retry");
}

#[test]
fn async_pool_legacy_acquisition_retains_terminal_timeout_mapping() {
    init_test("async_pool_legacy_acquisition_retains_terminal_timeout_mapping");
    for terminal in [
        Outcome::Cancelled(attributed_pool_cancel_reason()),
        Outcome::Panicked(crate::types::PanicPayload::new("legacy connect panic")),
    ] {
        for entry in ["anonymous", "client", "retry"] {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(terminal.clone()),
                DbPoolConfig::with_max_size(1),
            );
            let cx = Cx::for_testing();
            let policy = RetryPolicy::immediate(4);
            let actual = match entry {
                "anonymous" => block_on(pool.get(&cx)),
                "client" => block_on(pool.get_for_client(&cx, "client")),
                "retry" => block_on(pool.get_with_retry(&cx, &policy)),
                _ => unreachable!(),
            };
            assert!(matches!(actual, Err(DbPoolError::Timeout)), "{entry}");
            assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 1);
            assert_eq!(pool.stats().total, 0);
            assert!(pool.inner.lock().client_connections.is_empty());
        }
    }
    crate::test_complete!("async_pool_legacy_acquisition_retains_terminal_timeout_mapping");
}

#[test]
fn async_client_dropped_acquire_releases_only_its_own_quota() {
    use std::future::Future;

    init_test("async_client_dropped_acquire_releases_only_its_own_quota");
    for validating in [false, true] {
        for legacy in [false, true] {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(Outcome::Ok(())),
                DbPoolConfig::with_max_size(2).max_connections_per_client(Some(2)),
            );
            let cx = Cx::for_testing();
            let sibling = block_on(pool.get_for_client(&cx, "client"))
                .expect("first client lease must be available");
            if validating {
                block_on(pool.get_for_client(&cx, "client"))
                    .expect("seed a second connection for validation")
                    .return_to_pool();
                pool.manager.pause_validation.store(true, Ordering::SeqCst);
            } else {
                pool.manager.pause_connect.store(true, Ordering::SeqCst);
            }

            let waker = std::task::Waker::noop();
            let mut task_cx = std::task::Context::from_waker(waker);
            let mut acquisition = Box::pin(async {
                if legacy {
                    Outcome::from(pool.get_for_client(&cx, "client").await)
                } else {
                    pool.get_for_client_outcome(&cx, "client").await
                }
            });
            assert!(acquisition.as_mut().poll(&mut task_cx).is_pending());
            assert_eq!(pool.stats().total, 2);
            assert_eq!(pool.stats().active, 2);
            assert_eq!(
                pool.inner.lock().client_connections.get("client"),
                Some(&2),
                "the pending attempt and sibling must each own a quota slot"
            );
            assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 2);
            assert_eq!(
                pool.manager.validation_calls.load(Ordering::SeqCst),
                usize::from(validating),
                "the future must reach the intended manager await"
            );

            drop(acquisition);
            assert_eq!(pool.stats().total, 1);
            assert_eq!(pool.stats().active, 1);
            assert_eq!(pool.stats().idle, 0);
            assert_eq!(
                pool.inner.lock().client_connections.get("client"),
                Some(&1),
                "hard drop must free one quota slot and retain the sibling's slot"
            );
            assert_eq!(
                pool.manager.disconnects.load(Ordering::SeqCst),
                usize::from(validating)
            );

            pool.manager.pause_connect.store(false, Ordering::SeqCst);
            pool.manager.pause_validation.store(false, Ordering::SeqCst);
            let recovered = match block_on(pool.get_for_client_outcome(&cx, "client")) {
                Outcome::Ok(conn) => conn,
                other => panic!("the released client quota must be reusable: {other:?}"),
            };
            assert!(matches!(
                block_on(pool.get_for_client_outcome(&cx, "client")),
                Outcome::Err(DbPoolError::ClientQuotaExceeded(client)) if client == "client"
            ));
            drop(recovered);
            assert_eq!(pool.inner.lock().client_connections.get("client"), Some(&1));
            drop(sibling);
            assert!(pool.inner.lock().client_connections.is_empty());
            assert_eq!(pool.stats().active, 0);
        }
    }
    crate::test_complete!("async_client_dropped_acquire_releases_only_its_own_quota");
}

#[test]
fn pool_clock_callbacks_can_inspect_inventory() {
    use crate::time::{TimeSource, TimerDriver, TimerDriverHandle};
    use crate::types::{RegionId, TaskId};

    #[derive(Debug)]
    struct PoolClock {
        sync: std::sync::Weak<DbPool<TestManager>>,
        asynchronous: std::sync::Weak<AsyncDbPool<AsyncTestManager>>,
        observed_locked: AtomicBool,
        samples: AtomicUsize,
    }

    impl TimeSource for PoolClock {
        fn now(&self) -> Time {
            self.samples.fetch_add(1, Ordering::Relaxed);
            // A caller that obtains stats() would block on these same locks.
            if self
                .sync
                .upgrade()
                .is_some_and(|pool| pool.inner.try_lock().is_none())
                || self
                    .asynchronous
                    .upgrade()
                    .is_some_and(|pool| pool.inner.try_lock().is_none())
            {
                self.observed_locked.store(true, Ordering::Relaxed);
            }
            Time::from_millis(1)
        }
    }

    let sync = Arc::new(DbPool::with_manager(TestManager::new()));
    let asynchronous = Arc::new(AsyncDbPool::with_manager(AsyncTestManager::new()));
    let clock = Arc::new(PoolClock {
        sync: Arc::downgrade(&sync),
        asynchronous: Arc::downgrade(&asynchronous),
        observed_locked: AtomicBool::new(false),
        samples: AtomicUsize::new(0),
    });
    let driver = TimerDriverHandle::new(Arc::new(TimerDriver::with_clock(Arc::clone(&clock))));
    let cx = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(0, 0),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(driver),
        None,
    );
    let _current = Cx::set_current(Some(cx.clone()));
    sync.get().unwrap().return_to_pool();
    sync.get_for_client("client").unwrap().return_to_pool();
    sync.get().unwrap().return_to_pool();
    assert_eq!(sync.evict_stale(), 0);
    block_on(asynchronous.get(&cx)).unwrap().return_to_pool();
    assert!(clock.samples.load(Ordering::Relaxed) > 0);
    assert!(!clock.observed_locked.load(Ordering::Relaxed));
}

#[test]
fn sync_close_during_manager_callback_refuses_checkout_and_retires_reservations() {
    #[derive(Default)]
    struct ClosingManager {
        pool: std::sync::OnceLock<std::sync::Weak<DbPool<Self>>>,
        disconnects: AtomicUsize,
    }

    impl ClosingManager {
        fn close_if_armed(&self) {
            if let Some(pool) = self.pool.get() {
                pool.upgrade().expect("pool is live").close();
            }
        }
    }

    impl ConnectionManager for ClosingManager {
        type Connection = ();
        type Error = TestError;

        fn connect(&self) -> Result<(), TestError> {
            self.close_if_armed();
            Ok(())
        }

        fn is_valid(&self, _conn: &()) -> bool {
            self.close_if_armed();
            true
        }

        fn disconnect(&self, _conn: ()) {
            self.disconnects.fetch_add(1, Ordering::SeqCst);
        }
    }

    for client_checkout in [false, true] {
        for reuse in [false, true] {
            let pool = Arc::new(DbPool::new(
                ClosingManager::default(),
                DbPoolConfig::with_max_size(1)
                    .max_connections_per_client(Some(1))
                    .enforce_client_quotas(true)
                    .validate_on_checkout(true),
            ));
            if reuse {
                pool.get()
                    .expect("seed the idle connection")
                    .return_to_pool();
            }
            assert!(pool.manager.pool.set(Arc::downgrade(&pool)).is_ok());
            let result = if client_checkout {
                pool.get_for_client("client")
            } else {
                pool.get()
            };
            assert!(matches!(result, Err(DbPoolError::Closed)));
            let stats = pool.stats();
            assert_eq!((stats.active, stats.idle, stats.total), (0, 0, 0));
            assert_eq!(stats.total_creates, 1);
            assert_eq!(stats.total_acquisitions, u64::from(reuse));
            assert_eq!(stats.total_discards, 1);
            assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 1);
            assert!(pool.inner.lock().client_connections.is_empty());
        }
    }
}

#[test]
fn async_client_close_during_acquire_prevents_checkout_and_releases_quota() {
    use std::future::Future;

    init_test("async_client_close_during_acquire_prevents_checkout_and_releases_quota");
    for validating in [false, true] {
        for legacy in [false, true] {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(Outcome::Ok(())),
                DbPoolConfig::with_max_size(1).max_connections_per_client(Some(1)),
            );
            let cx = Cx::for_testing();
            if validating {
                block_on(pool.get_for_client(&cx, "client"))
                    .expect("seed the idle connection")
                    .return_to_pool();
                pool.manager.pause_validation.store(true, Ordering::SeqCst);
            } else {
                pool.manager.pause_connect.store(true, Ordering::SeqCst);
            }

            let waker = std::task::Waker::noop();
            let mut task_cx = std::task::Context::from_waker(waker);
            let mut acquisition = Box::pin(async {
                if legacy {
                    Outcome::from(pool.get_for_client(&cx, "client").await)
                } else {
                    pool.get_for_client_outcome(&cx, "client").await
                }
            });
            assert!(acquisition.as_mut().poll(&mut task_cx).is_pending());
            assert_eq!(pool.stats().active, 1);
            assert_eq!(pool.inner.lock().client_connections.get("client"), Some(&1));
            assert_eq!(
                pool.manager.validation_calls.load(Ordering::SeqCst),
                usize::from(validating)
            );

            pool.close();
            pool.manager.pause_connect.store(false, Ordering::SeqCst);
            pool.manager.pause_validation.store(false, Ordering::SeqCst);
            assert!(matches!(
                acquisition.as_mut().poll(&mut task_cx),
                std::task::Poll::Ready(Outcome::Err(DbPoolError::Closed))
            ));
            drop(acquisition);
            assert_eq!(pool.stats().total, 0);
            assert_eq!(pool.stats().active, 0);
            assert_eq!(pool.stats().idle, 0);
            assert_eq!(pool.stats().total_acquisitions, u64::from(validating));
            assert!(pool.inner.lock().client_connections.is_empty());
            assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 1);
        }
    }
    crate::test_complete!("async_client_close_during_acquire_prevents_checkout_and_releases_quota");
}

#[test]
fn async_pool_outcome_preserves_caller_cancellation_before_and_while_queued() {
    use std::future::Future;

    init_test("async_pool_outcome_preserves_caller_cancellation_before_and_while_queued");
    for queued in [false, true] {
        for client in [false, true] {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(Outcome::Ok(())),
                DbPoolConfig::with_max_size(1).max_connections_per_client(Some(1)),
            );
            let holder_cx = Cx::for_testing();
            let mut holder = if queued {
                Some(block_on(pool.get(&holder_cx)).expect("hold the only pool slot"))
            } else {
                None
            };
            let cx = Cx::for_testing();
            let expected = attributed_pool_cancel_reason();
            if !queued {
                cx.set_cancel_reason(expected.clone());
            }

            let waker = std::task::Waker::noop();
            let mut task_cx = std::task::Context::from_waker(waker);
            let mut acquisition = Box::pin(async {
                if client {
                    pool.get_for_client_outcome(&cx, "client").await
                } else {
                    pool.get_outcome(&cx).await
                }
            });
            if queued {
                assert!(acquisition.as_mut().poll(&mut task_cx).is_pending());
                assert_eq!(pool.stats().pending_waiters, 1);
                assert_eq!(pool.stats().active, 1);
                cx.set_cancel_reason(expected.clone());
                holder
                    .take()
                    .expect("holder remains checked out")
                    .return_to_pool();
            }

            match acquisition.as_mut().poll(&mut task_cx) {
                std::task::Poll::Ready(Outcome::Cancelled(actual)) => {
                    assert_eq!(actual, expected);
                }
                other => panic!("caller cancellation must retain its exact reason: {other:?}"),
            }
            drop(acquisition);
            let stats = pool.stats();
            assert_eq!(stats.pending_waiters, 0);
            assert_eq!(stats.active, 0);
            assert_eq!(stats.idle, usize::from(queued));
            assert_eq!(stats.total, usize::from(queued));
            assert_eq!(stats.total_acquisitions, u64::from(queued));
            assert_eq!(stats.total_timeouts, 0);
            assert_eq!(
                pool.manager.connect_calls.load(Ordering::SeqCst),
                usize::from(queued),
                "the cancelled caller must not create or acquire a connection"
            );
            assert!(pool.inner.lock().client_connections.is_empty());
        }
    }
    crate::test_complete!(
        "async_pool_outcome_preserves_caller_cancellation_before_and_while_queued"
    );
}

#[test]
fn async_pool_outcome_preserves_caller_cancellation_after_manager_success() {
    use std::future::Future;

    init_test("async_pool_outcome_preserves_caller_cancellation_after_manager_success");
    for validating in [false, true] {
        for client in [false, true] {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(Outcome::Ok(())),
                DbPoolConfig::with_max_size(1).max_connections_per_client(Some(1)),
            );
            if validating {
                let warm_cx = Cx::for_testing();
                block_on(pool.get(&warm_cx))
                    .expect("seed the connection to validate")
                    .return_to_pool();
                pool.manager.pause_validation.store(true, Ordering::SeqCst);
            } else {
                pool.manager.pause_connect.store(true, Ordering::SeqCst);
            }

            let cx = Cx::for_testing();
            let waker = std::task::Waker::noop();
            let mut task_cx = std::task::Context::from_waker(waker);
            let mut acquisition = Box::pin(async {
                if client {
                    pool.get_for_client_outcome(&cx, "client").await
                } else {
                    pool.get_outcome(&cx).await
                }
            });
            assert!(acquisition.as_mut().poll(&mut task_cx).is_pending());
            assert_eq!(pool.stats().total, 1);
            assert_eq!(pool.stats().active, 1);
            assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                pool.manager.validation_calls.load(Ordering::SeqCst),
                usize::from(validating),
                "the future must be parked in the intended manager operation"
            );
            assert_eq!(
                pool.inner
                    .lock()
                    .client_connections
                    .get("client")
                    .copied()
                    .unwrap_or(0),
                usize::from(client)
            );

            let expected = attributed_pool_cancel_reason();
            cx.set_cancel_reason(expected.clone());
            pool.manager.pause_connect.store(false, Ordering::SeqCst);
            pool.manager.pause_validation.store(false, Ordering::SeqCst);
            match acquisition.as_mut().poll(&mut task_cx) {
                std::task::Poll::Ready(Outcome::Cancelled(actual)) => {
                    assert_eq!(actual, expected);
                }
                other => panic!("late manager success must not erase cancellation: {other:?}"),
            }
            drop(acquisition);
            let stats = pool.stats();
            assert_eq!(stats.total, 0);
            assert_eq!(stats.active, 0);
            assert_eq!(stats.idle, 0);
            assert_eq!(stats.pending_waiters, 0);
            assert_eq!(stats.total_acquisitions, u64::from(validating));
            assert_eq!(stats.total_discards, 1);
            assert_eq!(stats.total_timeouts, 0);
            assert!(pool.inner.lock().client_connections.is_empty());
            assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 1);
        }
    }
    crate::test_complete!("async_pool_outcome_preserves_caller_cancellation_after_manager_success");
}

#[test]
fn async_pool_outcome_zero_acquire_budget_returns_domain_timeout() {
    init_test("async_pool_outcome_zero_acquire_budget_returns_domain_timeout");
    for client in [false, true] {
        let pool = AsyncDbPool::new(
            ControlledAsyncPoolManager::new(Outcome::Ok(())),
            DbPoolConfig::with_max_size(1).connection_timeout(Duration::ZERO),
        );
        let holder_cx = Cx::for_testing();
        let holder = block_on(pool.get(&holder_cx)).expect("hold the only pool slot");
        let cx = Cx::for_testing();
        let actual = if client {
            block_on(pool.get_for_client_outcome(&cx, "client"))
        } else {
            block_on(pool.get_outcome(&cx))
        };
        assert!(matches!(actual, Outcome::Err(DbPoolError::AcquireTimeout)));
        let stats = pool.stats();
        assert_eq!(stats.pending_waiters, 0);
        assert_eq!(stats.total, 1);
        assert_eq!(stats.active, 1);
        assert_eq!(stats.idle, 0);
        assert_eq!(stats.total_timeouts, 1);
        assert_eq!(stats.total_acquisitions, 1);
        assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 1);
        assert!(pool.inner.lock().client_connections.is_empty());
        holder.return_to_pool();
        assert_eq!(pool.stats().active, 0);
        assert_eq!(pool.stats().idle, 1);
    }
    crate::test_complete!("async_pool_outcome_zero_acquire_budget_returns_domain_timeout");
}

#[test]
fn async_pool_advisory_sizing_stays_observe_only() {
    init_test("async_pool_advisory_sizing_stays_observe_only");
    let pool = AsyncDbPool::new(
        AsyncTestManager::new(),
        DbPoolConfig::with_max_size(6).min_idle(2),
    );
    let estimate = PoolWorkloadEstimate::new(6_000_000, 1_000_000, 0);
    let target = PoolSizingTarget::MaxWaitProbabilityPpm(50_000);

    let decision = pool.advisory_pool_sizing_decision(estimate, target);
    assert_eq!(decision.action, PoolSizingAction::ObserveOnly);
    assert_eq!(decision.recommendation.bounds, PoolSizingBounds::new(2, 6));
    assert_eq!(decision.recommendation.target, target);
    assert_eq!(
        pool.pool_sizing_controller_state(),
        PoolSizingControllerState {
            current_size: 0,
            last_resize_epoch: 0,
        }
    );
    assert_eq!(pool.manager.creates.load(Ordering::SeqCst), 0);
    crate::test_complete!("async_pool_advisory_sizing_stays_observe_only");
}

#[test]
fn async_get_records_structured_pool_lifecycle_traces() {
    init_test("async_get_records_structured_pool_lifecycle_traces");
    let cx = Cx::for_testing();
    let collector = LogCollector::new(32).with_min_level(LogLevel::Trace);
    cx.set_log_collector(collector.clone());
    let pool = AsyncDbPool::new(AsyncTestManager::new(), DbPoolConfig::with_max_size(1));

    {
        let first = block_on(pool.get(&cx)).expect("first checkout creates");
        assert_eq!(first.id, 1);
    }
    {
        let second = block_on(pool.get(&cx)).expect("second checkout reuses idle");
        assert_eq!(second.id, 1);
    }

    let entries = collector.peek();
    assert!(
        has_pool_lifecycle_entry(&entries, "acquire", "start", "anonymous"),
        "acquire start trace missing from {entries:?}"
    );
    assert!(
        has_pool_lifecycle_entry(&entries, "create", "start", "anonymous"),
        "create start trace missing from {entries:?}"
    );
    assert!(
        has_pool_lifecycle_entry(&entries, "acquire", "ok_created", "anonymous"),
        "created checkout trace missing from {entries:?}"
    );
    assert!(
        has_pool_lifecycle_entry(&entries, "acquire", "ok_idle", "anonymous"),
        "idle checkout trace missing from {entries:?}"
    );
    crate::test_complete!("async_get_records_structured_pool_lifecycle_traces");
}

struct SlowAsyncTestManager {
    next_id: AtomicUsize,
    valid: Arc<AtomicBool>,
    disconnects: AtomicUsize,
    connect_delay: Duration,
    validate_delay: Duration,
}

impl SlowAsyncTestManager {
    fn with_delays(connect_delay: Duration, validate_delay: Duration) -> Self {
        Self {
            next_id: AtomicUsize::new(1),
            valid: Arc::new(AtomicBool::new(true)),
            disconnects: AtomicUsize::new(0),
            connect_delay,
            validate_delay,
        }
    }

    fn disconnects(&self) -> usize {
        self.disconnects.load(Ordering::SeqCst)
    }
}

impl AsyncConnectionManager for SlowAsyncTestManager {
    type Connection = TestConnection;
    type Error = TestError;

    async fn connect(&self, _cx: &Cx) -> Outcome<Self::Connection, Self::Error> {
        crate::time::sleep(crate::time::wall_now(), self.connect_delay).await;
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        Outcome::Ok(TestConnection {
            id,
            valid: self.valid.clone(),
        })
    }

    async fn is_valid(&self, _cx: &Cx, conn: &mut Self::Connection) -> bool {
        crate::time::sleep(crate::time::wall_now(), self.validate_delay).await;
        conn.valid.load(Ordering::SeqCst)
    }

    fn disconnect(&self, _conn: Self::Connection) {
        self.disconnects.fetch_add(1, Ordering::SeqCst);
    }
}

// ================================================================
// DbPoolConfig
// ================================================================

#[test]
fn config_defaults() {
    init_test("config_defaults");
    let config = DbPoolConfig::default();
    assert_eq!(config.min_idle, 1);
    assert_eq!(config.max_size, 10);
    assert!(config.validate_on_checkout);
    assert_eq!(config.idle_timeout, Duration::from_secs(600));
    assert_eq!(config.max_lifetime, Duration::from_secs(3600));
    assert_eq!(config.connection_timeout, Duration::from_secs(30));
    crate::test_complete!("config_defaults");
}

#[test]
fn config_builder() {
    init_test("config_builder");
    let config = DbPoolConfig::with_max_size(20)
        .min_idle(5)
        .validate_on_checkout(false)
        .idle_timeout(Duration::from_secs(120))
        .max_lifetime(Duration::from_secs(600))
        .connection_timeout(Duration::from_secs(10));

    assert_eq!(config.max_size, 20);
    assert_eq!(config.min_idle, 5);
    assert!(!config.validate_on_checkout);
    assert_eq!(config.idle_timeout, Duration::from_secs(120));
    assert_eq!(config.max_lifetime, Duration::from_secs(600));
    assert_eq!(config.connection_timeout, Duration::from_secs(10));
    crate::test_complete!("config_builder");
}

#[test]
fn config_pool_sizing_bounds_follow_min_idle_and_max_size() {
    init_test("config_pool_sizing_bounds_follow_min_idle_and_max_size");
    let config = DbPoolConfig::with_max_size(8).min_idle(3);

    assert_eq!(config.pool_sizing_bounds(), PoolSizingBounds::new(3, 8));
    crate::test_complete!("config_pool_sizing_bounds_follow_min_idle_and_max_size");
}

#[test]
fn config_debug_clone() {
    let config = DbPoolConfig::default();
    let dbg = format!("{config:?}");
    assert!(dbg.contains("DbPoolConfig"));
    let cloned = config;
    assert_eq!(cloned.max_size, 10);
}

// ================================================================
// DbPool basics
// ================================================================

#[test]
fn pool_new() {
    init_test("pool_new");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());
    let stats = pool.stats();
    assert_eq!(stats.idle, 0);
    assert_eq!(stats.active, 0);
    assert_eq!(stats.total, 0);
    assert_eq!(stats.max_size, 10);
    assert!(!pool.is_closed());
    crate::test_complete!("pool_new");
}

#[test]
fn pool_advisory_sizing_uses_live_total_without_mutating_capacity() {
    init_test("pool_advisory_sizing_uses_live_total_without_mutating_capacity");
    let manager = TestManager::new();
    let pool = DbPool::new(
        manager.clone(),
        DbPoolConfig::with_max_size(4)
            .min_idle(1)
            .validate_on_checkout(false),
    );
    let _first = pool.get().expect("first checkout creates a connection");
    let _second = pool.get().expect("second checkout creates a connection");
    let estimate = PoolWorkloadEstimate::new(5_000_000, 1_000_000, 0);
    let target = PoolSizingTarget::MaxWaitProbabilityPpm(100_000);

    assert_eq!(pool.pool_sizing_bounds(), PoolSizingBounds::new(1, 4));
    assert_eq!(
        pool.pool_sizing_controller_state(),
        PoolSizingControllerState {
            current_size: 2,
            last_resize_epoch: 0,
        }
    );

    let decision = pool.advisory_pool_sizing_decision(estimate, target);
    assert_eq!(decision.action, PoolSizingAction::ObserveOnly);
    assert_eq!(decision.recommendation.bounds, PoolSizingBounds::new(1, 4));
    assert_eq!(decision.recommendation.target, target);
    assert_eq!(manager.creates.load(Ordering::SeqCst), 2);
    assert_eq!(pool.stats().total, 2);
    crate::test_complete!("pool_advisory_sizing_uses_live_total_without_mutating_capacity");
}

#[test]
fn get_with_retry_observes_close_during_backoff() {
    init_test("get_with_retry_observes_close_during_backoff");
    let pool = Arc::new(DbPool::new(
        TestManager::new(),
        DbPoolConfig::with_max_size(1)
            .validate_on_checkout(false)
            .connection_timeout(Duration::from_secs(1)),
    ));
    let held = pool.get().expect("holder acquires the only slot");
    let policy = RetryPolicy::fixed_delay(Duration::from_millis(250), 3);
    let close_pool = Arc::clone(&pool);
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        close_pool.close();
    });

    let started = Instant::now();
    let result = pool.get_with_retry(&policy);
    let elapsed = started.elapsed();

    closer.join().expect("close thread should finish cleanly");

    assert!(matches!(result, Err(DbPoolError::Closed)));
    assert!(
        elapsed < Duration::from_millis(200),
        "close during retry backoff should stop promptly, observed {elapsed:?}"
    );

    drop(held);

    let stats = pool.stats();
    assert_eq!(stats.total, 0, "closed pool should not retain capacity");
    assert_eq!(
        stats.active, 0,
        "closed pool should not retain active leases"
    );
    assert_eq!(
        stats.total_discards, 1,
        "return after close should discard the held connection"
    );
    assert_eq!(pool.manager.disconnects(), 1);
    crate::test_complete!("get_with_retry_observes_close_during_backoff");
}

#[test]
fn async_get_with_retry_observes_close_during_backoff() {
    init_test("async_get_with_retry_observes_close_during_backoff");
    let pool = Arc::new(AsyncDbPool::new(
        AsyncTestManager::always_failing(),
        DbPoolConfig::with_max_size(1)
            .validate_on_checkout(false)
            .connection_timeout(Duration::from_secs(1)),
    ));
    let policy = RetryPolicy::fixed_delay(Duration::from_millis(250), 3);
    let cx = Cx::for_testing();
    let close_pool = Arc::clone(&pool);
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        close_pool.close();
    });

    let started = Instant::now();
    let result = block_on(pool.get_with_retry(&cx, &policy));
    let elapsed = started.elapsed();

    closer.join().expect("close thread should finish cleanly");

    assert!(matches!(result, Err(DbPoolError::Closed)));
    assert!(
        elapsed < Duration::from_millis(200),
        "close during retry backoff should stop promptly, observed {elapsed:?}"
    );
    let stats = pool.stats();
    assert_eq!(
        stats.total, 0,
        "closed async pool should not retain capacity"
    );
    assert_eq!(
        stats.active, 0,
        "closed async pool should not retain active leases"
    );
    crate::test_complete!("async_get_with_retry_observes_close_during_backoff");
}

#[test]
fn async_get_with_retry_observes_cancellation_during_backoff() {
    init_test("async_get_with_retry_observes_cancellation_during_backoff");
    let pool = AsyncDbPool::new(
        AsyncTestManager::always_failing(),
        DbPoolConfig::with_max_size(1)
            .validate_on_checkout(false)
            .connection_timeout(Duration::from_secs(1)),
    );
    let policy = RetryPolicy::fixed_delay(Duration::from_millis(250), 3);
    let cx = Cx::for_testing();
    let cancel_cx = cx.clone();
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(25));
        cancel_cx.set_cancel_requested(true);
    });

    let started = Instant::now();
    let result = block_on(pool.get_with_retry(&cx, &policy));
    let elapsed = started.elapsed();

    canceller
        .join()
        .expect("cancel thread should finish cleanly");

    assert!(matches!(result, Err(DbPoolError::Timeout)));
    assert!(
        elapsed < Duration::from_millis(200),
        "cancellation during backoff should stop promptly, observed {elapsed:?}"
    );
    let stats = pool.stats();
    assert_eq!(
        stats.total, 0,
        "cancelled retries must not leak connections"
    );
    assert_eq!(
        stats.active, 0,
        "cancelled retries must not hold active leases"
    );
    crate::test_complete!("async_get_with_retry_observes_cancellation_during_backoff");
}

/// A waiter woken for capacity that a shrink then took was still marked
/// ready: its wait returned at once and the acquire loop spun without
/// yielding, so it never timed out.
#[test]
fn async_waiter_whose_capacity_was_shrunk_away_parks_until_timeout() {
    init_test("async_waiter_whose_capacity_was_shrunk_away_parks_until_timeout");
    let pool = Arc::new(AsyncDbPool::new(
        AsyncTestManager::new(),
        DbPoolConfig::with_max_size(2)
            .validate_on_checkout(false)
            .connection_timeout(Duration::from_millis(200)),
    ));
    let cx = Cx::for_testing();
    let first = block_on(pool.get(&cx)).expect("first connection");
    let second = block_on(pool.get(&cx)).expect("second connection");

    let (tx, rx) = std::sync::mpsc::channel();
    let waiter_pool = Arc::clone(&pool);
    let waiter = std::thread::spawn(move || {
        let cx = Cx::for_testing();
        let result = block_on(waiter_pool.get(&cx)).map(drop);
        let _ = tx.send(matches!(result, Err(DbPoolError::AcquireTimeout)));
    });
    while pool.stats().pending_waiters == 0 {
        std::thread::sleep(Duration::from_millis(1));
    }
    // What a wake followed by a shrink leaves behind: the front waiter
    // is ready and the pool has no capacity for it.
    {
        let inner = pool.inner.lock();
        let front = inner.waiters.front().expect("queued waiter");
        front.ready.store(true, Ordering::Release);
        front.notify.notify_one();
    }

    let timed_out = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the acquire must return instead of spinning");
    assert!(timed_out, "no capacity came back, so the acquire times out");
    waiter.join().expect("waiter thread");
    drop((first, second));
    crate::test_complete!("async_waiter_whose_capacity_was_shrunk_away_parks_until_timeout");
}

/// Raising the cap did not wake anyone, so a parked waiter kept waiting
/// for a release while the pool had room for it.
#[test]
fn raising_the_async_pool_cap_wakes_a_parked_waiter() {
    init_test("raising_the_async_pool_cap_wakes_a_parked_waiter");
    let pool = Arc::new(AsyncDbPool::new(
        AsyncTestManager::new(),
        DbPoolConfig::with_max_size(2)
            .validate_on_checkout(false)
            .connection_timeout(Duration::from_secs(5)),
    ));
    assert_eq!(pool.set_max_size(1), 1);
    let cx = Cx::for_testing();
    let held = block_on(pool.get(&cx)).expect("held connection");

    let (tx, rx) = std::sync::mpsc::channel();
    let waiter_pool = Arc::clone(&pool);
    let waiter = std::thread::spawn(move || {
        let cx = Cx::for_testing();
        let result = block_on(waiter_pool.get(&cx)).map(drop);
        let _ = tx.send(result.is_ok());
    });
    while pool.stats().pending_waiters == 0 {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(pool.set_max_size(2), 2);

    let acquired = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the raised cap must wake the waiter");
    assert!(acquired, "the waiter gets a new connection");
    waiter.join().expect("waiter thread");
    drop(held);
    crate::test_complete!("raising_the_async_pool_cap_wakes_a_parked_waiter");
}

#[test]
fn async_get_cancellation_after_connect_does_not_hand_out_connection() {
    init_test("async_get_cancellation_after_connect_does_not_hand_out_connection");
    let pool = AsyncDbPool::new(
        SlowAsyncTestManager::with_delays(Duration::from_millis(40), Duration::ZERO),
        DbPoolConfig::with_max_size(1).validate_on_checkout(false),
    );
    let cx = Cx::for_testing();
    let cancel_cx = cx.clone();
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(10));
        cancel_cx.set_cancel_requested(true);
    });

    let result = block_on(pool.get(&cx));

    canceller
        .join()
        .expect("cancel thread should finish cleanly");

    assert!(matches!(result, Err(DbPoolError::Timeout)));
    let stats = pool.stats();
    assert_eq!(stats.total, 0, "cancelled connect must not retain capacity");
    assert_eq!(
        stats.active, 0,
        "cancelled connect must not hand out a lease"
    );
    assert_eq!(
        stats.total_discards, 1,
        "late connect success should be disconnected"
    );
    assert_eq!(pool.manager.disconnects(), 1);
    crate::test_complete!("async_get_cancellation_after_connect_does_not_hand_out_connection");
}

#[test]
fn async_get_cancellation_during_validation_discards_connection() {
    init_test("async_get_cancellation_during_validation_discards_connection");
    let pool = AsyncDbPool::new(
        SlowAsyncTestManager::with_delays(Duration::ZERO, Duration::from_millis(40)),
        DbPoolConfig::with_max_size(1),
    );

    let warm_cx = Cx::for_testing();
    let conn = block_on(pool.get(&warm_cx)).expect("warmup acquire should succeed");
    conn.return_to_pool();
    assert_eq!(
        pool.stats().idle,
        1,
        "warmup should leave one idle connection"
    );

    let cx = Cx::for_testing();
    let cancel_cx = cx.clone();
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(10));
        cancel_cx.set_cancel_requested(true);
    });

    let result = block_on(pool.get(&cx));

    canceller
        .join()
        .expect("cancel thread should finish cleanly");

    assert!(matches!(result, Err(DbPoolError::Timeout)));
    let stats = pool.stats();
    assert_eq!(
        stats.total, 0,
        "cancelled validation must discard the in-flight connection"
    );
    assert_eq!(
        stats.active, 0,
        "cancelled validation must not leak a checked-out lease"
    );
    assert_eq!(
        stats.idle, 0,
        "cancelled validation must not return the stale connection"
    );
    assert_eq!(
        stats.total_discards, 1,
        "validated connection cancelled mid-flight should be disconnected"
    );
    assert_eq!(pool.manager.disconnects(), 1);
    crate::test_complete!("async_get_cancellation_during_validation_discards_connection");
}

#[test]
fn mr_cancelled_async_acquire_releases_slot_across_cancellation_points() {
    init_test("mr_cancelled_async_acquire_releases_slot_across_cancellation_points");
    let mut recovered_inventory = Vec::new();

    for (name, connect_delay, validate_delay, needs_warm_idle) in [
        (
            "after_connect",
            Duration::from_millis(40),
            Duration::ZERO,
            false,
        ),
        (
            "during_validation",
            Duration::ZERO,
            Duration::from_millis(40),
            true,
        ),
    ] {
        let pool = AsyncDbPool::new(
            SlowAsyncTestManager::with_delays(connect_delay, validate_delay),
            DbPoolConfig::with_max_size(1).validate_on_checkout(!validate_delay.is_zero()),
        );

        if needs_warm_idle {
            let warm_cx = Cx::for_testing();
            let lease = block_on(pool.get(&warm_cx)).expect("warmup acquire should succeed");
            lease.return_to_pool();
            assert_eq!(
                pool.stats().idle,
                1,
                "{name} should start from an idle lease"
            );
        }

        let cx = Cx::for_testing();
        let cancel_cx = cx.clone();
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            cancel_cx.set_cancel_requested(true);
        });

        let result = block_on(pool.get(&cx));

        canceller
            .join()
            .expect("cancel thread should finish cleanly");

        assert!(
            matches!(result, Err(DbPoolError::Timeout)),
            "{name} cancellation point should time out the acquire"
        );

        let post_cancel = pool.stats();
        assert_eq!(post_cancel.total, 0, "{name} must release total capacity");
        assert_eq!(post_cancel.active, 0, "{name} must release active capacity");
        assert_eq!(post_cancel.idle, 0, "{name} must leave no stale idle lease");

        let recovery_cx = Cx::for_testing();
        let recovery = block_on(pool.get(&recovery_cx))
            .expect("fresh acquire should succeed after cancelled attempt");
        recovery.return_to_pool();
        let final_stats = pool.stats();
        assert_eq!(
            final_stats.idle, 1,
            "{name} should recover one reusable idle lease"
        );
        assert_eq!(
            final_stats.active, 0,
            "{name} should not retain active leases"
        );
        assert_eq!(
            final_stats.total, 1,
            "{name} should recover exactly one slot"
        );
        recovered_inventory.push(db_pool_inventory_snapshot(&final_stats));
    }

    assert!(
        recovered_inventory
            .windows(2)
            .all(|pair| pair[0] == pair[1]),
        "cancellation point should not change recovered pool inventory"
    );
    crate::test_complete!("mr_cancelled_async_acquire_releases_slot_across_cancellation_points");
}

#[test]
fn async_pool_contention_retries_under_lab_runtime() {
    init_test("async_pool_contention_retries_under_lab_runtime");
    let config = TestConfig::new()
        .with_seed(0xD8A5_E001)
        .with_tracing(true)
        .with_max_steps(20_000);
    let mut runtime = LabRuntimeTarget::create_runtime(config);
    let pool = Arc::new(AsyncDbPool::new(
        AsyncTestManager::new(),
        DbPoolConfig::with_max_size(1)
            .validate_on_checkout(false)
            .connection_timeout(Duration::from_millis(200)),
    ));
    let retry_policy = RetryPolicy::fixed_delay(Duration::from_millis(5), 32);
    let checkpoints = Arc::new(Mutex::new(Vec::new()));
    let result_checkpoints = Arc::clone(&checkpoints);

    let (holder_id, waiter_id, final_stats) =
        LabRuntimeTarget::block_on(&mut runtime, async move {
            let cx = Cx::current().expect("lab runtime should install a current Cx");
            let holder_spawn_cx = cx.clone();
            let waiter_spawn_cx = cx.clone();

            let holder_pool = Arc::clone(&pool);
            let holder_checkpoints = Arc::clone(&checkpoints);
            let holder_task_cx = holder_spawn_cx.clone();
            let holder = LabRuntimeTarget::spawn(&holder_spawn_cx, Budget::INFINITE, async move {
                let lease = holder_pool
                    .get(&holder_task_cx)
                    .await
                    .expect("holder acquires pool lease");
                let holder_id = lease.id;
                let acquired = serde_json::json!({
                    "phase": "holder_acquired",
                    "connection_id": holder_id,
                });
                tracing::info!(event = %acquired, "pool_contention_lab_checkpoint");
                holder_checkpoints.lock().push(acquired);

                crate::time::sleep(holder_task_cx.now(), Duration::from_millis(25)).await;
                yield_now().await;
                lease.return_to_pool();

                let returned = serde_json::json!({
                    "phase": "holder_returned",
                    "connection_id": holder_id,
                });
                tracing::info!(event = %returned, "pool_contention_lab_checkpoint");
                holder_checkpoints.lock().push(returned);
                holder_id
            });

            let waiter_pool = Arc::clone(&pool);
            let waiter_checkpoints = Arc::clone(&checkpoints);
            let waiter_task_cx = waiter_spawn_cx.clone();
            let waiter = LabRuntimeTarget::spawn(&waiter_spawn_cx, Budget::INFINITE, async move {
                let started = serde_json::json!({
                    "phase": "waiter_started",
                    "max_attempts": retry_policy.max_attempts,
                });
                tracing::info!(event = %started, "pool_contention_lab_checkpoint");
                waiter_checkpoints.lock().push(started);

                let lease = waiter_pool
                    .get_with_retry(&waiter_task_cx, &retry_policy)
                    .await
                    .expect("waiter retries until the pool returns capacity");
                let waiter_id = lease.id;
                let acquired = serde_json::json!({
                    "phase": "waiter_acquired",
                    "connection_id": waiter_id,
                });
                tracing::info!(event = %acquired, "pool_contention_lab_checkpoint");
                waiter_checkpoints.lock().push(acquired);
                lease.return_to_pool();
                waiter_id
            });

            yield_now().await;

            let holder_outcome = holder.await;
            crate::assert_with_log!(
                matches!(holder_outcome, crate::types::Outcome::Ok(_)),
                "holder task completes successfully",
                true,
                matches!(holder_outcome, crate::types::Outcome::Ok(_))
            );
            let crate::types::Outcome::Ok(holder_id) = holder_outcome else {
                unreachable!("validated successful holder outcome");
            };

            let waiter_outcome = waiter.await;
            crate::assert_with_log!(
                matches!(waiter_outcome, crate::types::Outcome::Ok(_)),
                "waiter task completes successfully",
                true,
                matches!(waiter_outcome, crate::types::Outcome::Ok(_))
            );
            let crate::types::Outcome::Ok(waiter_id) = waiter_outcome else {
                unreachable!("validated successful waiter outcome");
            };

            (holder_id, waiter_id, pool.stats())
        });

    crate::assert_with_log!(
        holder_id == waiter_id,
        "waiter reuses returned connection",
        holder_id,
        waiter_id
    );
    crate::assert_with_log!(
        final_stats.total_creates == 1,
        "contention path creates only one connection",
        1,
        final_stats.total_creates
    );
    crate::assert_with_log!(
        final_stats.idle == 1,
        "connection returns to idle pool after both tasks",
        1,
        final_stats.idle
    );
    crate::assert_with_log!(
        final_stats.active == 0,
        "contention path leaves no active leases",
        0,
        final_stats.active
    );
    crate::assert_with_log!(
        result_checkpoints.lock().len() == 4,
        "lab runtime emits contention checkpoints",
        4,
        result_checkpoints.lock().len()
    );
    crate::assert_with_log!(
        runtime.is_quiescent(),
        "lab runtime reaches quiescence after pool contention",
        true,
        runtime.is_quiescent()
    );

    crate::test_complete!("async_pool_contention_retries_under_lab_runtime");
}

#[test]
fn async_get_waits_for_returned_capacity_without_retry() {
    init_test("async_get_waits_for_returned_capacity_without_retry");
    let pool = Arc::new(AsyncDbPool::new(
        AsyncTestManager::new(),
        DbPoolConfig::with_max_size(1).validate_on_checkout(false),
    ));
    let cx = Cx::for_testing();
    let holder = block_on(pool.get(&cx)).expect("holder acquires the only slot");
    let holder_id = holder.id;
    let waiter_started = Arc::new(AtomicBool::new(false));
    let waiter_finished = Arc::new(AtomicBool::new(false));

    let waiter_pool = Arc::clone(&pool);
    let waiter_started_thread = Arc::clone(&waiter_started);
    let waiter_finished_thread = Arc::clone(&waiter_finished);
    let waiter = std::thread::spawn(move || {
        let cx = Cx::for_testing();
        waiter_started_thread.store(true, Ordering::SeqCst);
        let lease = block_on(waiter_pool.get(&cx))
            .expect("direct async get should wait for returned capacity");
        let waiter_id = lease.id;
        lease.return_to_pool();
        waiter_finished_thread.store(true, Ordering::SeqCst);
        waiter_id
    });

    while !waiter_started.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(Duration::from_millis(25));
    assert!(
        !waiter_finished.load(Ordering::SeqCst),
        "direct async get should not fail fast or acquire while the only slot is held"
    );

    holder.return_to_pool();
    let waiter_id = waiter.join().expect("waiter thread should not panic");
    assert_eq!(
        holder_id, waiter_id,
        "direct waiter should reuse the returned connection"
    );

    let stats = pool.stats();
    assert_eq!(stats.total_creates, 1);
    assert_eq!(stats.idle, 1);
    assert_eq!(stats.active, 0);
    crate::test_complete!("async_get_waits_for_returned_capacity_without_retry");
}

#[test]
fn async_get_waiter_queue_admits_direct_waiters_fifo() {
    init_test("async_get_waiter_queue_admits_direct_waiters_fifo");

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Started(u8),
        Acquired(u8),
    }

    let pool = Arc::new(AsyncDbPool::new(
        AsyncTestManager::new(),
        DbPoolConfig::with_max_size(1).validate_on_checkout(false),
    ));
    let holder_cx = Cx::for_testing();
    let holder = block_on(pool.get(&holder_cx)).expect("holder acquires the only slot");
    let (events_tx, events_rx) = std::sync::mpsc::channel();
    let (release_first_tx, release_first_rx) = std::sync::mpsc::channel();

    let first_pool = Arc::clone(&pool);
    let first_events = events_tx.clone();
    let first = std::thread::spawn(move || {
        let cx = Cx::for_testing();
        first_events.send(Event::Started(1)).expect("send start");
        let lease = block_on(first_pool.get(&cx)).expect("first waiter acquires");
        first_events
            .send(Event::Acquired(1))
            .expect("send acquisition");
        release_first_rx.recv().expect("first release signal");
        lease.return_to_pool();
    });

    assert_eq!(
        events_rx
            .recv_timeout(Duration::from_millis(500))
            .expect("first waiter starts"),
        Event::Started(1)
    );
    std::thread::sleep(Duration::from_millis(20));

    let second_pool = Arc::clone(&pool);
    let second_events = events_tx.clone();
    let second = std::thread::spawn(move || {
        let cx = Cx::for_testing();
        second_events.send(Event::Started(2)).expect("send start");
        let lease = block_on(second_pool.get(&cx)).expect("second waiter acquires");
        second_events
            .send(Event::Acquired(2))
            .expect("send acquisition");
        lease.return_to_pool();
    });

    assert_eq!(
        events_rx
            .recv_timeout(Duration::from_millis(500))
            .expect("second waiter starts"),
        Event::Started(2)
    );

    holder.return_to_pool();
    assert_eq!(
        events_rx
            .recv_timeout(Duration::from_millis(500))
            .expect("first waiter acquires after holder returns"),
        Event::Acquired(1)
    );
    assert!(
        events_rx.recv_timeout(Duration::from_millis(50)).is_err(),
        "second waiter must not acquire while the first waiter still holds the slot"
    );

    release_first_tx.send(()).expect("release first waiter");
    assert_eq!(
        events_rx
            .recv_timeout(Duration::from_millis(500))
            .expect("second waiter acquires after first returns"),
        Event::Acquired(2)
    );

    first.join().expect("first waiter thread should finish");
    second.join().expect("second waiter thread should finish");
    let stats = pool.stats();
    assert_eq!(stats.total_creates, 1);
    assert_eq!(stats.idle, 1);
    assert_eq!(stats.active, 0);
    crate::test_complete!("async_get_waiter_queue_admits_direct_waiters_fifo");
}

#[test]
fn async_get_waiter_budget_exhaustion_returns_acquire_timeout() {
    init_test("async_get_waiter_budget_exhaustion_returns_acquire_timeout");
    let pool = AsyncDbPool::new(
        AsyncTestManager::new(),
        DbPoolConfig::with_max_size(1)
            .validate_on_checkout(false)
            .connection_timeout(Duration::from_millis(120)),
    );
    let holder_cx = Cx::for_testing();
    let holder = block_on(pool.get(&holder_cx)).expect("holder acquires the only slot");

    let waiter_cx = Cx::for_testing();
    let started = Instant::now();
    let outcome = block_on(pool.get(&waiter_cx));
    let elapsed = started.elapsed();

    let err = match outcome {
        Err(err) => err,
        Ok(_) => panic!("waiter must not acquire while the only slot is held"),
    };
    assert!(
        matches!(err, DbPoolError::AcquireTimeout),
        "exhausting the FIFO acquire budget must yield AcquireTimeout"
    );
    assert!(
        err.to_string().starts_with("[ASUP-E601]"),
        "AcquireTimeout Display must lead with the ASUP-E601 token, got: {err}"
    );
    assert!(
        elapsed >= Duration::from_millis(90),
        "acquire should wait close to the full budget before timing out, observed {elapsed:?}"
    );
    assert_eq!(
        pool.stats().total_timeouts,
        1,
        "budget exhaustion records exactly one acquire timeout"
    );

    holder.return_to_pool();
    crate::test_complete!("async_get_waiter_budget_exhaustion_returns_acquire_timeout");
}

#[test]
fn async_pool_dropped_parked_waiter_does_not_wedge_queue() {
    use std::future::Future;

    init_test("async_pool_dropped_parked_waiter_does_not_wedge_queue");
    let pool = AsyncDbPool::new(
        AsyncTestManager::new(),
        DbPoolConfig::with_max_size(1)
            .validate_on_checkout(false)
            .connection_timeout(Duration::from_millis(200)),
    );
    let holder_cx = Cx::for_testing();
    let holder = block_on(pool.get(&holder_cx)).expect("holder acquires the only slot");

    // Park a waiter, then hard-drop its future — no cooperative cleanup arm
    // (checkpoint / closed / timeout) ever runs, so only the RAII guard's
    // Drop can reap the queue entry.
    let waker = std::task::Waker::noop();
    let mut ctx = std::task::Context::from_waker(waker);
    let parked_cx = Cx::for_testing();
    {
        let mut parked = std::pin::pin!(pool.get(&parked_cx));
        assert!(
            parked.as_mut().poll(&mut ctx).is_pending(),
            "waiter parks while the only slot is held"
        );
        assert_eq!(
            pool.inner.lock().waiters.len(),
            1,
            "the parked waiter is registered in the FIFO queue"
        );
        // `parked` is dropped here without being polled again.
    }

    // Regression: before the guard, the dropped future left an uncancelled
    // waiter pinned at the FIFO front, wedging every later async acquire
    // pool-wide. The guard must remove it.
    assert_eq!(
        pool.inner.lock().waiters.len(),
        0,
        "dropping a parked waiter future must not orphan its queue entry",
    );

    // The pool is still usable: release the holder and a fresh acquire wins.
    holder.return_to_pool();
    let next_cx = Cx::for_testing();
    let next = block_on(pool.get(&next_cx))
        .expect("async acquisition must not be wedged by the dropped waiter");
    next.return_to_pool();
    crate::test_complete!("async_pool_dropped_parked_waiter_does_not_wedge_queue");
}

#[test]
fn async_pool_release_wakes_after_unlock_and_client_quota_release() {
    use std::future::Future;

    init_test("async_pool_release_wakes_after_unlock_and_client_quota_release");
    for (keep_on_check, discard) in [(true, false), (true, true), (false, false)] {
        let pool = Arc::new(AsyncDbPool::new(
            ResettingAsyncManager::new(keep_on_check, true, false),
            DbPoolConfig::with_max_size(1).max_connections_per_client(Some(1)),
        ));
        let cx = Cx::for_testing();
        let holder = block_on(pool.get_for_client(&cx, "client")).expect("holder");
        let waiter = queued_pool_waiter(&pool);
        let probe = PoolWakeProbe::new(&pool, false);
        let waker = std::task::Waker::from(Arc::clone(&probe));
        let mut task_cx = std::task::Context::from_waker(&waker);
        let mut notified = Box::pin(waiter.notify.notified());
        assert!(notified.as_mut().poll(&mut task_cx).is_pending());

        if discard {
            holder.discard();
        } else {
            holder.return_to_pool();
        }

        probe.assert_woken_unlocked();
        {
            let observations = probe.observations.lock();
            let (stats, clients, closed) = &observations[0];
            let retained = usize::from(keep_on_check && !discard);
            assert_eq!(stats.total, retained);
            assert_eq!(stats.idle, retained);
            assert_eq!(stats.pending_waiters, 1);
            assert_eq!(*clients, 0, "the callback observes the released quota");
            assert!(!*closed);
        }
        assert!(waiter.ready.load(Ordering::Acquire));
        assert!(notified.as_mut().poll(&mut task_cx).is_ready());
        pool.cancel_async_pool_waiter(&waiter);
        block_on(pool.get_for_client(&cx, "client"))
            .expect("released client quota is reusable")
            .return_to_pool();
    }
    crate::test_complete!("async_pool_release_wakes_after_unlock_and_client_quota_release");
}

#[test]
fn async_pool_resize_and_cancel_handoff_wake_after_unlock() {
    use std::future::Future;

    init_test("async_pool_resize_and_cancel_handoff_wake_after_unlock");
    let pool = Arc::new(AsyncDbPool::new(
        AsyncTestManager::new(),
        DbPoolConfig::with_max_size(2).validate_on_checkout(false),
    ));
    assert_eq!(pool.set_max_size(1), 1);
    let cx = Cx::for_testing();
    let holder = block_on(pool.get(&cx)).expect("holder");
    let first = queued_pool_waiter(&pool);
    let second = queued_pool_waiter(&pool);
    let first_probe = PoolWakeProbe::new(&pool, false);
    let second_probe = PoolWakeProbe::new(&pool, false);
    let first_waker = std::task::Waker::from(Arc::clone(&first_probe));
    let second_waker = std::task::Waker::from(Arc::clone(&second_probe));
    let mut first_cx = std::task::Context::from_waker(&first_waker);
    let mut second_cx = std::task::Context::from_waker(&second_waker);
    let mut first_notified = Box::pin(first.notify.notified());
    let mut second_notified = Box::pin(second.notify.notified());
    assert!(first_notified.as_mut().poll(&mut first_cx).is_pending());
    assert!(second_notified.as_mut().poll(&mut second_cx).is_pending());

    assert_eq!(pool.set_max_size(2), 2);
    first_probe.assert_woken_unlocked();
    assert_eq!(second_probe.wakes.load(Ordering::SeqCst), 0);
    assert!(first.ready.load(Ordering::Acquire));
    assert!(!second.ready.load(Ordering::Acquire));
    assert!(first_notified.as_mut().poll(&mut first_cx).is_ready());

    // The chosen caller disappears before taking its turn. Its guard must
    // pass that turn to the next queued caller, outside the pool mutex.
    drop(AsyncWaiterGuard {
        pool: &pool,
        slot: Some(Arc::clone(&first)),
    });
    second_probe.assert_woken_unlocked();
    assert!(second.ready.load(Ordering::Acquire));
    assert_eq!(second_probe.observations.lock()[0].0.pending_waiters, 1);
    assert!(second_notified.as_mut().poll(&mut second_cx).is_ready());
    pool.cancel_async_pool_waiter(&second);
    holder.return_to_pool();
    assert_eq!(pool.stats().pending_waiters, 0);
    crate::test_complete!("async_pool_resize_and_cancel_handoff_wake_after_unlock");
}

#[test]
fn async_pool_checkout_handoff_wakes_after_unlock() {
    use std::future::Future;
    use std::task::Poll;

    init_test("async_pool_checkout_handoff_wakes_after_unlock");
    for for_client in [false, true] {
        let pool = Arc::new(AsyncDbPool::new(
            AsyncTestManager::new(),
            DbPoolConfig::with_max_size(2).validate_on_checkout(false),
        ));
        let cx = Cx::for_testing();
        let first_holder = block_on(pool.get(&cx)).expect("first holder");
        let second_holder = block_on(pool.get(&cx)).expect("second holder");
        let mut first = Box::pin(async {
            if for_client {
                pool.get_for_client(&cx, "client").await
            } else {
                pool.get(&cx).await
            }
        });
        let mut noop_cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(first.as_mut().poll(&mut noop_cx).is_pending());

        let second = queued_pool_waiter(&pool);
        let probe = PoolWakeProbe::new(&pool, false);
        let waker = std::task::Waker::from(Arc::clone(&probe));
        let mut task_cx = std::task::Context::from_waker(&waker);
        let mut notified = Box::pin(second.notify.notified());
        assert!(notified.as_mut().poll(&mut task_cx).is_pending());
        first_holder.return_to_pool();
        second_holder.return_to_pool();
        assert_eq!(probe.wakes.load(Ordering::SeqCst), 0);

        let first_lease = match first.as_mut().poll(&mut noop_cx) {
            Poll::Ready(Ok(lease)) => lease,
            Poll::Ready(Err(err)) => panic!("first waiter failed: {err}"),
            Poll::Pending => panic!("first waiter was not granted its turn"),
        };
        probe.assert_woken_unlocked();
        {
            let observations = probe.observations.lock();
            let (stats, clients, _) = &observations[0];
            assert_eq!(stats.total, 2);
            assert_eq!(stats.idle, 1);
            assert_eq!(stats.pending_waiters, 1);
            assert_eq!(*clients, usize::from(for_client));
        }
        assert!(notified.as_mut().poll(&mut task_cx).is_ready());
        pool.cancel_async_pool_waiter(&second);
        let second_lease = block_on(pool.get(&cx)).expect("remaining idle connection");
        assert_ne!(first_lease.id, second_lease.id);
        first_lease.return_to_pool();
        second_lease.return_to_pool();
        assert_eq!(pool.stats().idle, 2);
    }
    crate::test_complete!("async_pool_checkout_handoff_wakes_after_unlock");
}

#[test]
fn async_pool_dropped_admission_wakes_after_capacity_and_quota_release() {
    use std::future::Future;

    init_test("async_pool_dropped_admission_wakes_after_capacity_and_quota_release");
    for validating in [false, true] {
        let manager = ControlledAsyncPoolManager::new(Outcome::Ok(()));
        manager.pause_connect.store(!validating, Ordering::SeqCst);
        manager.pause_validation.store(validating, Ordering::SeqCst);
        let pool = Arc::new(AsyncDbPool::new(
            manager,
            DbPoolConfig::with_max_size(1).max_connections_per_client(Some(1)),
        ));
        let cx = Cx::for_testing();
        if validating {
            block_on(pool.get_for_client(&cx, "client"))
                .expect("seed idle connection")
                .return_to_pool();
        }
        let mut pending = Box::pin(pool.get_for_client(&cx, "client"));
        let mut noop_cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(pending.as_mut().poll(&mut noop_cx).is_pending());
        assert_eq!(pool.stats().total, 1);

        let waiter = queued_pool_waiter(&pool);
        let probe = PoolWakeProbe::new(&pool, false);
        let waker = std::task::Waker::from(Arc::clone(&probe));
        let mut task_cx = std::task::Context::from_waker(&waker);
        let mut notified = Box::pin(waiter.notify.notified());
        assert!(notified.as_mut().poll(&mut task_cx).is_pending());
        drop(pending);

        probe.assert_woken_unlocked();
        {
            let observations = probe.observations.lock();
            let (stats, clients, _) = &observations[0];
            assert_eq!(stats.total, 0);
            assert_eq!(stats.pending_waiters, 1);
            assert_eq!(stats.total_discards, u64::from(validating));
            assert_eq!(*clients, 0);
        }
        assert!(notified.as_mut().poll(&mut task_cx).is_ready());
        pool.cancel_async_pool_waiter(&waiter);
        pool.manager.pause_connect.store(false, Ordering::SeqCst);
        pool.manager.pause_validation.store(false, Ordering::SeqCst);
        block_on(pool.get_for_client(&cx, "client"))
            .expect("abandoned admission released its slot and client quota")
            .return_to_pool();
    }
    crate::test_complete!("async_pool_dropped_admission_wakes_after_capacity_and_quota_release");
}

#[test]
fn async_pool_close_wakes_every_waiter_after_unlock_despite_callback_panics() {
    use std::future::Future;

    init_test("async_pool_close_wakes_every_waiter_after_unlock_despite_callback_panics");
    let pool = Arc::new(AsyncDbPool::new(
        AsyncTestManager::new(),
        DbPoolConfig::with_max_size(2).validate_on_checkout(false),
    ));
    let cx = Cx::for_testing();
    let holder = block_on(pool.get(&cx)).expect("checked-out connection");
    block_on(pool.get(&cx))
        .expect("idle connection")
        .return_to_pool();

    let waiters = [
        queued_pool_waiter(&pool),
        queued_pool_waiter(&pool),
        queued_pool_waiter(&pool),
    ];
    let probes = [
        PoolWakeProbe::new(&pool, true),
        PoolWakeProbe::new(&pool, false),
        PoolWakeProbe::new(&pool, true),
    ];
    let wakers: Vec<_> = probes
        .iter()
        .map(|probe| std::task::Waker::from(Arc::clone(probe)))
        .collect();
    let mut notifications: Vec<_> = waiters
        .iter()
        .map(|waiter| Box::pin(waiter.notify.notified()))
        .collect();
    for (notification, waker) in notifications.iter_mut().zip(&wakers) {
        let mut task_cx = std::task::Context::from_waker(waker);
        assert!(notification.as_mut().poll(&mut task_cx).is_pending());
    }

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pool.close()));
    assert!(
        result.is_ok(),
        "notification panics must not interrupt close"
    );
    for probe in &probes {
        probe.assert_woken_unlocked();
        let observations = probe.observations.lock();
        let (stats, clients, closed) = &observations[0];
        assert_eq!(stats.total, 1, "the checked-out connection still counts");
        assert_eq!(stats.idle, 0);
        assert_eq!(stats.pending_waiters, 0, "close detached the whole queue");
        assert_eq!(*clients, 0);
        assert!(*closed, "the callback can re-enter is_closed");
    }
    for (notification, waker) in notifications.iter_mut().zip(&wakers) {
        let mut task_cx = std::task::Context::from_waker(waker);
        assert!(notification.as_mut().poll(&mut task_cx).is_ready());
    }
    assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 1);
    holder.return_to_pool();
    assert_eq!(pool.stats().total, 0);
    assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 2);
    crate::test_complete!(
        "async_pool_close_wakes_every_waiter_after_unlock_despite_callback_panics"
    );
}

#[test]
fn pool_with_manager() {
    init_test("pool_with_manager");
    let pool = DbPool::with_manager(TestManager::new());
    assert_eq!(pool.config().max_size, 10);
    crate::test_complete!("pool_with_manager");
}

#[test]
fn pool_debug() {
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());
    let dbg = format!("{pool:?}");
    assert!(dbg.contains("DbPool"));
    assert!(dbg.contains("max_size"));
    assert!(dbg.contains("stats"));
    assert!(dbg.contains("total_acquisitions: 0"));
}

#[test]
fn async_pool_debug() {
    let pool = AsyncDbPool::new(AsyncTestManager::new(), DbPoolConfig::default());
    let dbg = format!("{pool:?}");
    assert!(dbg.contains("AsyncDbPool"));
    assert!(dbg.contains("stats"));
    assert!(dbg.contains("total_acquisitions: 0"));
}

#[test]
fn async_pool_debug_reports_live_counter_values() {
    init_test("async_pool_debug_reports_live_counter_values");
    let pool = AsyncDbPool::new(AsyncTestManager::new(), DbPoolConfig::default());
    let cx = Cx::for_testing();
    let _conn = block_on(pool.get(&cx)).expect("async pool get should succeed");

    let dbg = format!("{pool:?}");
    assert!(dbg.contains("total_acquisitions: 1"));
    assert!(dbg.contains("total_creates: 1"));
    assert!(dbg.contains("total_discards: 0"));
    crate::test_complete!("async_pool_debug_reports_live_counter_values");
}

// ================================================================
// Get / return
// ================================================================

#[test]
fn get_creates_connection() {
    init_test("get_creates_connection");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());
    let conn = pool.get().unwrap();
    assert_eq!(conn.id, 1);

    let stats = pool.stats();
    assert_eq!(stats.active, 1);
    assert_eq!(stats.total, 1);
    assert_eq!(stats.total_creates, 1);
    crate::test_complete!("get_creates_connection");
}

#[test]
fn return_on_drop() {
    init_test("return_on_drop");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());

    {
        let _conn = pool.get().unwrap();
        assert_eq!(pool.stats().active, 1);
    }
    // Connection returned on drop.
    assert_eq!(pool.stats().idle, 1);
    assert_eq!(pool.stats().active, 0);
    crate::test_complete!("return_on_drop");
}

#[test]
fn explicit_return() {
    init_test("explicit_return");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());

    let conn = pool.get().unwrap();
    conn.return_to_pool();
    assert_eq!(pool.stats().idle, 1);
    assert_eq!(pool.stats().active, 0);
    crate::test_complete!("explicit_return");
}

#[test]
fn reuse_idle_connection() {
    init_test("reuse_idle_connection");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());

    // First checkout creates.
    let conn1 = pool.get().unwrap();
    let id1 = conn1.id;
    conn1.return_to_pool();

    // Second checkout reuses.
    let conn2 = pool.get().unwrap();
    assert_eq!(conn2.id, id1);
    assert_eq!(pool.stats().total_creates, 1);
    crate::test_complete!("reuse_idle_connection");
}

#[test]
fn mr_idle_return_order_preserves_capacity_bounds() {
    init_test("mr_idle_return_order_preserves_capacity_bounds");
    const MAX_SIZE: usize = 3;
    let config = DbPoolConfig::with_max_size(MAX_SIZE).validate_on_checkout(false);
    let return_orders = [
        [0usize, 1usize, 2usize],
        [2usize, 1usize, 0usize],
        [1usize, 2usize, 0usize],
    ];
    let mut final_snapshots = Vec::new();

    for order in return_orders {
        let pool = DbPool::new(TestManager::new(), config.clone());
        let mut leases = (0..MAX_SIZE)
            .map(|_| Some(pool.get().expect("acquire within pool capacity")))
            .collect::<Vec<_>>();

        for (step, index) in order.into_iter().enumerate() {
            leases[index]
                .take()
                .expect("lease should still be checked out")
                .return_to_pool();

            let stats = pool.stats();
            assert_eq!(stats.idle, step + 1);
            assert_eq!(stats.total, MAX_SIZE);
            assert_eq!(stats.active + stats.idle, stats.total);
            assert!(
                stats.idle <= stats.max_size,
                "idle connections must remain bounded by capacity"
            );
        }

        final_snapshots.push(db_pool_inventory_snapshot(&pool.stats()));
    }

    assert!(
        final_snapshots.windows(2).all(|pair| pair[0] == pair[1]),
        "return order should not change the final idle inventory snapshot"
    );
    crate::test_complete!("mr_idle_return_order_preserves_capacity_bounds");
}

// ================================================================
// Capacity limits
// ================================================================

#[test]
fn max_size_enforced() {
    init_test("max_size_enforced");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::with_max_size(2));

    let _c1 = pool.get().unwrap();
    let _c2 = pool.get().unwrap();

    let result = pool.get();
    assert!(matches!(result, Err(DbPoolError::Full)));
    crate::test_complete!("max_size_enforced");
}

#[test]
fn capacity_frees_on_return() {
    init_test("capacity_frees_on_return");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::with_max_size(1));

    let conn = pool.get().unwrap();
    conn.return_to_pool();

    // Can get another one now.
    let _conn2 = pool.get().unwrap();
    crate::test_complete!("capacity_frees_on_return");
}

// ================================================================
// Discard
// ================================================================

#[test]
fn discard_removes_from_pool() {
    init_test("discard_removes_from_pool");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::with_max_size(2));

    let conn = pool.get().unwrap();
    conn.discard();

    // Total should decrease.
    assert_eq!(pool.stats().total, 0);
    assert_eq!(pool.stats().total_discards, 1);
    assert_eq!(pool.manager.disconnects(), 1);
    crate::test_complete!("discard_removes_from_pool");
}

/// br-asupersync-5bv5sr: PooledConnection::Drop must consult
/// `ConnectionManager::release_check` and route the connection to
/// `disconnect()` (NOT the idle pool) when release_check returns
/// false. This is the cross-user transaction-state-leak defense:
/// a backend that detects an open transaction or poisoned protocol
/// state at release time signals "discard" so the next acquire
/// gets a fresh connection rather than inheriting the prior
/// caller's half-state.
#[test]
fn drop_routes_unhealthy_to_discard_via_release_check() {
    init_test("drop_routes_unhealthy_to_discard_via_release_check");

    struct UnhealthyOnReleaseManager {
        inner: TestManager,
        // Set to true to make every release_check return false.
        unhealthy: Arc<AtomicBool>,
    }

    impl ConnectionManager for UnhealthyOnReleaseManager {
        type Connection = TestConnection;
        type Error = TestError;

        fn connect(&self) -> Result<Self::Connection, Self::Error> {
            self.inner.connect()
        }

        fn is_valid(&self, conn: &Self::Connection) -> bool {
            self.inner.is_valid(conn)
        }

        fn release_check(&self, _conn: &mut Self::Connection) -> bool {
            // Inverted: false means "don't reuse — discard".
            !self.unhealthy.load(Ordering::SeqCst)
        }

        fn disconnect(&self, conn: Self::Connection) {
            self.inner.disconnect(conn);
        }
    }

    let unhealthy = Arc::new(AtomicBool::new(false));
    let manager = UnhealthyOnReleaseManager {
        inner: TestManager::new(),
        unhealthy: unhealthy.clone(),
    };
    let pool = DbPool::new(manager, DbPoolConfig::with_max_size(2));

    // Healthy path: release_check returns true, conn returns to pool.
    {
        let _conn = pool.get().unwrap();
    }
    assert_eq!(
        pool.stats().idle,
        1,
        "healthy connection must return to idle pool"
    );
    assert_eq!(
        pool.stats().total_discards,
        0,
        "healthy drop must NOT discard"
    );

    // Mark all subsequent releases as unhealthy. Acquire the idle
    // connection and drop it — it should be discarded, not returned.
    unhealthy.store(true, Ordering::SeqCst);
    {
        let _conn = pool.get().unwrap();
    }
    assert_eq!(
        pool.stats().idle,
        0,
        "unhealthy drop must remove from idle pool"
    );
    assert_eq!(
        pool.stats().total_discards,
        1,
        "unhealthy drop must increment discards"
    );
    assert_eq!(
        pool.stats().total,
        0,
        "unhealthy drop must decrement total connection count"
    );

    crate::test_complete!("drop_routes_unhealthy_to_discard_via_release_check");
}

/// br-asupersync-db-pool-drop-unhealthy-double-decrement-b18gr5: dropping an
/// unhealthy connection (release_check=false → safe_discard) must decrement
/// the per-client quota EXACTLY ONCE. The buggy code decremented inline AND
/// again inside safe_discard_connection, so a client holding 2 connections
/// dropped to 0 after releasing one (over-count → premature entry removal /
/// quota corruption).
#[test]
fn drop_unhealthy_decrements_client_quota_exactly_once() {
    init_test("drop_unhealthy_decrements_client_quota_exactly_once");

    struct UnhealthyOnReleaseManager {
        inner: TestManager,
        unhealthy: Arc<AtomicBool>,
    }

    impl ConnectionManager for UnhealthyOnReleaseManager {
        type Connection = TestConnection;
        type Error = TestError;

        fn connect(&self) -> Result<Self::Connection, Self::Error> {
            self.inner.connect()
        }

        fn is_valid(&self, conn: &Self::Connection) -> bool {
            self.inner.is_valid(conn)
        }

        fn release_check(&self, _conn: &mut Self::Connection) -> bool {
            !self.unhealthy.load(Ordering::SeqCst)
        }

        fn disconnect(&self, conn: Self::Connection) {
            self.inner.disconnect(conn);
        }
    }

    let unhealthy = Arc::new(AtomicBool::new(false));
    let manager = UnhealthyOnReleaseManager {
        inner: TestManager::new(),
        unhealthy: unhealthy.clone(),
    };
    // Default max_connections_per_client = 3, so one client may hold 2.
    let pool = DbPool::new(manager, DbPoolConfig::with_max_size(4));
    let client = "client-a";
    let client_count = || {
        pool.inner
            .lock()
            .client_connections
            .get(client)
            .copied()
            .unwrap_or(0)
    };

    // Hold TWO connections for the same client at once.
    let c1 = pool.get_for_client(client).expect("acquire 1");
    let c2 = pool.get_for_client(client).expect("acquire 2");
    assert_eq!(client_count(), 2, "client should hold 2 connections");

    // Unhealthy release routes the drop through safe_discard_connection
    // (disconnect succeeds). Releasing ONE must drop the quota 2 -> 1.
    unhealthy.store(true, Ordering::SeqCst);
    drop(c2);
    assert_eq!(
        client_count(),
        1,
        "unhealthy drop must decrement the client quota exactly once \
             (regression: the double-decrement bug dropped it to 0)"
    );

    // Releasing the survivor drops 1 -> 0 and removes the entry.
    drop(c1);
    assert_eq!(client_count(), 0, "last connection released");

    crate::test_complete!("drop_unhealthy_decrements_client_quota_exactly_once");
}

/// br-asupersync-5bv5sr: default release_check returns true, so
/// existing ConnectionManager implementations that DO NOT override
/// release_check observe the legacy return-to-pool behavior. This
/// is the non-breaking-change guarantee.
#[test]
fn drop_default_release_check_preserves_legacy_return_to_pool() {
    init_test("drop_default_release_check_preserves_legacy_return_to_pool");
    // Plain TestManager — does NOT override release_check.
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::with_max_size(2));
    {
        let _conn = pool.get().unwrap();
    }
    assert_eq!(
        pool.stats().idle,
        1,
        "default release_check=true must return-to-pool as before"
    );
    assert_eq!(pool.stats().total_discards, 0);
    crate::test_complete!("drop_default_release_check_preserves_legacy_return_to_pool");
}

// ================================================================
// Health check / validation
// ================================================================

#[test]
fn validation_on_checkout_rejects_invalid() {
    init_test("validation_on_checkout_rejects_invalid");
    let manager = TestManager::new();
    let pool = DbPool::new(manager, DbPoolConfig::default());

    // Get and return a connection.
    let conn = pool.get().unwrap();
    conn.return_to_pool();
    assert_eq!(pool.stats().idle, 1);

    // Invalidate all connections.
    pool.manager.set_valid(false);

    // Next get should discard the invalid one and create a new one.
    // But creation also creates an invalid conn — is_valid is checked on checkout,
    // new connections are not checked.
    pool.manager.set_valid(true); // New connections are valid again.
    pool.manager.set_valid(false); // But the idle one is still invalid.

    // Actually: set_valid affects all conns since they share the Arc<AtomicBool>.
    // Let's test differently: make the idle conn invalid, then make new ones valid.
    // Since they all share the same Arc, we need a different approach.
    // Instead: just verify the validation failure counter increases.
    pool.manager.set_valid(false);
    let _result = pool.get();
    // The idle one gets rejected (validation failure), then a new one is created.
    assert_eq!(pool.stats().total_validation_failures, 1);
    crate::test_complete!("validation_on_checkout_rejects_invalid");
}

#[test]
fn no_validation_when_disabled() {
    init_test("no_validation_when_disabled");
    let manager = TestManager::new();
    let config = DbPoolConfig::default().validate_on_checkout(false);
    let pool = DbPool::new(manager, config);

    let conn = pool.get().unwrap();
    conn.return_to_pool();

    pool.manager.set_valid(false);

    // Should still succeed (no validation).
    let conn2 = pool.get().unwrap();
    assert_eq!(pool.stats().total_validation_failures, 0);
    drop(conn2);
    crate::test_complete!("no_validation_when_disabled");
}

// ================================================================
// Connection failure
// ================================================================

#[test]
fn connect_failure_returns_error() {
    init_test("connect_failure_returns_error");
    let manager = TestManager::new();
    manager.set_fail_connect(true);
    let pool = DbPool::new(manager, DbPoolConfig::default());

    let result = pool.get();
    assert!(matches!(result, Err(DbPoolError::Connect(_))));
    assert_eq!(pool.stats().total, 0);
    crate::test_complete!("connect_failure_returns_error");
}

#[test]
fn connect_failure_doesnt_leak_capacity() {
    init_test("connect_failure_doesnt_leak_capacity");
    let manager = TestManager::new();
    let pool = DbPool::new(manager, DbPoolConfig::with_max_size(2));

    pool.manager.set_fail_connect(true);
    let _ = pool.get(); // Fails
    let _ = pool.get(); // Fails

    pool.manager.set_fail_connect(false);
    // Should still be able to get — capacity wasn't leaked.
    let _c1 = pool.get().unwrap();
    let _c2 = pool.get().unwrap();
    crate::test_complete!("connect_failure_doesnt_leak_capacity");
}

// ================================================================
// Close
// ================================================================

#[test]
fn close_rejects_new_gets() {
    init_test("close_rejects_new_gets");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());
    pool.close();
    assert!(pool.is_closed());

    let result = pool.get();
    assert!(matches!(result, Err(DbPoolError::Closed)));
    crate::test_complete!("close_rejects_new_gets");
}

#[test]
fn close_drains_idle() {
    init_test("close_drains_idle");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());

    let conn = pool.get().unwrap();
    conn.return_to_pool();
    assert_eq!(pool.stats().idle, 1);

    pool.close();
    assert_eq!(pool.stats().idle, 0);
    assert_eq!(pool.manager.disconnects(), 1);
    assert_eq!(pool.stats().total_discards, 1);
    crate::test_complete!("close_drains_idle");
}

#[test]
fn mr_drop_matches_close_for_idle_cleanup() {
    init_test("mr_drop_matches_close_for_idle_cleanup");
    let config = DbPoolConfig::with_max_size(2).validate_on_checkout(false);

    let close_manager = TestManager::new();
    let close_observer = close_manager.clone();
    let close_snapshot = {
        let pool = DbPool::new(close_manager, config.clone());
        let first = pool.get().expect("first checkout should succeed");
        let second = pool.get().expect("second checkout should succeed");
        first.return_to_pool();
        second.return_to_pool();
        assert_eq!(pool.stats().idle, 2, "two returned connections go idle");
        pool.close();
        db_pool_inventory_snapshot(&pool.stats())
    };

    let drop_manager = TestManager::new();
    let drop_observer = drop_manager.clone();
    {
        let pool = DbPool::new(drop_manager, config.clone());
        let first = pool.get().expect("first checkout should succeed");
        let second = pool.get().expect("second checkout should succeed");
        first.return_to_pool();
        second.return_to_pool();
        assert_eq!(pool.stats().idle, 2, "two returned connections go idle");
    }

    assert_eq!(
        close_snapshot,
        json!({
            "idle": 0,
            "active": 0,
            "total": 0,
            "max_size": 2,
        }),
        "close must synchronously drain idle inventory"
    );
    assert_eq!(close_observer.disconnects(), 2);
    assert_eq!(
        drop_observer.disconnects(),
        close_observer.disconnects(),
        "dropping a pool with only idle connections should match explicit close cleanup"
    );
    crate::test_complete!("mr_drop_matches_close_for_idle_cleanup");
}

#[test]
fn close_discards_returned_connections() {
    init_test("close_discards_returned_connections");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());

    let conn = pool.get().unwrap();
    pool.close();

    // Return after close → disconnected.
    conn.return_to_pool();
    assert_eq!(pool.stats().total, 0);
    assert_eq!(pool.manager.disconnects(), 1);
    assert_eq!(pool.stats().total_discards, 1);
    crate::test_complete!("close_discards_returned_connections");
}

// ================================================================
// try_get
// ================================================================

#[test]
fn try_get_success() {
    init_test("try_get_success");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());
    let conn = pool.try_get();
    assert!(conn.is_some());
    crate::test_complete!("try_get_success");
}

#[test]
fn try_get_when_full() {
    init_test("try_get_when_full");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::with_max_size(1));
    let _held = pool.get().unwrap();
    assert!(pool.try_get().is_none());
    crate::test_complete!("try_get_when_full");
}

// ================================================================
// Warm-up
// ================================================================

#[test]
fn warm_up_creates_connections() {
    init_test("warm_up_creates_connections");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default().min_idle(3));
    let created = pool.warm_up();
    assert_eq!(created, 3);
    assert_eq!(pool.stats().idle, 3);
    assert_eq!(pool.stats().total, 3);
    crate::test_complete!("warm_up_creates_connections");
}

#[test]
fn concurrent_warm_up_fills_only_the_missing_idle_slots() {
    use std::sync::Barrier;

    struct PausingConnect {
        first: AtomicBool,
        entered: Barrier,
        resume: Barrier,
    }

    impl ConnectionManager for PausingConnect {
        type Connection = ();
        type Error = TestError;

        fn connect(&self) -> Result<(), TestError> {
            if self.first.swap(false, Ordering::SeqCst) {
                self.entered.wait();
                self.resume.wait();
            }
            Ok(())
        }

        fn is_valid(&self, _conn: &()) -> bool {
            true
        }
    }

    let pool = DbPool::new(
        PausingConnect {
            first: AtomicBool::new(true),
            entered: Barrier::new(2),
            resume: Barrier::new(2),
        },
        DbPoolConfig::with_max_size(4).min_idle(2),
    );
    std::thread::scope(|scope| {
        let first = scope.spawn(|| pool.warm_up());
        pool.manager.entered.wait();
        let second = pool.warm_up();
        pool.manager.resume.wait();
        assert_eq!(first.join().unwrap(), 1);
        assert_eq!(second, 1);
    });
    assert_eq!(pool.stats().idle, 2);
    assert_eq!(pool.warm_up(), 0);
    let _checked_out = pool.get().unwrap();
    assert_eq!(pool.warm_up(), 1);
    assert_eq!(pool.stats().idle, 2);
}

#[test]
fn warm_up_respects_max_size() {
    init_test("warm_up_respects_max_size");
    let pool = DbPool::new(
        TestManager::new(),
        DbPoolConfig::with_max_size(2).min_idle(5),
    );
    let created = pool.warm_up();
    assert_eq!(created, 2);
    assert_eq!(pool.stats().total, 2);
    crate::test_complete!("warm_up_respects_max_size");
}

mod async_maintenance_tests {
    use super::*;
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{RegionId, TaskId};
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    fn virtual_owner() -> (Cx, Arc<VirtualClock>, TimerDriverHandle) {
        let clock = Arc::new(VirtualClock::new());
        let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let cx = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 0),
            Budget::INFINITE,
            None,
            None,
            None,
            Some(driver.clone()),
            None,
        );
        (cx, clock, driver)
    }

    fn assert_no_pending<M: AsyncConnectionManager>(pool: &AsyncDbPool<M>, cx: &Cx) {
        assert_eq!(pool.inner.lock().warming, 0);
        assert_eq!(pool.activity.load(Ordering::Acquire), 0);
        assert!(pool.inner.lock().client_connections.is_empty());
        assert!(cx.inner.read().cancel_waker_registrations.is_empty());
    }

    #[test]
    fn warm_up_fills_only_missing_idle_connections_and_respects_capacity() {
        let cx = Cx::for_testing();
        let pool = AsyncDbPool::new(
            AsyncTestManager::new(),
            DbPoolConfig::with_max_size(4).min_idle(2),
        );
        assert!(matches!(block_on(pool.warm_up(&cx)), Outcome::Ok(2)));
        assert!(matches!(block_on(pool.warm_up(&cx)), Outcome::Ok(0)));
        assert_eq!(pool.stats().total_acquisitions, 0);
        let held = block_on(pool.get(&cx)).expect("borrow a warmed connection");
        assert_eq!(pool.set_max_size(2), 2);
        assert!(matches!(block_on(pool.warm_up(&cx)), Outcome::Ok(0)));
        assert_eq!((pool.stats().total, pool.stats().idle), (2, 1));
        assert_eq!(pool.set_max_size(4), 4);
        assert!(matches!(block_on(pool.warm_up(&cx)), Outcome::Ok(1)));
        assert_eq!((pool.stats().total, pool.stats().idle), (3, 2));
        held.return_to_pool();
        assert!(matches!(block_on(pool.warm_up(&cx)), Outcome::Ok(0)));
        assert_eq!(pool.stats().total_creates, 3);
        assert_eq!(pool.stats().total_acquisitions, 1);
        assert_no_pending(&pool, &cx);

        let capped = AsyncDbPool::new(
            AsyncTestManager::new(),
            DbPoolConfig::with_max_size(2).min_idle(5),
        );
        assert!(matches!(block_on(capped.warm_up(&cx)), Outcome::Ok(2)));
        assert_eq!(capped.stats().total, 2);
        capped.close();
        assert!(matches!(
            block_on(capped.warm_up(&cx)),
            Outcome::Err(DbPoolError::Closed)
        ));
        assert_eq!(capped.manager.creates.load(Ordering::SeqCst), 2);
        assert_no_pending(&capped, &cx);
    }

    #[test]
    fn concurrent_warm_ups_reserve_only_the_missing_idle_slots() {
        let pool = AsyncDbPool::new(
            ControlledAsyncPoolManager::new(Outcome::Ok(())),
            DbPoolConfig::with_max_size(4).min_idle(2),
        );
        pool.manager.pause_connect.store(true, Ordering::SeqCst);
        let cx = Cx::for_testing();
        let mut first = Box::pin(pool.warm_up(&cx));
        let mut second = Box::pin(pool.warm_up(&cx));
        let mut task = Context::from_waker(Waker::noop());
        assert!(first.as_mut().poll(&mut task).is_pending());
        assert!(second.as_mut().poll(&mut task).is_pending());
        assert_eq!(pool.inner.lock().warming, 2);
        assert_eq!(pool.stats().total, 2);
        assert!(matches!(block_on(pool.warm_up(&cx)), Outcome::Ok(0)));
        assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 2);
        pool.manager.pause_connect.store(false, Ordering::SeqCst);
        assert!(matches!(
            first.as_mut().poll(&mut task),
            Poll::Ready(Outcome::Ok(1))
        ));
        assert!(matches!(
            second.as_mut().poll(&mut task),
            Poll::Ready(Outcome::Ok(1))
        ));
        assert_eq!((pool.stats().total, pool.stats().idle), (2, 2));
        assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 2);
        assert_no_pending(&pool, &cx);
    }

    #[test]
    fn warm_up_completion_and_drop_both_preserve_fifo_borrower_priority() {
        for drop_warm_up in [false, true] {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(Outcome::Ok(())),
                DbPoolConfig::with_max_size(1).min_idle(1),
            );
            pool.manager.pause_connect.store(true, Ordering::SeqCst);
            let cx = Cx::for_testing();
            let mut warming = Box::pin(pool.warm_up(&cx));
            let mut first = Box::pin(pool.get_outcome(&cx));
            let mut second = Box::pin(pool.get_outcome(&cx));
            let mut task = Context::from_waker(Waker::noop());
            assert!(warming.as_mut().poll(&mut task).is_pending());
            assert!(first.as_mut().poll(&mut task).is_pending());
            assert!(second.as_mut().poll(&mut task).is_pending());
            assert_eq!(pool.stats().pending_waiters, 2);
            pool.manager.pause_connect.store(false, Ordering::SeqCst);
            if drop_warm_up {
                drop(warming);
            } else {
                assert!(matches!(
                    warming.as_mut().poll(&mut task),
                    Poll::Ready(Outcome::Ok(1))
                ));
            }
            // Capacity or an idle connection is available, but maintenance
            // cannot take the place of the already-parked first borrower.
            assert!(matches!(block_on(pool.warm_up(&cx)), Outcome::Ok(0)));
            assert!(second.as_mut().poll(&mut task).is_pending());
            let first = match first.as_mut().poll(&mut task) {
                Poll::Ready(Outcome::Ok(connection)) => connection,
                other => panic!("first FIFO borrower must acquire: {other:?}"),
            };
            let id = first.id;
            assert!(second.as_mut().poll(&mut task).is_pending());
            first.return_to_pool();
            let second = match second.as_mut().poll(&mut task) {
                Poll::Ready(Outcome::Ok(connection)) => connection,
                other => panic!("second FIFO borrower must acquire: {other:?}"),
            };
            assert_eq!(second.id, id);
            second.return_to_pool();
            assert_eq!(pool.stats().pending_waiters, 0);
            assert_eq!(pool.stats().total_acquisitions, 2);
            assert_no_pending(&pool, &cx);
        }
    }

    #[test]
    fn warm_up_preserves_manager_cancellation_and_panic_outcomes() {
        for expected in [
            Outcome::Err("warm-up refused"),
            Outcome::Cancelled(attributed_pool_cancel_reason()),
            Outcome::Panicked(PanicPayload::new("warm-up panic outcome")),
        ] {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(expected.clone()),
                DbPoolConfig::with_max_size(1),
            );
            let cx = Cx::for_testing();
            match (block_on(pool.warm_up(&cx)), expected) {
                (Outcome::Err(DbPoolError::Connect(actual)), Outcome::Err(expected)) => {
                    assert_eq!(actual.0, expected);
                }
                (Outcome::Cancelled(actual), Outcome::Cancelled(expected)) => {
                    assert_eq!(actual, expected);
                }
                (Outcome::Panicked(actual), Outcome::Panicked(expected)) => {
                    assert_eq!(actual, expected);
                }
                (actual, expected) => panic!("warm-up changed {expected:?} to {actual:?}"),
            }
            assert_eq!(pool.stats().total, 0);
            assert_eq!(pool.stats().total_creates, 0);
            assert_no_pending(&pool, &cx);
        }
    }

    struct MaintenanceCallbackManager {
        pool: std::sync::OnceLock<std::sync::Weak<AsyncDbPool<Self>>>,
        close_on_auth: bool,
        calls: AtomicUsize,
        disconnects: AtomicUsize,
        saw_locked_pool: AtomicBool,
    }

    impl MaintenanceCallbackManager {
        fn new(close_on_auth: bool) -> Self {
            Self {
                pool: std::sync::OnceLock::new(),
                close_on_auth,
                calls: AtomicUsize::new(0),
                disconnects: AtomicUsize::new(0),
                saw_locked_pool: AtomicBool::new(false),
            }
        }
    }

    impl AsyncConnectionManager for MaintenanceCallbackManager {
        type Connection = ();
        type Error = TestError;

        fn connect(&self, _cx: &Cx) -> impl Future<Output = Outcome<(), TestError>> + Send {
            // Intentionally eager: even constructing the future starts work.
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Outcome::Ok(()))
        }

        async fn is_valid(&self, _cx: &Cx, _conn: &mut ()) -> bool {
            true
        }

        fn authentication_state(&self, _conn: &()) -> Option<String> {
            if self.close_on_auth {
                let pool = self.pool.get().unwrap().upgrade().unwrap();
                let locked = pool.inner.try_lock().is_none();
                self.saw_locked_pool.store(locked, Ordering::SeqCst);
                if !locked {
                    pool.close();
                }
            }
            None
        }

        fn disconnect(&self, _conn: ()) {
            self.disconnects.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn zero_warm_up_budget_never_invokes_the_connect_callback() {
        let pool = AsyncDbPool::new(
            MaintenanceCallbackManager::new(false),
            DbPoolConfig::with_max_size(1).connection_timeout(Duration::ZERO),
        );
        let cx = Cx::for_testing();
        assert!(matches!(
            block_on(pool.warm_up(&cx)),
            Outcome::Err(DbPoolError::AcquireTimeout)
        ));
        assert_eq!(pool.manager.calls.load(Ordering::SeqCst), 0);
        assert_eq!(pool.stats().total, 0);
        assert_eq!(pool.stats().total_timeouts, 1);
        assert_no_pending(&pool, &cx);
    }

    #[test]
    fn reentrant_close_during_warm_up_publication_retires_the_connection() {
        let pool = Arc::new(AsyncDbPool::with_manager(MaintenanceCallbackManager::new(true)));
        assert!(pool.manager.pool.set(Arc::downgrade(&pool)).is_ok());
        let cx = Cx::for_testing();
        assert!(matches!(
            block_on(pool.warm_up(&cx)),
            Outcome::Err(DbPoolError::Closed)
        ));
        assert!(pool.is_closed());
        assert!(!pool.manager.saw_locked_pool.load(Ordering::SeqCst));
        assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 1);
        assert_eq!((pool.stats().total, pool.stats().idle), (0, 0));
        assert_eq!(pool.stats().total_creates, 1);
        assert_eq!(pool.stats().total_discards, 1);
        assert_no_pending(&pool, &cx);
    }

    struct PartialWarmManager {
        calls: AtomicUsize,
        fail: AtomicBool,
        panic: bool,
    }

    impl AsyncConnectionManager for PartialWarmManager {
        type Connection = ();
        type Error = TestError;

        async fn connect(&self, _cx: &Cx) -> Outcome<(), TestError> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if call > 0 && self.fail.load(Ordering::SeqCst) {
                assert!(!self.panic, "warm-up connect panic");
                return Outcome::Err(TestError("second connect failed".to_owned()));
            }
            Outcome::Ok(())
        }

        async fn is_valid(&self, _cx: &Cx, _conn: &mut ()) -> bool {
            true
        }
    }

    #[test]
    fn warm_up_error_and_unwind_preserve_completed_connections_without_leaking_slots() {
        for panic in [false, true] {
            let pool = AsyncDbPool::new(
                PartialWarmManager {
                    calls: AtomicUsize::new(0),
                    fail: AtomicBool::new(true),
                    panic,
                },
                DbPoolConfig::with_max_size(2).min_idle(2),
            );
            let cx = Cx::for_testing();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                block_on(pool.warm_up(&cx))
            }));
            if panic {
                assert!(result.is_err(), "manager Rust panic must still unwind");
            } else {
                assert!(matches!(result, Ok(Outcome::Err(DbPoolError::Connect(_)))));
            }
            assert_eq!((pool.stats().total, pool.stats().idle), (1, 1));
            assert_eq!(pool.stats().total_creates, 1);
            assert_no_pending(&pool, &cx);
            pool.manager.fail.store(false, Ordering::SeqCst);
            assert!(matches!(block_on(pool.warm_up(&cx)), Outcome::Ok(1)));
            assert_eq!(pool.stats().total, 2);
        }
    }

    struct AdvancingWarmManager {
        clock: Arc<VirtualClock>,
        calls: AtomicUsize,
    }

    impl AsyncConnectionManager for AdvancingWarmManager {
        type Connection = ();
        type Error = TestError;

        async fn connect(&self, _cx: &Cx) -> Outcome<(), TestError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                self.clock.advance_to(Time::from_millis(60));
                Outcome::Ok(())
            } else {
                std::future::pending().await
            }
        }

        async fn is_valid(&self, _cx: &Cx, _conn: &mut ()) -> bool {
            true
        }
    }

    #[test]
    fn warm_up_pending_connects_share_one_owner_clock_deadline() {
        let (cx, clock, driver) = virtual_owner();
        let pool = AsyncDbPool::new(
            AdvancingWarmManager {
                clock: Arc::clone(&clock),
                calls: AtomicUsize::new(0),
            },
            DbPoolConfig::with_max_size(2)
                .min_idle(2)
                .connection_timeout(Duration::from_millis(100)),
        );
        let mut warming = Box::pin(pool.warm_up(&cx));
        let mut task = Context::from_waker(Waker::noop());
        assert!(warming.as_mut().poll(&mut task).is_pending());
        assert_eq!(pool.manager.calls.load(Ordering::SeqCst), 2);
        assert_eq!((pool.stats().total, pool.stats().idle), (2, 1));
        assert_eq!(pool.inner.lock().warming, 1);
        assert_eq!(driver.next_deadline(), Some(Time::from_millis(100)));
        clock.advance_to(Time::from_millis(100));
        assert_eq!(driver.process_timers(), 1);
        assert!(matches!(
            warming.as_mut().poll(&mut task),
            Poll::Ready(Outcome::Err(DbPoolError::AcquireTimeout))
        ));
        assert_eq!((pool.stats().total, pool.stats().idle), (1, 1));
        assert_eq!(pool.stats().total_timeouts, 1);
        assert!(driver.is_empty());
        assert_no_pending(&pool, &cx);
    }

    #[test]
    fn shutdown_waits_for_warm_up_drop_or_late_connection_cleanup() {
        for drop_warm_up in [false, true] {
            let pool = AsyncDbPool::new(
                ControlledAsyncPoolManager::new(Outcome::Ok(())),
                DbPoolConfig::with_max_size(1),
            );
            pool.manager.pause_connect.store(true, Ordering::SeqCst);
            let cx = Cx::for_testing();
            let observer = Cx::for_testing();
            let mut warming = Box::pin(pool.warm_up(&cx));
            let mut shutdown = Box::pin(pool.close_and_wait(&observer));
            let mut task = Context::from_waker(Waker::noop());
            assert!(warming.as_mut().poll(&mut task).is_pending());
            assert!(shutdown.as_mut().poll(&mut task).is_pending());
            assert!(pool.is_closed());
            if drop_warm_up {
                drop(warming);
            } else {
                pool.manager.pause_connect.store(false, Ordering::SeqCst);
                assert!(matches!(
                    warming.as_mut().poll(&mut task),
                    Poll::Ready(Outcome::Err(DbPoolError::Closed))
                ));
            }
            assert_eq!(
                pool.manager.disconnects.load(Ordering::SeqCst),
                usize::from(!drop_warm_up)
            );
            match shutdown.as_mut().poll(&mut task) {
                Poll::Ready(Outcome::Ok(stats)) => {
                    assert_eq!((stats.total, stats.idle, stats.active), (0, 0, 0));
                    assert_eq!(stats.total_discards, u64::from(!drop_warm_up));
                }
                other => panic!("warm-up cleanup must complete shutdown: {other:?}"),
            }
            assert_no_pending(&pool, &cx);
        }
    }

    #[test]
    fn stale_eviction_preserves_borrowers_and_distinguishes_idle_age_from_lifetime() {
        let (cx, clock, _) = virtual_owner();
        let _current = Cx::set_current(Some(cx.clone()));
        let pool = AsyncDbPool::new(
            AsyncTestManager::new(),
            DbPoolConfig::with_max_size(3)
                .min_idle(3)
                .idle_timeout(Duration::from_millis(20))
                .max_lifetime(Duration::from_millis(50)),
        );
        assert!(matches!(block_on(pool.warm_up(&cx)), Outcome::Ok(3)));
        let held = block_on(pool.get(&cx)).expect("held connection");
        clock.advance_to(Time::from_millis(10));
        block_on(pool.get(&cx)).expect("refresh idle age").return_to_pool();
        clock.advance_to(Time::from_millis(21));
        assert_eq!(pool.evict_stale(), 1);
        assert_eq!((pool.stats().total, pool.stats().idle), (2, 1));
        assert_eq!(pool.evict_stale(), 0);
        // The remaining idle connection is used recently, but its original
        // creation time still enforces the maximum connection lifetime.
        pool.inner.lock().idle.front_mut().unwrap().last_used = Time::from_millis(50);
        clock.advance_to(Time::from_millis(51));
        assert_eq!(pool.evict_stale(), 1);
        assert_eq!((pool.stats().total, pool.stats().active), (1, 1));
        assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 2);
        assert_eq!(pool.stats().total_discards, 2);
        held.discard();
        assert!(matches!(block_on(pool.warm_up(&cx)), Outcome::Ok(3)));
        pool.close();
        assert_eq!(pool.evict_stale(), 0);
        assert_no_pending(&pool, &cx);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_cancel_wakes_a_parked_warm_up_and_refunds_its_reservation() {
        for workers in [1, 2] {
            let builder = if workers == 1 {
                crate::runtime::RuntimeBuilder::current_thread()
            } else {
                crate::runtime::RuntimeBuilder::new().worker_threads(workers)
            };
            let runtime = builder.build().expect("native runtime");
            runtime.block_on(runtime.handle().spawn(async {
                let cx = Cx::current().expect("native task context");
                let owner = Cx::for_testing();
                let pool = Arc::new(AsyncDbPool::with_manager(
                    ControlledAsyncPoolManager::new(Outcome::Ok(())),
                ));
                pool.manager.pause_connect.store(true, Ordering::SeqCst);
                let parked = Arc::new(AtomicBool::new(false));
                let child_parked = Arc::clone(&parked);
                let child_pool = Arc::clone(&pool);
                let child_owner = owner.clone();
                let mut worker = cx
                    .spawn(move |_child_cx| async move {
                        let mut warming = std::pin::pin!(child_pool.warm_up(&child_owner));
                        std::future::poll_fn(|task| {
                            let result = warming.as_mut().poll(task);
                            if result.is_pending() {
                                child_parked.store(true, Ordering::Release);
                            }
                            result
                        })
                        .await
                    })
                    .expect("spawn warm-up owner");
                for _ in 0..512 {
                    if parked.load(Ordering::Acquire) {
                        break;
                    }
                    yield_now().await;
                }
                let reached_pending = parked.load(Ordering::Acquire);
                let reserved = pool.inner.lock().warming;
                let reason = attributed_pool_cancel_reason();
                let cancel_owner = owner.clone();
                let cancel_reason = reason.clone();
                std::thread::spawn(move || cancel_owner.cancel_with_reason(cancel_reason))
                    .join()
                    .expect("cross-thread cancellation");
                let joined =
                    crate::time::timeout(cx.now(), Duration::from_secs(2), worker.join(&cx)).await;
                if joined.is_err() {
                    worker.abort();
                    let _ = worker.join(&cx).await;
                }
                assert!(reached_pending, "warm-up must actually park before cancellation");
                assert_eq!(reserved, 1);
                match joined {
                    Ok(Ok(Outcome::Cancelled(actual))) => assert_eq!(actual, reason),
                    other => panic!("warm-up must preserve owner cancellation: {other:?}"),
                }
                assert_eq!(pool.stats().total, 0);
                assert_eq!(pool.manager.connect_calls.load(Ordering::SeqCst), 1);
                assert_no_pending(&pool, &owner);
                pool.manager.pause_connect.store(false, Ordering::SeqCst);
                assert!(matches!(pool.warm_up(&cx).await, Outcome::Ok(1)));
                pool.close();
            }));
            let drain = runtime.shutdown_drained(Duration::from_secs(5));
            assert_eq!(drain.outcome, crate::runtime::RootDrainOutcome::Quiescent);
            assert_eq!(drain.live_tasks, 0);
            assert_eq!(drain.live_regions, 0);
            assert_eq!(drain.pending_obligations, 0);
            assert!(runtime.is_quiescent());
        }
    }
}

// ================================================================
// PooledConnection
// ================================================================

#[test]
fn pooled_connection_deref() {
    init_test("pooled_connection_deref");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());
    let conn = pool.get().unwrap();
    // Deref to TestConnection.
    assert_eq!(conn.id, 1);
    crate::test_complete!("pooled_connection_deref");
}

#[test]
fn pooled_connection_debug() {
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());
    let conn = pool.get().unwrap();
    let dbg = format!("{conn:?}");
    assert!(dbg.contains("PooledConnection"));
    assert!(dbg.contains("active"));
}

// ================================================================
// DbPoolError
// ================================================================

#[test]
fn pool_error_display() {
    init_test("pool_error_display");
    let closed: DbPoolError<TestError> = DbPoolError::Closed;
    assert!(format!("{closed}").contains("closed"));

    let full: DbPoolError<TestError> = DbPoolError::Full;
    assert!(format!("{full}").contains("capacity"));

    let timeout: DbPoolError<TestError> = DbPoolError::Timeout;
    assert!(format!("{timeout}").contains("timed out"));

    let connect: DbPoolError<TestError> = DbPoolError::Connect(TestError("refused".to_string()));
    assert!(format!("{connect}").contains("refused"));

    let validation: DbPoolError<TestError> = DbPoolError::ValidationFailed;
    assert!(format!("{validation}").contains("validation"));
    crate::test_complete!("pool_error_display");
}

#[test]
fn pool_error_debug() {
    let err: DbPoolError<TestError> = DbPoolError::Full;
    let dbg = format!("{err:?}");
    assert!(dbg.contains("Full"));
}

#[test]
fn pool_error_source() {
    use std::error::Error;
    let closed: DbPoolError<TestError> = DbPoolError::Closed;
    assert!(closed.source().is_none());

    let connect = DbPoolError::Connect(TestError("fail".to_string()));
    assert!(connect.source().is_some());
}

// ================================================================
// Stats
// ================================================================

#[test]
fn stats_track_lifecycle() {
    init_test("stats_track_lifecycle");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::with_max_size(2));

    let c1 = pool.get().unwrap();
    let c2 = pool.get().unwrap();
    assert_eq!(pool.stats().total_creates, 2);
    assert_eq!(pool.stats().total_acquisitions, 2);
    assert_eq!(pool.stats().active, 2);

    c1.return_to_pool();
    assert_eq!(pool.stats().idle, 1);
    assert_eq!(pool.stats().active, 1);

    c2.discard();
    assert_eq!(pool.stats().total_discards, 1);
    assert_eq!(pool.stats().total, 1);
    crate::test_complete!("stats_track_lifecycle");
}

#[test]
fn stats_default() {
    let stats = DbPoolStats::default();
    assert_eq!(stats.idle, 0);
    assert_eq!(stats.active, 0);
    assert_eq!(stats.total, 0);
}

#[test]
fn stats_debug_clone() {
    let stats = DbPoolStats::default();
    let dbg = format!("{stats:?}");
    assert!(dbg.contains("DbPoolStats"));
    let cloned = stats.clone();
    assert_eq!(stats.total, 0);
    assert_eq!(cloned.total, 0);
}

#[test]
fn pool_debug_reports_live_counter_values() {
    init_test("pool_debug_reports_live_counter_values");
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::default());
    let _conn = pool.get().unwrap();

    let dbg = format!("{pool:?}");
    assert!(dbg.contains("total_acquisitions: 1"));
    assert!(dbg.contains("total_creates: 1"));
    assert!(dbg.contains("total_discards: 0"));
    crate::test_complete!("pool_debug_reports_live_counter_values");
}

#[test]
fn pool_telemetry_snapshot() {
    let pool = DbPool::new(TestManager::new(), DbPoolConfig::with_max_size(2));

    let initial = pool.stats();

    let conn = pool.get().expect("first checkout should succeed");
    let checked_out = pool.stats();

    conn.return_to_pool();
    let returned = pool.stats();

    let recycled = pool.get().expect("recycled checkout should succeed");
    recycled.discard();
    let discarded = pool.stats();

    // sort_maps keeps the snapshot stable whether or not some feature
    // combination unifies serde_json's preserve_order feature into the
    // test build (br-asupersync-uvqpga).
    insta::with_settings!({sort_maps => true}, {
        insta::assert_json_snapshot!(
            "pool_telemetry_snapshot",
            json!({
                "initial": db_pool_stats_snapshot(&initial),
                "checked_out": db_pool_stats_snapshot(&checked_out),
                "returned": db_pool_stats_snapshot(&returned),
                "discarded": db_pool_stats_snapshot(&discarded),
            })
        );
    });
}

/// br-asupersync-sqlite-pool-audit-r10-dj4uhx L2 (91hka0 item 12): a
/// client with no recorded call had its last retry defaulted to `now`,
/// so every first call slept the whole per-client minimum delay before
/// even trying. A 5 s minimum delay makes the old sleep unmistakable.
#[test]
fn get_with_retry_for_client_first_attempt_is_immediate() {
    let pool = DbPool::new(
        TestManager::new(),
        DbPoolConfig::default().min_retry_delay_per_client_ms(5_000),
    );
    let policy = RetryPolicy::fixed_delay(Duration::from_millis(10), 3);
    for call in 0..2 {
        let started = crate::time::wall_now();
        let conn = pool
            .get_with_retry_for_client("c1", &policy)
            .expect("an idle pool hands out a connection");
        let waited = Duration::from_nanos(crate::time::wall_now().duration_since(started));
        assert!(
            waited < Duration::from_secs(2),
            "call {call} waited {waited:?} before its first attempt"
        );
        drop(conn);
    }
}

/// br-asupersync-sqlite-pool-audit-r10-dj4uhx L3: an async waiter whose
/// turn handed it an idle connection that failed validation went back to
/// the end of the queue, behind the callers that queued after it, and the
/// slot the discard freed went to the next of them. It keeps its place
/// now: in the same poll it opens a connection in the freed slot, and the
/// second waiter is still queued. Both acquire paths are checked.
#[test]
fn async_waiter_handed_an_invalid_idle_connection_keeps_its_fifo_place() {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::Poll;

    type Acquire<'a> = Pin<
        Box<
            dyn Future<
                    Output = Result<
                        AsyncPooledConnection<'a, AsyncTestManager>,
                        DbPoolError<TestError>,
                    >,
                > + 'a,
        >,
    >;

    fn acquire<'a>(
        pool: &'a AsyncDbPool<AsyncTestManager>,
        cx: &'a Cx,
        client: Option<&'a str>,
    ) -> Acquire<'a> {
        match client {
            Some(client) => Box::pin(pool.get_for_client(cx, client)),
            None => Box::pin(pool.get(cx)),
        }
    }

    init_test("async_waiter_handed_an_invalid_idle_connection_keeps_its_fifo_place");
    for (first_client, second_client) in [(None, None), (Some("first"), Some("second"))] {
        let pool = AsyncDbPool::new(
            AsyncTestManager::new(),
            DbPoolConfig::with_max_size(1).validate_on_checkout(true),
        );
        let waker = std::task::Waker::noop();
        let mut ctx = std::task::Context::from_waker(waker);
        let holder_cx = Cx::for_testing();
        let first_cx = Cx::for_testing();
        let second_cx = Cx::for_testing();
        let holder = block_on(pool.get(&holder_cx)).expect("the holder takes the only slot");
        let mut first = acquire(&pool, &first_cx, first_client);
        let mut second = acquire(&pool, &second_cx, second_client);
        assert!(
            first.as_mut().poll(&mut ctx).is_pending(),
            "the first waiter queues"
        );
        assert!(
            second.as_mut().poll(&mut ctx).is_pending(),
            "the second waiter queues behind it"
        );
        assert_eq!(pool.stats().pending_waiters, 2);

        // The connection the holder returns fails the first waiter's
        // validation (new connections are not validated).
        pool.manager.valid.store(false, Ordering::SeqCst);
        holder.return_to_pool();
        let first_lease = match first.as_mut().poll(&mut ctx) {
            Poll::Ready(Ok(lease)) => lease,
            Poll::Ready(Err(err)) => panic!("{first_client:?}: the first waiter failed: {err}"),
            Poll::Pending => panic!(
                "{first_client:?}: the first waiter, handed an invalid connection, lost its \
                     place to the second"
            ),
        };
        assert!(
            second.as_mut().poll(&mut ctx).is_pending(),
            "{second_client:?}: the second waiter still waits for its turn"
        );
        let stats = pool.stats();
        assert_eq!(stats.pending_waiters, 1, "only the second waiter is queued");
        assert_eq!(stats.total_validation_failures, 1);
        assert_eq!(stats.total_discards, 1);
        assert_eq!(
            stats.total_creates, 2,
            "the first waiter opened the freed slot"
        );

        pool.manager.valid.store(true, Ordering::SeqCst);
        first_lease.return_to_pool();
        match second.as_mut().poll(&mut ctx) {
            Poll::Ready(Ok(lease)) => lease.return_to_pool(),
            Poll::Ready(Err(err)) => {
                panic!("{second_client:?}: the second waiter failed: {err}")
            }
            Poll::Pending => panic!(
                "{second_client:?}: the second waiter gets the connection the first returned"
            ),
        }
        assert_eq!(pool.stats().pending_waiters, 0);
    }
}

/// br-asupersync-sqlite-pool-audit-r10-dj4uhx L3: an async acquire that
/// waited again (here its turn came, but a shrink took the capacity back
/// before it ran) restarted its `connection_timeout` budget, so it could
/// wait far longer than the budget. One deadline covers the whole acquire
/// now. The second wait starts 450 ms into a 600 ms budget, so with the
/// restart the acquire could not fail before 1050 ms.
#[test]
fn async_acquire_that_waits_again_keeps_its_deadline() {
    use std::future::Future;

    init_test("async_acquire_that_waits_again_keeps_its_deadline");
    let pool = AsyncDbPool::new(
        AsyncTestManager::new(),
        DbPoolConfig::with_max_size(2)
            .validate_on_checkout(false)
            .connection_timeout(Duration::from_millis(600)),
    );
    let holder_cx = Cx::for_testing();
    let first_holder = block_on(pool.get(&holder_cx)).expect("the first slot");
    let second_holder = block_on(pool.get(&holder_cx)).expect("the second slot");

    let waker = std::task::Waker::noop();
    let mut ctx = std::task::Context::from_waker(waker);
    let waiter_cx = Cx::for_testing();
    let started = Instant::now();
    let mut waiter = std::pin::pin!(pool.get(&waiter_cx));
    assert!(
        waiter.as_mut().poll(&mut ctx).is_pending(),
        "the waiter queues on a full pool"
    );

    std::thread::sleep(Duration::from_millis(450));
    // The discard frees a slot and readies the waiter; the shrink takes
    // the capacity back before it runs, so it gives its turn back and
    // waits again.
    first_holder.discard();
    assert_eq!(pool.set_max_size(1), 1);

    let outcome = block_on(waiter.as_mut());
    let elapsed = started.elapsed();
    assert!(
        matches!(outcome, Err(DbPoolError::AcquireTimeout)),
        "the acquire runs out of its budget"
    );
    assert!(
        elapsed >= Duration::from_millis(550),
        "the acquire gave up after {elapsed:?}, before its 600 ms budget"
    );
    assert!(
        elapsed < Duration::from_millis(900),
        "the acquire waited {elapsed:?}: its second wait restarted the 600 ms budget"
    );
    assert_eq!(pool.stats().total_timeouts, 1);
    second_holder.return_to_pool();
}

/// br-asupersync-sqlite-pool-audit-r10-dj4uhx M4: a disconnect hook
/// consumes the connection even when it panics. Test both pool families
/// through public acquisition/return APIs, including a native parked task.
mod disconnect_panic_regressions {
    use super::*;
    use std::future::{Future, poll_fn};
    use std::task::{Context, Poll, Waker};

    #[derive(Debug)]
    struct DisconnectConnection {
        id: usize,
        live: Arc<AtomicUsize>,
    }

    impl Drop for DisconnectConnection {
        fn drop(&mut self) {
            self.live.fetch_sub(1, Ordering::SeqCst);
        }
    }

    struct DisconnectManager {
        next_id: AtomicUsize,
        live: Arc<AtomicUsize>,
        disconnects: AtomicUsize,
        panic_next_disconnect: AtomicBool,
        unhealthy: AtomicBool,
        reject_validation: AtomicBool,
        pause_validation: AtomicBool,
        validations: AtomicUsize,
        on_disconnect: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    }

    impl DisconnectManager {
        fn new() -> Self {
            Self {
                next_id: AtomicUsize::new(1),
                live: Arc::new(AtomicUsize::new(0)),
                disconnects: AtomicUsize::new(0),
                panic_next_disconnect: AtomicBool::new(true),
                unhealthy: AtomicBool::new(false),
                reject_validation: AtomicBool::new(false),
                pause_validation: AtomicBool::new(false),
                validations: AtomicUsize::new(0),
                on_disconnect: Mutex::new(None),
            }
        }

        fn open(&self) -> DisconnectConnection {
            self.live.fetch_add(1, Ordering::SeqCst);
            DisconnectConnection {
                id: self.next_id.fetch_add(1, Ordering::SeqCst),
                live: Arc::clone(&self.live),
            }
        }

        fn disconnect_owned(&self, conn: DisconnectConnection) {
            self.disconnects.fetch_add(1, Ordering::SeqCst);
            drop(conn);
            let observer = self.on_disconnect.lock().clone();
            if let Some(observer) = observer {
                observer();
            }
            assert!(
                !self.panic_next_disconnect.swap(false, Ordering::SeqCst),
                "injected disconnect panic after consuming the connection"
            );
        }
    }

    impl ConnectionManager for DisconnectManager {
        type Connection = DisconnectConnection;
        type Error = TestError;

        fn connect(&self) -> Result<Self::Connection, Self::Error> {
            Ok(self.open())
        }

        fn is_valid(&self, _conn: &Self::Connection) -> bool {
            self.validations.fetch_add(1, Ordering::SeqCst);
            !self.reject_validation.load(Ordering::SeqCst)
        }

        fn release_check(&self, _conn: &mut Self::Connection) -> bool {
            !self.unhealthy.load(Ordering::SeqCst)
        }

        fn disconnect(&self, conn: Self::Connection) {
            self.disconnect_owned(conn);
        }
    }

    impl AsyncConnectionManager for DisconnectManager {
        type Connection = DisconnectConnection;
        type Error = TestError;

        async fn connect(&self, _cx: &Cx) -> Outcome<Self::Connection, Self::Error> {
            Outcome::Ok(self.open())
        }

        async fn is_valid(&self, _cx: &Cx, _conn: &mut Self::Connection) -> bool {
            self.validations.fetch_add(1, Ordering::SeqCst);
            poll_fn(|_| {
                if self.pause_validation.load(Ordering::SeqCst) {
                    Poll::Pending
                } else {
                    Poll::Ready(!self.reject_validation.load(Ordering::SeqCst))
                }
            })
            .await
        }

        fn release_check(&self, _conn: &mut Self::Connection) -> bool {
            !self.unhealthy.load(Ordering::SeqCst)
        }

        fn disconnect(&self, conn: Self::Connection) {
            self.disconnect_owned(conn);
        }
    }

    #[test]
    fn sync_discard_disconnect_panic_retires_capacity_before_callback() {
        init_test("sync_discard_disconnect_panic_retires_capacity_before_callback");
        let pool = Arc::new(DbPool::new(
            DisconnectManager::new(),
            DbPoolConfig::with_max_size(1).max_connections_per_client(Some(1)),
        ));
        let observations = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&observations);
        let weak = Arc::downgrade(&pool);
        *pool.manager.on_disconnect.lock() = Some(Arc::new(move || {
            if let Some(pool) = weak.upgrade() {
                // Record instead of asserting inside the hook: its panic
                // is caught, so an assertion there would hide a failure.
                let state = pool.inner.try_lock().map(|inner| {
                    (
                        inner.total,
                        inner.client_connections.values().sum::<usize>(),
                    )
                });
                captured.lock().push(state);
            }
        }));

        let first = pool.get_for_client("client").expect("first connection");
        assert_eq!(first.id, 1);
        first.discard();
        assert_eq!(*observations.lock(), vec![Some((0, 0))]);
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        assert_eq!(pool.stats().total_disconnect_failures, 1);
        assert_eq!(pool.stats().total_discards, 1);

        let replacement = pool
            .get_for_client("client")
            .expect("a consumed connection must not reserve the only slot");
        assert_eq!(replacement.id, 2);
        assert!(matches!(
            pool.get_for_client("client"),
            Err(DbPoolError::ClientQuotaExceeded(client)) if client == "client"
        ));
        replacement.return_to_pool();
        pool.close();
        assert_eq!(pool.stats().total, 0);
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        crate::test_complete!("sync_discard_disconnect_panic_retires_capacity_before_callback");
    }

    #[test]
    fn sync_unhealthy_disconnect_panic_releases_exactly_one_client_slot() {
        init_test("sync_unhealthy_disconnect_panic_releases_exactly_one_client_slot");
        let pool = DbPool::new(
            DisconnectManager::new(),
            DbPoolConfig::with_max_size(2).max_connections_per_client(Some(2)),
        );
        let survivor = pool.get_for_client("client").expect("surviving connection");
        let discarded = pool.get_for_client("client").expect("discarded connection");
        pool.manager.unhealthy.store(true, Ordering::SeqCst);
        discarded.return_to_pool();
        pool.manager.unhealthy.store(false, Ordering::SeqCst);

        assert_eq!(pool.stats().total, 1);
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 1);
        assert_eq!(pool.inner.lock().client_connections.get("client"), Some(&1));
        let replacement = pool
            .get_for_client("client")
            .expect("one quota slot recovered");
        assert_eq!(replacement.id, 3);
        assert!(matches!(
            pool.get_for_client("client"),
            Err(DbPoolError::ClientQuotaExceeded(_))
        ));
        assert_eq!(pool.stats().total_disconnect_failures, 1);
        assert_eq!(pool.stats().total_discards, 1);
        survivor.return_to_pool();
        replacement.return_to_pool();
        pool.close();
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        assert!(pool.inner.lock().client_connections.is_empty());
        crate::test_complete!("sync_unhealthy_disconnect_panic_releases_exactly_one_client_slot");
    }

    #[test]
    fn sync_validation_disconnect_panic_allows_replacement() {
        init_test("sync_validation_disconnect_panic_allows_replacement");
        for client_scoped in [false, true] {
            let pool = DbPool::new(
                DisconnectManager::new(),
                DbPoolConfig::with_max_size(1).max_connections_per_client(Some(1)),
            );
            let acquire = || {
                if client_scoped {
                    pool.get_for_client("client")
                } else {
                    pool.get()
                }
            };
            acquire().expect("seed idle connection").return_to_pool();
            pool.manager.reject_validation.store(true, Ordering::SeqCst);
            let replacement = acquire().expect("failed validation must release capacity");
            assert_eq!(replacement.id, 2);
            assert_eq!(pool.stats().total_validation_failures, 1);
            assert_eq!(pool.stats().total_disconnect_failures, 1);
            assert_eq!(pool.stats().total_discards, 1);
            assert_eq!(pool.stats().total, 1);
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 1);
            pool.manager
                .reject_validation
                .store(false, Ordering::SeqCst);
            replacement.return_to_pool();
            assert!(pool.inner.lock().client_connections.is_empty());
            pool.close();
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        }
        crate::test_complete!("sync_validation_disconnect_panic_allows_replacement");
    }

    #[test]
    fn sync_eviction_disconnect_panic_does_not_restore_consumed_slots() {
        init_test("sync_eviction_disconnect_panic_does_not_restore_consumed_slots");
        let pool = DbPool::new(
            DisconnectManager::new(),
            DbPoolConfig::with_max_size(2).idle_timeout(Duration::ZERO),
        );
        let first = pool.get().expect("first connection");
        let second = pool.get().expect("second connection");
        first.return_to_pool();
        second.return_to_pool();
        // Seed the expiry boundary explicitly; no sleep determines which
        // connection is evicted, and both disconnect callbacks must run.
        for idle in &mut pool.inner.lock().idle {
            idle.last_used = Time::ZERO;
        }
        assert!(crate::time::wall_now() > Time::ZERO);
        assert_eq!(pool.evict_stale(), 2);
        assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 2);
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        assert_eq!(pool.stats().total, 0);
        assert_eq!(pool.stats().total_discards, 2);
        assert_eq!(pool.stats().total_disconnect_failures, 1);

        let first = pool.get().expect("first evicted slot recovered");
        let second = pool.get().expect("second evicted slot recovered");
        assert_eq!((first.id, second.id), (3, 4));
        assert!(matches!(pool.get(), Err(DbPoolError::Full)));
        first.return_to_pool();
        second.return_to_pool();
        pool.close();
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        crate::test_complete!("sync_eviction_disconnect_panic_does_not_restore_consumed_slots");
    }

    #[test]
    fn async_eviction_disconnect_panic_retires_the_batch_and_wakes_fifo_unlocked() {
        let pool = Arc::new(AsyncDbPool::new(
            DisconnectManager::new(),
            DbPoolConfig::with_max_size(2)
                .min_idle(2)
                .idle_timeout(Duration::ZERO),
        ));
        let cx = Cx::for_testing();
        assert!(matches!(block_on(pool.warm_up(&cx)), Outcome::Ok(2)));
        for entry in &mut pool.inner.lock().idle {
            entry.last_used = Time::ZERO;
        }
        assert!(crate::time::wall_now() > Time::ZERO);
        let observations = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&observations);
        let weak = Arc::downgrade(&pool);
        *pool.manager.on_disconnect.lock() = Some(Arc::new(move || {
            if let Some(pool) = weak.upgrade() {
                let state = pool.inner.try_lock().map(|inner| {
                    (inner.total, pool.activity.load(Ordering::Acquire))
                });
                captured.lock().push(state);
            }
        }));
        let waiter = queued_pool_waiter(&pool);
        let wake = PoolWakeProbe::new(&pool, false);
        let waker = Waker::from(Arc::clone(&wake));
        let mut task = Context::from_waker(&waker);
        let mut notified = Box::pin(waiter.notify.notified());
        assert!(notified.as_mut().poll(&mut task).is_pending());

        assert_eq!(pool.evict_stale(), 2);
        wake.assert_woken_unlocked();
        assert!(notified.as_mut().poll(&mut task).is_ready());
        assert_eq!(*observations.lock(), vec![Some((0, 1)), Some((0, 1))]);
        assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 2);
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        assert_eq!(pool.stats().total_discards, 2);
        assert_eq!(pool.stats().total_disconnect_failures, 1);
        assert_eq!(pool.activity.load(Ordering::Acquire), 0);
        pool.cancel_async_pool_waiter(&waiter);
        assert!(matches!(block_on(pool.warm_up(&cx)), Outcome::Ok(2)));
        assert_eq!(pool.stats().total, 2);
        pool.close();
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn sync_closed_return_disconnect_panic_keeps_pool_empty() {
        init_test("sync_closed_return_disconnect_panic_keeps_pool_empty");
        let pool = DbPool::new(
            DisconnectManager::new(),
            DbPoolConfig::with_max_size(1).max_connections_per_client(Some(1)),
        );
        let held = pool
            .get_for_client("client")
            .expect("checked-out connection");
        pool.close();
        assert_eq!(pool.stats().total, 1, "close retains a live checkout");
        held.return_to_pool();
        assert_eq!(pool.stats().total, 0);
        assert_eq!(pool.stats().total_discards, 1);
        assert_eq!(pool.stats().total_disconnect_failures, 1);
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        assert!(pool.inner.lock().client_connections.is_empty());
        assert!(matches!(pool.get(), Err(DbPoolError::Closed)));
        pool.close();
        assert_eq!(pool.manager.disconnects.load(Ordering::SeqCst), 1);
        crate::test_complete!("sync_closed_return_disconnect_panic_keeps_pool_empty");
    }

    #[test]
    fn async_unhealthy_disconnect_panic_wakes_fifo_after_retirement() {
        init_test("async_unhealthy_disconnect_panic_wakes_fifo_after_retirement");
        let pool = Arc::new(AsyncDbPool::new(
            DisconnectManager::new(),
            DbPoolConfig::with_max_size(2).max_connections_per_client(Some(2)),
        ));
        let cx = Cx::for_testing();
        let survivor = block_on(pool.get_for_client(&cx, "client")).expect("survivor");
        let discarded = block_on(pool.get_for_client(&cx, "client")).expect("discarded");
        let waiter = queued_pool_waiter(&pool);
        let probe = PoolWakeProbe::new(&pool, false);
        let waker = Waker::from(Arc::clone(&probe));
        let mut task_cx = Context::from_waker(&waker);
        let mut notified = Box::pin(waiter.notify.notified());
        assert!(notified.as_mut().poll(&mut task_cx).is_pending());

        let observations = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&observations);
        let weak = Arc::downgrade(&pool);
        let callback_probe = Arc::clone(&probe);
        *pool.manager.on_disconnect.lock() = Some(Arc::new(move || {
            if let Some(pool) = weak.upgrade() {
                let state = pool.inner.try_lock().map(|inner| {
                    (
                        inner.total,
                        inner.client_connections.values().sum::<usize>(),
                        callback_probe.wakes.load(Ordering::SeqCst),
                    )
                });
                captured.lock().push(state);
            }
        }));
        pool.manager.unhealthy.store(true, Ordering::SeqCst);
        discarded.return_to_pool();
        pool.manager.unhealthy.store(false, Ordering::SeqCst);

        probe.assert_woken_unlocked();
        assert_eq!(*observations.lock(), vec![Some((1, 1, 1))]);
        assert!(waiter.ready.load(Ordering::Acquire));
        assert!(notified.as_mut().poll(&mut task_cx).is_ready());
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 1);
        assert_eq!(pool.stats().total_disconnect_failures, 1);
        assert_eq!(pool.stats().total_discards, 1);
        pool.cancel_async_pool_waiter(&waiter);
        let replacement = block_on(pool.get_for_client(&cx, "client"))
            .expect("the retired slot and its client quota are reusable");
        assert_eq!(replacement.id, 3);
        assert!(matches!(
            block_on(pool.get_for_client(&cx, "client")),
            Err(DbPoolError::ClientQuotaExceeded(_))
        ));
        survivor.return_to_pool();
        replacement.return_to_pool();
        pool.close();
        assert_eq!(pool.stats().pending_waiters, 0);
        assert!(pool.inner.lock().client_connections.is_empty());
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        crate::test_complete!("async_unhealthy_disconnect_panic_wakes_fifo_after_retirement");
    }

    #[test]
    fn async_dropped_validation_disconnect_panic_refunds_exactly_once() {
        init_test("async_dropped_validation_disconnect_panic_refunds_exactly_once");
        let pool = AsyncDbPool::new(
            DisconnectManager::new(),
            DbPoolConfig::with_max_size(2).max_connections_per_client(Some(2)),
        );
        let cx = Cx::for_testing();
        let survivor = block_on(pool.get_for_client(&cx, "client")).expect("survivor");
        block_on(pool.get_for_client(&cx, "client"))
            .expect("seed idle connection")
            .return_to_pool();
        pool.manager.pause_validation.store(true, Ordering::SeqCst);
        let mut validating = Box::pin(pool.get_for_client_outcome(&cx, "client"));
        let mut task_cx = Context::from_waker(Waker::noop());
        assert!(validating.as_mut().poll(&mut task_cx).is_pending());
        assert_eq!(pool.manager.validations.load(Ordering::SeqCst), 1);
        assert_eq!(pool.inner.lock().client_connections.get("client"), Some(&2));
        drop(validating);

        assert_eq!(pool.stats().total, 1);
        assert_eq!(pool.stats().total_discards, 1);
        assert_eq!(pool.stats().total_disconnect_failures, 1);
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 1);
        assert_eq!(pool.inner.lock().client_connections.get("client"), Some(&1));
        pool.manager.pause_validation.store(false, Ordering::SeqCst);
        let replacement = block_on(pool.get_for_client(&cx, "client"))
            .expect("dropped validation released exactly its own slot");
        assert_eq!(replacement.id, 3);
        assert!(matches!(
            block_on(pool.get_for_client(&cx, "client")),
            Err(DbPoolError::ClientQuotaExceeded(_))
        ));
        survivor.return_to_pool();
        replacement.return_to_pool();
        pool.close();
        assert!(pool.inner.lock().client_connections.is_empty());
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        crate::test_complete!("async_dropped_validation_disconnect_panic_refunds_exactly_once");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_async_disconnect_panic_recovers_a_parked_acquisition() {
        init_test("native_async_disconnect_panic_recovers_a_parked_acquisition");
        let runtime = crate::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("native current-thread runtime");
        runtime.block_on(runtime.handle().spawn(async {
            let cx: Cx = Cx::current().expect("native task context");
            let pool = Arc::new(AsyncDbPool::new(
                DisconnectManager::new(),
                DbPoolConfig::with_max_size(1)
                    .max_connections_per_client(Some(1))
                    .connection_timeout(Duration::from_secs(30)),
            ));
            let holder = pool.get_for_client(&cx, "holder").await.expect("holder");
            let parked = Arc::new(AtomicBool::new(false));
            let child_parked = Arc::clone(&parked);
            let child_pool = Arc::clone(&pool);
            let mut waiter = cx
                .spawn(move |waiter_cx| async move {
                    let mut acquire =
                        std::pin::pin!(child_pool.get_for_client_outcome(&waiter_cx, "next"));
                    poll_fn(|task_cx| {
                        let result = acquire.as_mut().poll(task_cx);
                        if result.is_pending() {
                            child_parked.store(true, Ordering::Release);
                        }
                        result
                    })
                    .await
                    .map(|connection| {
                        let id = connection.id;
                        connection.return_to_pool();
                        id
                    })
                })
                .expect("spawn pool waiter");
            for _ in 0..512 {
                if parked.load(Ordering::Acquire) && pool.stats().pending_waiters == 1 {
                    break;
                }
                yield_now().await;
            }
            let reached_pending =
                parked.load(Ordering::Acquire) && pool.stats().pending_waiters == 1;
            pool.manager.unhealthy.store(true, Ordering::SeqCst);
            holder.return_to_pool();
            pool.manager.unhealthy.store(false, Ordering::SeqCst);
            let after_discard = pool.stats();

            let joined =
                crate::time::timeout(cx.now(), Duration::from_secs(2), waiter.join(&cx)).await;
            if joined.is_err() {
                // Keep the old-code failure bounded without leaving the
                // parked child behind when the recovery assertion fails.
                pool.close();
                waiter.abort();
                let _ = waiter.join(&cx).await;
            }
            let before_close = pool.stats();
            pool.close();
            assert!(
                reached_pending,
                "the native acquire must park before disconnect"
            );
            assert!(
                matches!(&joined, Ok(Ok(Outcome::Ok(2)))),
                "the parked task must acquire a fresh connection: {joined:?}"
            );
            assert_eq!(after_discard.total, 0);
            assert_eq!(after_discard.total_discards, 1);
            assert_eq!(after_discard.total_disconnect_failures, 1);
            assert_eq!(before_close.pending_waiters, 0);
            assert_eq!(before_close.total_creates, 2);
            assert_eq!(before_close.total_timeouts, 0);
            assert_eq!(pool.stats().total, 0);
            assert!(pool.inner.lock().client_connections.is_empty());
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        }));
        let drain = runtime.shutdown_drained(Duration::from_secs(5));
        assert_eq!(
            drain.outcome,
            crate::runtime::RootDrainOutcome::Quiescent,
            "database pool recovery must leave a drained runtime: {drain:?}"
        );
        assert_eq!(drain.live_tasks, 0);
        assert_eq!(drain.live_regions, 0);
        assert_eq!(drain.pending_spawns, 0);
        assert_eq!(drain.pending_obligations, 0);
        assert_eq!(drain.queued_finalizers, 0);
        assert!(!drain.has_pending_obligation_posts);
        assert!(runtime.is_quiescent());
        crate::test_complete!("native_async_disconnect_panic_recovers_a_parked_acquisition");
    }
}

/// dj4uhx M4 follow-through: all manager callbacks retain a physical-slot
/// owner, not only disconnect. Each injected panic is observed through a
/// public checkout/return path and followed by real acquisition recovery.
mod callback_ownership_regressions {
    use super::*;
    use std::future::{Future, poll_fn};
    use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
    use std::task::{Context, Poll, Wake, Waker};

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[repr(usize)]
    enum Hook {
        Connect = 1,
        Validate,
        Release,
        Authentication,
        ClearAuthentication,
        Disconnect,
    }

    #[derive(Debug)]
    struct CallbackConnection {
        id: usize,
        authenticated_for: Option<String>,
        live: Arc<AtomicUsize>,
    }

    impl Drop for CallbackConnection {
        fn drop(&mut self) {
            self.live.fetch_sub(1, Ordering::SeqCst);
        }
    }

    struct CallbackManager {
        panic_next: AtomicUsize,
        next_id: AtomicUsize,
        live: Arc<AtomicUsize>,
        disconnects: AtomicUsize,
        unexpected_authentication: AtomicBool,
        panic_disconnect: AtomicBool,
    }

    impl CallbackManager {
        fn new() -> Self {
            Self {
                panic_next: AtomicUsize::new(0),
                next_id: AtomicUsize::new(1),
                live: Arc::new(AtomicUsize::new(0)),
                disconnects: AtomicUsize::new(0),
                unexpected_authentication: AtomicBool::new(false),
                panic_disconnect: AtomicBool::new(false),
            }
        }

        fn arm(&self, hook: Hook) {
            assert_eq!(self.panic_next.swap(hook as usize, Ordering::SeqCst), 0);
        }

        fn call(&self, hook: Hook) {
            if self
                .panic_next
                .compare_exchange(hook as usize, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                panic_any(hook);
            }
        }

        fn open(&self) -> CallbackConnection {
            self.call(Hook::Connect);
            self.live.fetch_add(1, Ordering::SeqCst);
            CallbackConnection {
                id: self.next_id.fetch_add(1, Ordering::SeqCst),
                authenticated_for: None,
                live: Arc::clone(&self.live),
            }
        }

        fn authentication(&self, conn: &CallbackConnection) -> Option<String> {
            self.call(Hook::Authentication);
            if self.unexpected_authentication.load(Ordering::SeqCst) {
                Some("unexpected-client".to_owned())
            } else {
                conn.authenticated_for.clone()
            }
        }

        fn clear_authentication(&self, conn: &mut CallbackConnection) -> bool {
            self.call(Hook::ClearAuthentication);
            conn.authenticated_for = None;
            true
        }

        fn disconnect_owned(&self, conn: CallbackConnection) {
            self.disconnects.fetch_add(1, Ordering::SeqCst);
            drop(conn);
            self.call(Hook::Disconnect);
            if self.panic_disconnect.swap(false, Ordering::SeqCst) {
                panic_any(Hook::Disconnect);
            }
        }
    }

    impl ConnectionManager for CallbackManager {
        type Connection = CallbackConnection;
        type Error = TestError;

        fn connect(&self) -> Result<Self::Connection, Self::Error> {
            Ok(self.open())
        }

        fn is_valid(&self, _conn: &Self::Connection) -> bool {
            self.call(Hook::Validate);
            true
        }

        fn release_check(&self, _conn: &mut Self::Connection) -> bool {
            self.call(Hook::Release);
            true
        }

        fn authentication_state(&self, conn: &Self::Connection) -> Option<String> {
            self.authentication(conn)
        }

        fn clear_authentication_state(&self, conn: &mut Self::Connection) -> bool {
            self.clear_authentication(conn)
        }

        fn disconnect(&self, conn: Self::Connection) {
            self.disconnect_owned(conn);
        }
    }

    impl AsyncConnectionManager for CallbackManager {
        type Connection = CallbackConnection;
        type Error = TestError;

        async fn connect(&self, _cx: &Cx) -> Outcome<Self::Connection, Self::Error> {
            Outcome::Ok(self.open())
        }

        async fn is_valid(&self, _cx: &Cx, _conn: &mut Self::Connection) -> bool {
            self.call(Hook::Validate);
            true
        }

        fn release_check(&self, _conn: &mut Self::Connection) -> bool {
            self.call(Hook::Release);
            true
        }

        fn authentication_state(&self, conn: &Self::Connection) -> Option<String> {
            self.authentication(conn)
        }

        fn clear_authentication_state(&self, conn: &mut Self::Connection) -> bool {
            self.clear_authentication(conn)
        }

        fn disconnect(&self, conn: Self::Connection) {
            self.disconnect_owned(conn);
        }
    }

    fn config(capacity: usize) -> DbPoolConfig {
        DbPoolConfig::with_max_size(capacity)
            .max_connections_per_client(Some(capacity))
            .connection_timeout(Duration::from_secs(30))
    }

    fn assert_hook_panic<T>(result: std::thread::Result<T>, expected: Hook) {
        let Err(payload) = result else {
            panic!("{expected:?} callback must retain its outward panic");
        };
        assert_eq!(payload.downcast_ref::<Hook>(), Some(&expected));
    }

    #[test]
    fn warm_up_releases_its_reservations_on_manager_panic() {
        for hook in [Hook::Connect, Hook::Authentication] {
            let pool = DbPool::new(CallbackManager::new(), config(1).min_idle(1));
            pool.manager.arm(hook);
            assert_hook_panic(catch_unwind(AssertUnwindSafe(|| pool.warm_up())), hook);
            assert_eq!(pool.stats().total, 0);
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
            assert_eq!(pool.warm_up(), 1);
            let recovered = pool.get().expect("capacity recovered");
            assert_eq!(recovered.id, if hook == Hook::Connect { 1 } else { 2 });
        }
    }

    #[test]
    fn sync_checkout_callback_panics_release_capacity_and_client_quota() {
        init_test("sync_checkout_callback_panics_release_capacity_and_client_quota");
        for hook in [
            Hook::Connect,
            Hook::Validate,
            Hook::Authentication,
            Hook::ClearAuthentication,
        ] {
            let pool = DbPool::new(CallbackManager::new(), config(1));
            if hook != Hook::Connect {
                pool.get_for_client("client").unwrap().return_to_pool();
            }
            pool.manager
                .unexpected_authentication
                .store(hook == Hook::ClearAuthentication, Ordering::SeqCst);
            pool.manager.arm(hook);
            assert_hook_panic(
                catch_unwind(AssertUnwindSafe(|| pool.get_for_client("client"))),
                hook,
            );
            assert_eq!(pool.stats().total, 0, "{hook:?}");
            assert!(pool.inner.lock().client_connections.is_empty(), "{hook:?}");
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0, "{hook:?}");
            pool.manager
                .unexpected_authentication
                .store(false, Ordering::SeqCst);

            let recovered = pool.get_for_client("client").expect("same client recovers");
            assert_eq!(recovered.id, if hook == Hook::Connect { 1 } else { 2 });
            assert!(matches!(
                pool.get_for_client("client"),
                Err(DbPoolError::ClientQuotaExceeded(_))
            ));
            recovered.return_to_pool();
            pool.close();
            assert_eq!(pool.stats().total, 0);
            assert!(pool.inner.lock().client_connections.is_empty());
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        }
        crate::test_complete!("sync_checkout_callback_panics_release_capacity_and_client_quota");
    }

    #[test]
    fn sync_return_callback_panics_retire_only_the_returned_client_slot() {
        init_test("sync_return_callback_panics_retire_only_the_returned_client_slot");
        for hook in [Hook::Release, Hook::Authentication] {
            let pool = DbPool::new(CallbackManager::new(), config(2));
            let first = pool.get_for_client("client").unwrap();
            let second = pool.get_for_client("client").unwrap();
            pool.manager.arm(hook);
            assert_hook_panic(
                catch_unwind(AssertUnwindSafe(|| first.return_to_pool())),
                hook,
            );
            assert_eq!(pool.stats().total, 1);
            assert_eq!(pool.stats().total_discards, 1);
            assert_eq!(pool.inner.lock().client_connections.get("client"), Some(&1));
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 1);

            let replacement = pool
                .get_for_client("client")
                .expect("one refunded client slot");
            assert_eq!(replacement.id, 3);
            assert!(matches!(
                pool.get_for_client("client"),
                Err(DbPoolError::ClientQuotaExceeded(_))
            ));
            drop(second);
            drop(replacement);
            pool.close();
            assert_eq!(pool.stats().total, 0);
            assert!(pool.inner.lock().client_connections.is_empty());
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        }
        crate::test_complete!("sync_return_callback_panics_retire_only_the_returned_client_slot");
    }

    #[test]
    fn return_hook_unwind_preserves_primary_panic_when_disconnect_also_panics() {
        init_test("return_hook_unwind_preserves_primary_panic_when_disconnect_also_panics");
        for hook in [Hook::Release, Hook::Authentication] {
            let pool = DbPool::new(CallbackManager::new(), config(1));
            let holder = pool.get_for_client("client").unwrap();
            pool.manager.arm(hook);
            pool.manager.panic_disconnect.store(true, Ordering::SeqCst);
            assert_hook_panic(catch_unwind(AssertUnwindSafe(|| drop(holder))), hook);
            assert_eq!(pool.stats().total_disconnect_failures, 1);
            pool.get_for_client("client")
                .expect("sync replacement")
                .return_to_pool();
            pool.close();
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);

            let cx = Cx::for_testing();
            let pool = AsyncDbPool::new(CallbackManager::new(), config(1));
            let holder = block_on(pool.get_for_client(&cx, "client")).unwrap();
            pool.manager.arm(hook);
            pool.manager.panic_disconnect.store(true, Ordering::SeqCst);
            assert_hook_panic(catch_unwind(AssertUnwindSafe(|| drop(holder))), hook);
            assert_eq!(pool.stats().total_disconnect_failures, 1);
            block_on(pool.get_for_client(&cx, "client"))
                .expect("async replacement")
                .return_to_pool();
            pool.close();
            assert!(pool.inner.lock().client_connections.is_empty());
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        }
        crate::test_complete!(
            "return_hook_unwind_preserves_primary_panic_when_disconnect_also_panics"
        );
    }

    #[test]
    fn sync_authentication_refusal_preserves_disconnect_panic_after_retirement() {
        init_test("sync_authentication_refusal_preserves_disconnect_panic_after_retirement");
        let pool = DbPool::new(CallbackManager::new(), config(1));
        let mut holder = pool.get_for_client("client").unwrap();
        holder.authenticated_for = Some("client".to_owned());
        holder.return_to_pool();
        pool.manager
            .unexpected_authentication
            .store(true, Ordering::SeqCst);
        pool.manager.arm(Hook::Disconnect);
        assert_hook_panic(
            catch_unwind(AssertUnwindSafe(|| pool.get_for_client("client"))),
            Hook::Disconnect,
        );
        assert_eq!(pool.stats().total, 0);
        assert!(pool.inner.lock().client_connections.is_empty());
        pool.manager
            .unexpected_authentication
            .store(false, Ordering::SeqCst);
        pool.get_for_client("client")
            .expect("replacement after refusal")
            .return_to_pool();
        pool.close();
        assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        crate::test_complete!(
            "sync_authentication_refusal_preserves_disconnect_panic_after_retirement"
        );
    }

    #[test]
    fn async_checkout_callback_panics_release_capacity_and_client_quota() {
        init_test("async_checkout_callback_panics_release_capacity_and_client_quota");
        for hook in [
            Hook::Connect,
            Hook::Validate,
            Hook::Authentication,
            Hook::ClearAuthentication,
        ] {
            let cx = Cx::for_testing();
            let pool = AsyncDbPool::new(CallbackManager::new(), config(1));
            if hook != Hook::Connect {
                block_on(pool.get_for_client(&cx, "client"))
                    .unwrap()
                    .return_to_pool();
            }
            pool.manager
                .unexpected_authentication
                .store(hook == Hook::ClearAuthentication, Ordering::SeqCst);
            pool.manager.arm(hook);
            assert_hook_panic(
                catch_unwind(AssertUnwindSafe(|| {
                    block_on(pool.get_for_client(&cx, "client"))
                })),
                hook,
            );
            assert_eq!(pool.stats().total, 0, "{hook:?}");
            assert!(pool.inner.lock().client_connections.is_empty(), "{hook:?}");
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0, "{hook:?}");
            pool.manager
                .unexpected_authentication
                .store(false, Ordering::SeqCst);
            let recovered =
                block_on(pool.get_for_client(&cx, "client")).expect("same client recovers");
            assert_eq!(recovered.id, if hook == Hook::Connect { 1 } else { 2 });
            recovered.return_to_pool();
            pool.close();
            assert_eq!(pool.stats().total, 0);
            assert!(pool.inner.lock().client_connections.is_empty());
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        }
        crate::test_complete!("async_checkout_callback_panics_release_capacity_and_client_quota");
    }

    #[derive(Default)]
    struct WakeCounter(AtomicUsize);

    impl Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn async_return_hook_panics_wake_the_fifo_successor_without_overtaking() {
        init_test("async_return_hook_panics_wake_the_fifo_successor_without_overtaking");
        for hook in [Hook::Release, Hook::Authentication] {
            let cx = Cx::for_testing();
            let pool = AsyncDbPool::new(CallbackManager::new(), config(1));
            let holder = block_on(pool.get_for_client(&cx, "holder")).unwrap();
            let first_wakes = Arc::new(WakeCounter::default());
            let second_wakes = Arc::new(WakeCounter::default());
            let first_waker = Waker::from(Arc::clone(&first_wakes));
            let second_waker = Waker::from(second_wakes);
            let mut first_context = Context::from_waker(&first_waker);
            let mut second_context = Context::from_waker(&second_waker);
            let mut first = std::pin::pin!(pool.get_for_client(&cx, "first"));
            let mut second = std::pin::pin!(pool.get_for_client(&cx, "second"));
            assert!(first.as_mut().poll(&mut first_context).is_pending());
            assert!(second.as_mut().poll(&mut second_context).is_pending());
            assert_eq!(pool.stats().pending_waiters, 2);
            let before = first_wakes.0.load(Ordering::SeqCst);
            pool.manager.arm(hook);
            assert_hook_panic(
                catch_unwind(AssertUnwindSafe(|| holder.return_to_pool())),
                hook,
            );
            assert_eq!(pool.stats().total, 0);
            assert!(pool.inner.lock().client_connections.is_empty());
            assert!(first_wakes.0.load(Ordering::SeqCst) > before);
            assert!(
                second.as_mut().poll(&mut second_context).is_pending(),
                "FIFO order"
            );
            let Poll::Ready(Ok(first_connection)) = first.as_mut().poll(&mut first_context) else {
                panic!("{hook:?}: first queued borrower must acquire after retirement");
            };
            assert_eq!(first_connection.id, 2);
            assert_eq!(pool.stats().pending_waiters, 1);
            first_connection.return_to_pool();
            let Poll::Ready(Ok(second_connection)) = second.as_mut().poll(&mut second_context)
            else {
                panic!("{hook:?}: second queued borrower must follow the first");
            };
            assert_eq!(second_connection.id, 2);
            second_connection.return_to_pool();
            pool.close();
            assert_eq!(pool.stats().pending_waiters, 0);
            assert_eq!(pool.stats().total_creates, 2);
            assert_eq!(pool.stats().total_timeouts, 0);
            assert!(pool.inner.lock().client_connections.is_empty());
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        }
        crate::test_complete!(
            "async_return_hook_panics_wake_the_fifo_successor_without_overtaking"
        );
    }

    #[test]
    fn async_reset_and_return_callback_panics_release_the_entire_lease() {
        init_test("async_reset_and_return_callback_panics_release_the_entire_lease");
        for hook in [Hook::Release, Hook::Authentication] {
            let cx = Cx::for_testing();
            let pool = AsyncDbPool::new(CallbackManager::new(), config(1));
            let holder = block_on(pool.get_for_client(&cx, "client")).unwrap();
            pool.manager.arm(hook);
            assert_hook_panic(
                catch_unwind(AssertUnwindSafe(|| block_on(holder.reset_and_return(&cx)))),
                hook,
            );
            assert_eq!(pool.stats().total, 0);
            assert_eq!(pool.stats().total_discards, 1);
            assert!(pool.inner.lock().client_connections.is_empty());
            let replacement = block_on(pool.get_for_client(&cx, "client")).expect("reset recovery");
            assert_eq!(replacement.id, 2);
            replacement.return_to_pool();
            pool.close();
            assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
        }
        crate::test_complete!("async_reset_and_return_callback_panics_release_the_entire_lease");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_async_return_callback_panics_recover_a_parked_client() {
        init_test("native_async_return_callback_panics_recover_a_parked_client");
        for workers in [0, 2] {
            for hook in [Hook::Release, Hook::Authentication] {
                let builder = if workers == 0 {
                    crate::runtime::RuntimeBuilder::current_thread()
                } else {
                    crate::runtime::RuntimeBuilder::new().worker_threads(workers)
                };
                let runtime = builder.build().expect("native pool callback runtime");
                runtime.block_on(runtime.handle().spawn(async move {
                    let cx: Cx = Cx::current().expect("native task context");
                    let pool = Arc::new(AsyncDbPool::new(CallbackManager::new(), config(1)));
                    let holder = pool.get_for_client(&cx, "holder").await.unwrap();
                    let parked = Arc::new(AtomicBool::new(false));
                    let child_parked = Arc::clone(&parked);
                    let child_pool = Arc::clone(&pool);
                    let mut waiter = cx
                        .spawn(move |waiter_cx| async move {
                            let mut acquisition = std::pin::pin!(
                                child_pool.get_for_client_outcome(&waiter_cx, "next")
                            );
                            poll_fn(|task_cx| {
                                let result = acquisition.as_mut().poll(task_cx);
                                if result.is_pending() {
                                    child_parked.store(true, Ordering::Release);
                                }
                                result
                            })
                            .await
                            .map(|connection| {
                                let id = connection.id;
                                connection.return_to_pool();
                                id
                            })
                        })
                        .expect("spawn queued borrower");
                    for _ in 0..512 {
                        if parked.load(Ordering::Acquire) && pool.stats().pending_waiters == 1 {
                            break;
                        }
                        yield_now().await;
                    }
                    let reached_pending =
                        parked.load(Ordering::Acquire) && pool.stats().pending_waiters == 1;
                    pool.manager.arm(hook);
                    let panic = catch_unwind(AssertUnwindSafe(|| holder.return_to_pool()));
                    let joined =
                        crate::time::timeout(cx.now(), Duration::from_secs(2), waiter.join(&cx))
                            .await;
                    if joined.is_err() {
                        // Bound the old-code failure and retire the parked
                        // child before asserting, rather than leaking it.
                        pool.close();
                        waiter.abort();
                        let _ = waiter.join(&cx).await;
                    }
                    let terminal = pool.stats();
                    pool.close();
                    assert_hook_panic(panic, hook);
                    assert!(
                        reached_pending,
                        "workers={workers}, hook={hook:?}: real Pending witness"
                    );
                    assert!(
                        matches!(&joined, Ok(Ok(Outcome::Ok(2)))),
                        "workers={workers}, hook={hook:?}: {joined:?}"
                    );
                    assert_eq!(terminal.total_creates, 2);
                    assert_eq!(terminal.total_discards, 1);
                    assert_eq!(terminal.total_timeouts, 0);
                    assert_eq!(terminal.pending_waiters, 0);
                    assert!(pool.inner.lock().client_connections.is_empty());
                    assert_eq!(pool.manager.live.load(Ordering::SeqCst), 0);
                }));
                let drain = runtime.shutdown_drained(Duration::from_secs(5));
                assert_eq!(
                    drain.outcome,
                    crate::runtime::RootDrainOutcome::Quiescent,
                    "workers={workers}, hook={hook:?}: {drain:?}"
                );
                assert_eq!(drain.live_tasks, 0);
                assert_eq!(drain.live_regions, 0);
                assert_eq!(drain.pending_spawns, 0);
                assert_eq!(drain.pending_obligations, 0);
                assert_eq!(drain.queued_finalizers, 0);
                assert!(!drain.has_pending_obligation_posts);
                assert!(runtime.is_quiescent());
            }
        }
        crate::test_complete!("native_async_return_callback_panics_recover_a_parked_client");
    }
}
