//! Caller-owned, bounded asynchronous active-health discovery.

use super::{
    ActiveHealthConfig, Change, Discover, EndpointHealth, HealthProbeKind, ProbeBackoff,
    ProbeEntry, ProbeOutcome,
};
use crate::channel::OwnedCancelRegistration;
use crate::cx::{Cx, cap::CapMask};
use crate::net::TcpStream;
use crate::sync::{AcquireError, Notify, Semaphore};
use crate::time::{Sleep, TimerDriverHandle};
use crate::types::Time;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::fmt;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

/// A probe owned and polled by its refreshing caller.
pub type HealthProbeFuture<'a> = Pin<Box<dyn Future<Output = ProbeOutcome> + Send + 'a>>;

/// Asynchronous endpoint liveness check.
///
/// A probe must release its I/O and other owned resources when dropped. The
/// discovery never spawns a probe task: timeout, owner cancellation, or dropping
/// refresh drops the probe future. A probe must not detach work that outlives it.
/// Closures accepting owned `(Cx, K, HealthProbeKind)` implement this trait.
pub trait AsyncHealthProbe<K>: Send + Sync {
    /// Whether this implementation understands the requested protocol.
    fn supports_kind(&self, _kind: &HealthProbeKind) -> bool {
        true
    }

    /// Start one check. The adapter supplies its restricted caller context.
    fn probe(&self, cx: Cx, endpoint: K, kind: HealthProbeKind) -> HealthProbeFuture<'_>;
}

impl<K, P, F> AsyncHealthProbe<K> for P
where
    P: Fn(Cx, K, HealthProbeKind) -> F + Send + Sync,
    F: Future<Output = ProbeOutcome> + Send + 'static,
{
    fn probe(&self, cx: Cx, endpoint: K, kind: HealthProbeKind) -> HealthProbeFuture<'_> {
        Box::pin(self(cx, endpoint, kind))
    }
}

/// Native TCP-connect liveness probe, without DNS or a blocking worker.
///
/// This checks socket reachability, not application readiness. HTTP and gRPC
/// probe kinds are rejected at discovery construction; supply an asynchronous
/// application probe for those protocols.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpHealthProbe;

impl AsyncHealthProbe<SocketAddr> for TcpHealthProbe {
    fn supports_kind(&self, kind: &HealthProbeKind) -> bool {
        matches!(kind, HealthProbeKind::Tcp)
    }

    fn probe(&self, cx: Cx, endpoint: SocketAddr, _kind: HealthProbeKind) -> HealthProbeFuture<'_> {
        let ambient = Cx::current();
        Box::pin(async move {
            let mut connect = std::pin::pin!(TcpStream::connect_socket_addr(endpoint));
            let result = poll_fn(|task| {
                with_health_context(&cx, ambient.as_ref(), |_| connect.as_mut().poll(task))
            })
            .await;
            match result {
                Ok(stream) => {
                    drop(stream);
                    ProbeOutcome::Healthy
                }
                Err(_) => ProbeOutcome::Unhealthy,
            }
        })
    }
}

/// Bounded asynchronous health-check policy.
#[derive(Debug, Clone)]
pub struct AsyncHealthConfig {
    /// Protocol passed to each probe implementation.
    pub probe_kind: HealthProbeKind,
    /// Delay after a successful probe, measured from that probe's completion.
    pub probe_interval: Duration,
    /// Exponential retry schedule after an unsuccessful or timed-out probe.
    pub failure_backoff: ProbeBackoff,
    /// Per-probe timeout, beginning when that probe is admitted.
    pub probe_timeout: Duration,
    /// Maximum simultaneously owned probe futures, from 1 through 1024.
    pub max_concurrent_probes: usize,
    /// Maximum retained topology size, from 1 through 65536.
    pub max_endpoints: usize,
}

impl AsyncHealthConfig {
    /// Create a policy with a 30-second interval and three-second probe timeout.
    #[must_use]
    pub fn new(probe_kind: HealthProbeKind) -> Self {
        Self {
            probe_kind,
            probe_interval: Duration::from_secs(30),
            failure_backoff: ProbeBackoff::default(),
            probe_timeout: Duration::from_secs(3),
            max_concurrent_probes: 16,
            max_endpoints: 1024,
        }
    }

    fn validate<E>(&self) -> Result<(), AsyncHealthDiscoveryError<E>> {
        if self.probe_interval.is_zero()
            || self.probe_timeout.is_zero()
            || self.failure_backoff.base().is_zero()
            || self.failure_backoff.max() < self.failure_backoff.base()
        {
            return Err(AsyncHealthDiscoveryError::InvalidConfig(
                "interval, timeout, and backoff must be positive; maximum backoff must cover base",
            ));
        }
        if !(1..=1024).contains(&self.max_concurrent_probes)
            || !(1..=65536).contains(&self.max_endpoints)
        {
            return Err(AsyncHealthDiscoveryError::InvalidConfig(
                "probe concurrency must be 1..=1024 and topology capacity 1..=65536",
            ));
        }
        Ok(())
    }
}

/// Health refresh failed without committing that round's probe results.
#[derive(Debug)]
#[non_exhaustive]
pub enum AsyncHealthDiscoveryError<E> {
    /// Invalid local bounds, timing, or probe protocol.
    InvalidConfig(&'static str),
    /// Missing I/O/time authority or a different timer-driver identity.
    Authority(&'static str),
    /// An owner was cancelled or its context deadline expired.
    Cancelled,
    /// Admission to the one active refresh failed.
    Acquire(AcquireError),
    /// The underlying topology source failed.
    Discover(E),
    /// The source exceeded the configured bound or returned duplicate keys.
    InvalidTopology(&'static str),
}

impl<E: fmt::Display> fmt::Display for AsyncHealthDiscoveryError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => write!(f, "invalid async health config: {message}"),
            Self::Authority(message) => write!(f, "async health authority: {message}"),
            Self::Cancelled => f.write_str("async health refresh cancelled"),
            Self::Acquire(error) => write!(f, "async health admission failed: {error}"),
            Self::Discover(error) => write!(f, "async health source failed: {error}"),
            Self::InvalidTopology(message) => write!(f, "invalid health topology: {message}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for AsyncHealthDiscoveryError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Acquire(error) => Some(error),
            Self::Discover(error) => Some(error),
            _ => None,
        }
    }
}

/// One completed refresh, including probes invalidated by topology changes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AsyncHealthRefresh {
    /// Completed probes, including timed-out and subsequently discarded probes.
    pub probed: usize,
    /// Probes that reached their own timeout; these count as unhealthy.
    pub timed_out: usize,
    /// Completed probes discarded after removal, replacement, or invalidation.
    pub discarded: usize,
    /// Healthy endpoints in the resulting cached snapshot.
    pub healthy: usize,
}

struct HealthEntry {
    identity: Arc<()>,
    probe: ProbeEntry,
}

impl Default for HealthEntry {
    fn default() -> Self {
        Self {
            identity: Arc::new(()),
            probe: ProbeEntry::default(),
        }
    }
}

struct HealthState<K> {
    entries: HashMap<K, HealthEntry>,
    order: Vec<K>,
    delivered: Vec<K>,
}

impl<K> Default for HealthState<K> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: Vec::new(),
            delivered: Vec::new(),
        }
    }
}

impl<K: Clone + Eq + std::hash::Hash> HealthState<K> {
    fn healthy(&self) -> Vec<K> {
        self.order
            .iter()
            .filter(|key| self.entries.get(*key).is_some_and(|entry| entry.probe.status.is_healthy()))
            .cloned()
            .collect()
    }

    fn reconcile(&mut self, order: Vec<K>, changes: Vec<Change<K>>) {
        let known: HashSet<_> = order.iter().collect();
        self.entries.retain(|key, _| known.contains(key));
        // A source may remove and reinsert the same key in one change batch.
        // Its old probe must not certify the new endpoint incarnation.
        for change in changes {
            if let Change::Remove(key) = change {
                self.entries.remove(&key);
            }
        }
        for key in &order {
            self.entries.entry(key.clone()).or_default();
        }
        self.order = order;
    }
}

/// Active-health filtering whose asynchronous probes belong to the caller.
///
/// Call [`Self::refresh`] or await [`Self::run`] from an existing task. Cached [`Discover`] operations
/// never call the source, execute a probe, or wait for the active refresh. Use a
/// cached source such as [`super::AsyncDnsServiceDiscovery`] to keep the source's
/// own synchronous `poll_discover` from blocking a runtime worker.
///
/// Unknown endpoints are withheld until healthy. Failed probes and per-probe
/// timeouts withdraw endpoints and use exponential backoff. Concurrent refreshes
/// serialize asynchronously and recheck each endpoint's due time. No background
/// task is created. Cancellation/drop releases all probe futures and admission;
/// it never turns cancellation into an unhealthy result or installs a cooldown.
/// Custom probe futures must be cancellation-correct on drop.
///
/// Each successful round rechecks topology before committing results. Removed
/// endpoints and explicit remove/reinsert changes cannot be resurrected by old
/// probes. Source errors or invalid snapshots retain the last accepted state;
/// a valid topology accepted at round start remains accepted if the round later
/// fails. New endpoints discovered at round completion remain unknown until the
/// next refresh. Keys must identify an endpoint incarnation whenever the source
/// cannot report an intervening removal. One consumer owns each change cursor.
pub struct AsyncHealthDiscovery<D: Discover, P> {
    inner: D,
    config: AsyncHealthConfig,
    schedule: ActiveHealthConfig,
    probe: P,
    clock: TimerDriverHandle,
    refreshing: Semaphore,
    running: Semaphore,
    invalidated: Notify,
    state: Mutex<HealthState<D::Key>>,
}

impl<D: Discover, P: AsyncHealthProbe<D::Key>> AsyncHealthDiscovery<D, P> {
    /// Validate policy and bind all health timing to the caller's timer driver.
    pub fn new(
        cx: &Cx,
        inner: D,
        config: AsyncHealthConfig,
        probe: P,
    ) -> Result<Self, AsyncHealthDiscoveryError<D::Error>> {
        config.validate()?;
        if !probe.supports_kind(&config.probe_kind) {
            return Err(AsyncHealthDiscoveryError::InvalidConfig(
                "probe implementation does not support the configured protocol",
            ));
        }
        check_context(cx)?;
        if let Some(current) = Cx::current() {
            check_context(&current)?;
        }
        let clock = cx.timer_driver().ok_or(AsyncHealthDiscoveryError::Authority(
            "an authorized timer driver is required",
        ))?;
        if cx.io_driver_handle().is_none() {
            return Err(AsyncHealthDiscoveryError::Authority("a native I/O driver is required"));
        }
        let schedule = ActiveHealthConfig::new(config.probe_kind.clone())
            .probe_interval(config.probe_interval)
            .failure_backoff(config.failure_backoff);
        Ok(Self {
            inner,
            config,
            schedule,
            probe,
            clock,
            refreshing: Semaphore::new(1),
            running: Semaphore::new(1),
            invalidated: Notify::new(),
            state: Mutex::new(HealthState::default()),
        })
    }

    /// Source topology, for separately driving asynchronous DNS refresh.
    #[must_use]
    pub const fn inner(&self) -> &D {
        &self.inner
    }

    /// The validated health policy.
    #[must_use]
    pub const fn config(&self) -> &AsyncHealthConfig {
        &self.config
    }

    /// Last accepted result for one known endpoint.
    #[must_use]
    pub fn endpoint_health(&self, key: &D::Key) -> Option<EndpointHealth<D::Key>> {
        self.state.lock().entries.get(key).map(|entry| EndpointHealth {
            endpoint: key.clone(),
            status: entry.probe.status,
            consecutive_failures: entry.probe.consecutive_failures,
            probe_count: entry.probe.probe_count,
            transition_count: entry.probe.transition_count,
            next_probe_at: entry.probe.next_probe_at,
        })
    }

    /// Make all known endpoints due and invalidate any in-flight probe results.
    ///
    /// Previously accepted health remains visible until the next result. An
    /// invalidation during refresh survives that round's completion. An idle
    /// [`Self::run`] wakes immediately to start the next refresh.
    pub fn invalidate(&self) {
        {
            for entry in self.state.lock().entries.values_mut() {
                entry.identity = Arc::new(());
                entry.probe.next_probe_at = None;
            }
        }
        // Wakers may reenter discovery; never invoke them under the state lock.
        self.invalidated.notify_waiters();
    }

    /// Continuously refresh readiness in the task polling this future.
    ///
    /// Refresh immediately, then wait until the earliest endpoint probe is due
    /// or `topology_interval` has elapsed since the previous round completed.
    /// The latter bounds how long a newly discovered endpoint waits for its
    /// first check, including when the topology is empty. Failed probes retain
    /// their configured exponential backoff; missed ticks are not replayed.
    /// [`Self::invalidate`] interrupts the wait without losing a concurrent
    /// invalidation. Source implementations with their own async refresh, such
    /// as DNS discovery, still require that refresh to be driven separately.
    ///
    /// Exactly one continuous runner is admitted at a time. Additional runners
    /// wait with cancellation support; manual [`Self::refresh`] calls remain
    /// available and share the existing one-round admission gate. Every round
    /// is bounded by the health policy, and immediately due rounds yield to the
    /// executor instead of spinning in one poll.
    ///
    /// This future creates no task. Await it in an owned task or scope. It runs
    /// until an owner cancels/expires or a refresh fails, returning that error.
    /// Topology and probe-result publication retain [`Self::refresh`]'s
    /// semantics, including topology accepted before a later round failure.
    /// Dropping it releases
    /// its timers, waiters, probes and admission permits. The caller, original
    /// ambient owner and current polling task keep the same authority and
    /// cancellation guarantees as [`Self::refresh`], including while idle.
    pub async fn run(
        &self,
        cx: &Cx,
        topology_interval: Duration,
    ) -> Result<(), AsyncHealthDiscoveryError<D::Error>> {
        if topology_interval.is_zero() {
            return Err(AsyncHealthDiscoveryError::InvalidConfig(
                "topology polling interval must be positive",
            ));
        }
        let mut owner = RefreshOwner::new(cx);
        let operation = async {
            let _runner = self.running.acquire(cx, 1).await
                .map_err(AsyncHealthDiscoveryError::Acquire)?;
            loop {
                // Capture even a broadcast during an empty-topology refresh:
                // no endpoint deadline could otherwise retain that invalidation.
                let mut invalidated = std::pin::pin!(self.invalidated.notified());
                invalidated.as_mut().enable();
                self.refresh(cx).await?;
                let now = self.clock.now();
                let topology_deadline = now + topology_interval;
                if topology_deadline <= now {
                    return Err(AsyncHealthDiscoveryError::InvalidConfig(
                        "topology polling interval exceeds the remaining clock range",
                    ));
                }
                let deadline = self.state.lock().entries.values()
                    .map(|entry| entry.probe.next_probe_at.unwrap_or(now))
                    .fold(topology_deadline, Time::min);
                let mut sleep = Sleep::with_timer_driver(deadline, self.clock.clone());
                let mut ready = false;
                poll_fn(|task| {
                    if ready {
                        return Poll::Ready(());
                    }
                    if invalidated.as_mut().poll(task).is_ready()
                        || Pin::new(&mut sleep).poll_deadline(task).is_ready()
                    {
                        // At most one completed round per poll even when an
                        // invalidation or an overdue probe makes this ready now.
                        ready = true;
                        task.waker().wake_by_ref();
                    }
                    Poll::Pending
                }).await;
            }
        };
        let mut operation = std::pin::pin!(operation);
        poll_fn(|task| {
            owner.check(task)?;
            self.check_drivers(cx)?;
            owner.with_poll_authority(|| operation.as_mut().poll(task))
        }).await
    }

    fn check_drivers(&self, cx: &Cx) -> Result<(), AsyncHealthDiscoveryError<D::Error>> {
        let timer = cx.timer_driver().ok_or(AsyncHealthDiscoveryError::Authority(
            "an authorized timer driver is required",
        ))?;
        if !timer.ptr_eq(&self.clock) {
            return Err(AsyncHealthDiscoveryError::Authority(
                "refresh must use the original timer driver",
            ));
        }
        if cx.io_driver_handle().is_none() {
            return Err(AsyncHealthDiscoveryError::Authority("a native I/O driver is required"));
        }
        Ok(())
    }

    fn topology(&self) -> Result<(Vec<D::Key>, Vec<Change<D::Key>>), AsyncHealthDiscoveryError<D::Error>> {
        let changes = self.inner.poll_discover().map_err(AsyncHealthDiscoveryError::Discover)?;
        let endpoints = self.inner.endpoints();
        if endpoints.len() > self.config.max_endpoints {
            return Err(AsyncHealthDiscoveryError::InvalidTopology("endpoint capacity exceeded"));
        }
        if changes.len() > self.config.max_endpoints * 2 {
            return Err(AsyncHealthDiscoveryError::InvalidTopology("change batch capacity exceeded"));
        }
        let unique: HashSet<_> = endpoints.iter().collect();
        if unique.len() != endpoints.len() {
            return Err(AsyncHealthDiscoveryError::InvalidTopology("duplicate endpoint key"));
        }
        Ok((endpoints, changes))
    }

    /// Probe due endpoints with bounded concurrency, then publish atomically.
    ///
    /// This also reconciles a valid empty topology, immediately withdrawing all
    /// routes. The original caller, initial ambient owner, and subsequent polling
    /// task each retain independent cancellation/deadline wake registrations.
    pub async fn refresh(&self, cx: &Cx) -> Result<AsyncHealthRefresh, AsyncHealthDiscoveryError<D::Error>> {
        let mut owner = RefreshOwner::new(cx);
        let ambient = owner.ambient.as_ref().map(|context| context.cancellation.cx().clone());
        let operation = async {
            let _permit = self.refreshing.acquire(cx, 1).await.map_err(AsyncHealthDiscoveryError::Acquire)?;
            check_owners(cx, ambient.as_ref())?;
            let (topology, changes) = with_health_context(cx, ambient.as_ref(), |_| self.topology())?;
            check_owners(cx, ambient.as_ref())?;
            // Custom clocks and checkpoint evidence can call application code.
            // Finish those callbacks before acquiring the health-state lock.
            let now = self.clock.now();
            check_owners(cx, ambient.as_ref())?;
            let mut due = {
                let mut state = self.state.lock();
                state.reconcile(topology, changes);
                state.order.iter().filter_map(|key| {
                    let entry = state.entries.get(key)?;
                    entry.probe.should_probe(now).then(|| (key.clone(), entry.identity.clone()))
                }).collect::<Vec<_>>().into_iter()
            };
            let mut active = Vec::<PendingProbe<'_, D::Key>>::new();
            let mut completed = Vec::new();
            let mut report = AsyncHealthRefresh::default();
            loop {
                while active.len() < self.config.max_concurrent_probes {
                    check_owners(cx, ambient.as_ref())?;
                    let Some((key, identity)) = due.next() else { break };
                    let deadline = Sleep::with_timer_driver(
                        self.clock.now() + self.config.probe_timeout, self.clock.clone(),
                    );
                    let future = with_health_context(cx, ambient.as_ref(), |probe_cx| {
                        self.probe.probe(
                            probe_cx,
                            key.clone(), self.config.probe_kind.clone(),
                        )
                    });
                    active.push(PendingProbe { key, identity, future, deadline });
                }
                if active.is_empty() {
                    break;
                }
                let result = poll_fn(|task| {
                    for index in 0..active.len() {
                        check_owners(cx, ambient.as_ref())?;
                        let probe = &mut active[index];
                        let expired = Pin::new(&mut probe.deadline).poll_deadline(task).is_ready();
                        let outcome = if expired {
                            Poll::Ready(ProbeOutcome::Unhealthy)
                        } else {
                            with_health_context(cx, ambient.as_ref(), |_| probe.future.as_mut().poll(task))
                        };
                        check_owners(cx, ambient.as_ref())?;
                        if let Poll::Ready(outcome) = outcome {
                            // A callback may advance a deterministic clock in
                            // its final poll; expiration still wins that race.
                            let expired = expired || self.clock.now() >= probe.deadline.deadline();
                            let probe = active.swap_remove(index);
                            return Poll::Ready(Ok::<_, AsyncHealthDiscoveryError<D::Error>>((
                                probe.key, probe.identity,
                                if expired { ProbeOutcome::Unhealthy } else { outcome },
                                self.clock.now(), expired,
                            )));
                        }
                    }
                    Poll::Pending
                }).await?;
                report.probed += 1;
                report.timed_out += usize::from(result.4);
                completed.push(result);
                // A large all-ready topology must not monopolize its worker.
                if report.probed % 64 == 0 {
                    let mut yielded = false;
                    poll_fn(|task| {
                        if yielded { Poll::Ready(()) } else {
                            yielded = true;
                            task.waker().wake_by_ref();
                            Poll::Pending
                        }
                    }).await;
                }
            }
            check_owners(cx, ambient.as_ref())?;
            let (topology, changes) = with_health_context(cx, ambient.as_ref(), |_| self.topology())?;
            check_owners(cx, ambient.as_ref())?;
            let mut state = self.state.lock();
            state.reconcile(topology, changes);
            for (key, identity, outcome, finished, _) in completed {
                if let Some(entry) = state.entries.get_mut(&key)
                    .filter(|entry| Arc::ptr_eq(&entry.identity, &identity))
                {
                    entry.probe.record_probe(outcome, finished, &self.schedule);
                } else {
                    report.discarded += 1;
                }
            }
            report.healthy = state.healthy().len();
            Ok(report)
        };
        let mut operation = std::pin::pin!(operation);
        poll_fn(|task| {
            owner.check(task)?;
            self.check_drivers(cx)?;
            owner.with_poll_authority(|| operation.as_mut().poll(task))
        }).await
    }
}

struct PendingProbe<'a, K> {
    key: K,
    identity: Arc<()>,
    future: HealthProbeFuture<'a>,
    deadline: Sleep,
}

impl<D: Discover, P> Discover for AsyncHealthDiscovery<D, P> {
    type Key = D::Key;
    type Error = Infallible;

    fn poll_discover(&self) -> Result<Vec<Change<Self::Key>>, Infallible> {
        let mut state = self.state.lock();
        let current = state.healthy();
        let before: HashSet<_> = state.delivered.iter().collect();
        let after: HashSet<_> = current.iter().collect();
        let mut changes: Vec<_> = current.iter().filter(|key| !before.contains(key))
            .cloned().map(Change::Insert).collect();
        changes.extend(state.delivered.iter().filter(|key| !after.contains(key)).cloned().map(Change::Remove));
        state.delivered = current;
        Ok(changes)
    }

    fn endpoints(&self) -> Vec<Self::Key> {
        self.state.lock().healthy()
    }
}

impl<D: Discover, P> Discover for &AsyncHealthDiscovery<D, P> {
    type Key = D::Key;
    type Error = Infallible;

    fn poll_discover(&self) -> Result<Vec<Change<Self::Key>>, Infallible> {
        AsyncHealthDiscovery::poll_discover(self)
    }

    fn endpoints(&self) -> Vec<Self::Key> {
        AsyncHealthDiscovery::endpoints(self)
    }
}

impl<D: Discover + fmt::Debug, P> fmt::Debug for AsyncHealthDiscovery<D, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncHealthDiscovery")
            .field("inner", &self.inner)
            .field("config", &self.config)
            .field("known_endpoints", &self.state.lock().entries.len())
            .finish_non_exhaustive()
    }
}

// Installing a Cx replaces the ambient frame; nested guards alone do not
// intersect their masks. Preserve the explicit, captured and current polling
// authorities before invoking callbacks or installing a protocol context.
fn health_context(cx: &Cx, ambient: Option<&Cx>) -> Cx {
    let mut restricted = cx.clone();
    if let Some(ambient) = ambient {
        restricted.runtime_mask = restricted.runtime_mask.intersect(ambient.runtime_mask);
    }
    if let Some(current) = Cx::current() {
        restricted.runtime_mask = restricted.runtime_mask.intersect(current.runtime_mask);
    }
    restricted
}

fn with_health_context<T>(cx: &Cx, ambient: Option<&Cx>, callback: impl FnOnce(Cx) -> T) -> T {
    let restricted = health_context(cx, ambient);
    let _current = restricted.clone().set_current_restricted();
    callback(restricted)
}

fn check_context<E>(cx: &Cx) -> Result<(), AsyncHealthDiscoveryError<E>> {
    let restricted = health_context(cx, None);
    let mask = restricted.runtime_mask;
    let _current = restricted.set_current_restricted();
    cx.checkpoint().map_err(|_| AsyncHealthDiscoveryError::Cancelled)?;
    if !mask.has(CapMask::IO) || !mask.has(CapMask::TIME) {
        return Err(AsyncHealthDiscoveryError::Authority("both I/O and time capabilities are required"));
    }
    Ok(())
}

fn check_owners<E>(cx: &Cx, ambient: Option<&Cx>) -> Result<(), AsyncHealthDiscoveryError<E>> {
    check_context(cx)?;
    if let Some(ambient) = ambient { check_context(ambient)?; }
    if let Some(current) = Cx::current() { check_context(&current)?; }
    Ok(())
}

struct RefreshContext {
    cancellation: OwnedCancelRegistration,
    deadline: Option<Sleep>,
}

impl RefreshContext {
    fn new(cx: Cx) -> Self {
        let deadline = cx.budget_deadline_sleep();
        Self { cancellation: OwnedCancelRegistration::new(cx), deadline }
    }

    fn check<E>(&mut self, task: &mut Context<'_>) -> Result<(), AsyncHealthDiscoveryError<E>> {
        self.cancellation.refresh(task.waker());
        if self.deadline.as_mut().is_some_and(|deadline| Pin::new(deadline).poll_deadline(task).is_ready()) {
            self.deadline = None;
        }
        check_context(self.cancellation.cx())
    }
}

pub(super) struct RefreshOwner {
    caller: RefreshContext,
    ambient: Option<RefreshContext>,
    poller: Option<RefreshContext>,
}

impl RefreshOwner {
    pub(super) fn new(cx: &Cx) -> Self {
        Self {
            caller: RefreshContext::new(cx.clone()),
            ambient: Cx::current().filter(|current| {
                !Arc::ptr_eq(&current.inner, &cx.inner) || current.runtime_mask != cx.runtime_mask
            }).map(RefreshContext::new),
            poller: None,
        }
    }

    fn authority_context(&self) -> Cx {
        health_context(
            self.caller.cancellation.cx(),
            self.ambient.as_ref().map(|owner| owner.cancellation.cx()),
        )
    }

    #[cfg(all(
        not(target_arch = "wasm32"),
        any(not(feature = "slim-runtime-profile"), feature = "service-protocols")
    ))]
    pub(super) fn with_authority<T>(&self, callback: impl FnOnce() -> T) -> T {
        let _current = self.authority_context().set_current_restricted();
        callback()
    }

    fn with_poll_authority<T>(&self, callback: impl FnOnce() -> T) -> T {
        let restricted = self.authority_context();
        // The whole refresh must keep the real polling owner visible to its
        // post-callback cancellation checks. Individual source/probe callbacks
        // still receive the explicit caller identity through with_health_context.
        let mut poller = Cx::current().unwrap_or_else(|| restricted.clone());
        poller.runtime_mask = restricted.runtime_mask;
        let _current = poller.set_current_restricted();
        callback()
    }

    pub(super) fn check<E>(&mut self, task: &mut Context<'_>) -> Result<(), AsyncHealthDiscoveryError<E>> {
        let current = Cx::current();
        // Timer and checkpoint/evidence callbacks need the same intersection
        // as the probe body. Preserve the real poller for wake registration.
        let _current = self.authority_context().set_current_restricted();
        if let Some(current) = &current { check_context(current)?; }
        let current = current.filter(|current| {
            !Arc::ptr_eq(&current.inner, &self.caller.cancellation.cx().inner)
                && !self.ambient.as_ref().is_some_and(|ambient| Arc::ptr_eq(&current.inner, &ambient.cancellation.cx().inner))
        });
        if let Some(current) = current {
            if self.poller.as_ref().is_none_or(|poller| {
                !Arc::ptr_eq(&current.inner, &poller.cancellation.cx().inner)
                    || current.runtime_mask != poller.cancellation.cx().runtime_mask
            }) {
                self.poller = Some(RefreshContext::new(current));
            }
        } else {
            self.poller = None;
        }
        self.caller.check(task)?;
        if let Some(ambient) = &mut self.ambient { ambient.check(task)?; }
        if let Some(poller) = &mut self.poller { poller.check(task)?; }
        Ok(())
    }
}

impl Drop for RefreshOwner {
    fn drop(&mut self) {
        // Retiring a registered Sleep can consult its timer driver's clock for
        // tracing. Keep that callback under the same mask as polling.
        let _current = self.authority_context().set_current_restricted();
        self.caller.deadline = None;
        if let Some(ambient) = &mut self.ambient {
            ambient.deadline = None;
        }
        if let Some(poller) = &mut self.poller {
            poller.deadline = None;
        }
    }
}

#[cfg(test)]
#[path = "async_health_tests.rs"]
mod tests;
