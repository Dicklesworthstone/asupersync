//! Caller-driven native DNS refresh for synchronous service-discovery consumers.

use super::{Change, Discover, dns_changes, sorted_socket_addrs};
use crate::channel::OwnedCancelRegistration;
use crate::cx::{Cx, cap::CapMask};
use crate::net::dns::{
    DnsError, LookupIp, Resolver, ResolverConfig, parse_ip_literal,
    validate_configured_nameservers, validate_lookup_hostname,
};
use crate::sync::{AcquireError, Semaphore};
use crate::time::{Sleep, TimerDriverHandle};
use crate::types::Time;
use parking_lot::Mutex;
use std::collections::HashSet;
use std::convert::Infallible;
use std::fmt;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

/// Configuration for caller-driven native DNS service discovery.
#[derive(Debug, Clone)]
pub struct AsyncDnsDiscoveryConfig {
    /// Hostname or IP literal, including bracketed IPv6 literals.
    pub hostname: String,
    /// Port attached to every discovered address. Must be nonzero.
    pub port: u16,
    /// Maximum time between successful refreshes. Must be nonzero.
    ///
    /// A shorter DNS TTL wins. Zero-TTL DNS answers are immediately eligible
    /// for refresh; numeric literals use this interval without network I/O.
    pub poll_interval: Duration,
    /// Cooldown after a failed lookup. Must be nonzero.
    pub retry_interval: Duration,
    /// Native UDP/TCP resolver policy.
    ///
    /// Non-literal names require explicit nameservers. The discovery owns its
    /// endpoint snapshot and TTL, so its private resolver disables caching:
    /// refreshing never extends an older cached answer's original TTL.
    pub resolver: ResolverConfig,
}

impl AsyncDnsDiscoveryConfig {
    /// Create a policy with a 30-second refresh cap and one-second error cooldown.
    #[must_use]
    pub fn new(hostname: impl Into<String>, port: u16, resolver: ResolverConfig) -> Self {
        Self {
            hostname: hostname.into(),
            port,
            poll_interval: Duration::from_secs(30),
            retry_interval: Duration::from_secs(1),
            resolver,
        }
    }

    fn validate(&self) -> Result<bool, AsyncDnsDiscoveryError> {
        if self.port == 0 {
            return Err(AsyncDnsDiscoveryError::InvalidConfig("port must be nonzero"));
        }
        if self.poll_interval.is_zero() || self.retry_interval.is_zero() {
            return Err(AsyncDnsDiscoveryError::InvalidConfig(
                "refresh and retry intervals must be nonzero",
            ));
        }
        if self.resolver.timeout.is_zero() {
            return Err(AsyncDnsDiscoveryError::InvalidConfig(
                "DNS lookup timeout must be nonzero",
            ));
        }
        let literal = parse_ip_literal(&self.hostname).is_some();
        if !literal {
            validate_lookup_hostname(&self.hostname).map_err(AsyncDnsDiscoveryError::Resolve)?;
            if self.resolver.nameservers.is_empty() {
                return Err(AsyncDnsDiscoveryError::InvalidConfig(
                    "native DNS discovery requires explicit nameservers",
                ));
            }
        }
        validate_configured_nameservers(&self.resolver.nameservers)
            .map_err(AsyncDnsDiscoveryError::Resolve)?;
        Ok(literal)
    }
}

/// Construction or refresh failed; the last successful endpoint set is retained.
#[derive(Debug)]
#[non_exhaustive]
pub enum AsyncDnsDiscoveryError {
    /// A local discovery policy is invalid.
    InvalidConfig(&'static str),
    /// The caller lacks the required I/O, time, or runtime driver authority.
    Authority(&'static str),
    /// DNS failed, returned no addresses, timed out, or was cancelled.
    Resolve(DnsError),
    /// Waiting for another refresh to finish failed.
    Acquire(AcquireError),
}

impl fmt::Display for AsyncDnsDiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => write!(f, "invalid DNS discovery config: {message}"),
            Self::Authority(message) => write!(f, "DNS discovery authority: {message}"),
            Self::Resolve(error) => write!(f, "DNS discovery refresh failed: {error}"),
            Self::Acquire(error) => write!(f, "DNS discovery refresh admission failed: {error}"),
        }
    }
}

impl std::error::Error for AsyncDnsDiscoveryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve(error) => Some(error),
            Self::Acquire(error) => Some(error),
            Self::InvalidConfig(_) | Self::Authority(_) => None,
        }
    }
}

#[derive(Default)]
struct DiscoveryState {
    current: HashSet<SocketAddr>,
    delivered: HashSet<SocketAddr>,
    next_refresh: Option<Time>,
    invalidated: bool,
    resolve_count: u64,
    error_count: u64,
}

/// DNS discovery whose network work is explicitly awaited by its caller.
///
/// Unlike [`super::DnsServiceDiscovery`], the synchronous [`Discover`] methods
/// only read a cached snapshot. They never resolve a hostname, wait for another
/// refresh, or block a runtime worker. Call [`Self::refresh`] from an existing
/// task before applying topology changes to a
/// [`LoadBalancer`](crate::service::LoadBalancer) or polling an
/// [`ActiveHealthDiscovery`](super::ActiveHealthDiscovery).
///
/// Native UDP/TCP resolution uses the existing [`Resolver`], including both
/// address families, CNAME handling, TCP fallback, query limits, and cancellation.
/// This adapter does not consult NSS, search domains, or the hosts file.
/// It creates no background task or blocking resolver worker.
///
/// The constructor captures the authorized timer driver for freshness accounting.
/// Refresh contexts must retain that same driver, native I/O, and I/O and time
/// capabilities. A refresh also honors cancellation and capability restrictions
/// on the task polling it. Concurrent refreshes wait asynchronously for one
/// active lookup, then recheck the cooldown. Dropping or cancelling a refresh
/// releases its admission permit and closes its owned DNS sockets.
///
/// Successful nonempty answers replace the endpoint set atomically. Failures,
/// including no records, preserve the last known set and return an error to the
/// refreshing caller; transient errors impose `retry_interval`. Cancellation
/// and dropped futures do not postpone the next attempt. Endpoints remain
/// available during refresh and after TTL expiry, so callers can decide how to
/// handle persistent discovery failures without losing all routing at once.
///
/// Changes are a deterministic, deduplicated difference from the last delivered
/// snapshot, rather than an unbounded queue of intermediate DNS changes. As with
/// other `Discover` implementations, one consumer owns the change cursor.
///
/// # Example
///
/// Drive refresh from a caller-owned loop; both DNS and the wait obey its context:
///
/// ```no_run
/// use asupersync::Cx;
/// use asupersync::net::dns::ResolverConfig;
/// use asupersync::service::{
///     AsyncDnsDiscoveryConfig, AsyncDnsServiceDiscovery, LoadBalancer, RoundRobin,
/// };
/// use asupersync::time::sleep_cx;
/// use std::time::Duration;
///
/// async fn refresh_routes(cx: &Cx) -> Result<(), Box<dyn std::error::Error>> {
///     let resolver = ResolverConfig {
///         nameservers: vec!["127.0.0.1:5353".parse()?],
///         ..ResolverConfig::default()
///     };
///     let discovery = AsyncDnsServiceDiscovery::new(
///         cx,
///         AsyncDnsDiscoveryConfig::new("api.example.com", 443, resolver),
///     )?;
///     let balancer = LoadBalancer::empty(RoundRobin::new());
///     loop {
///         // Propagate failure here, or retain the balancer's previous routes
///         // and apply an application-specific retry policy.
///         discovery.refresh(cx).await?;
///         balancer.update_from_discover(&discovery)?;
///         sleep_cx(cx, Duration::from_secs(1)).await?;
///     }
/// }
/// ```
pub struct AsyncDnsServiceDiscovery {
    config: AsyncDnsDiscoveryConfig,
    resolver: Resolver,
    clock: TimerDriverHandle,
    literal: bool,
    refreshing: Semaphore,
    state: Mutex<DiscoveryState>,
}

impl AsyncDnsServiceDiscovery {
    /// Validate configuration and bind freshness to the caller's authorized clock.
    ///
    /// No network operation is performed here. Native I/O and a permitted timer
    /// driver are required even for numeric addresses and zero-work refreshes.
    pub fn new(cx: &Cx, mut config: AsyncDnsDiscoveryConfig) -> Result<Self, AsyncDnsDiscoveryError> {
        let literal = config.validate()?;
        check_context(cx)?;
        if let Some(current) = Cx::current() {
            check_context(&current)?;
        }
        if cx.io_driver_handle().is_none() {
            return Err(AsyncDnsDiscoveryError::Authority(
                "a native I/O driver is required",
            ));
        }
        let clock = cx.timer_driver().ok_or(AsyncDnsDiscoveryError::Authority(
            "an authorized timer driver is required",
        ))?;
        config.resolver.cache_enabled = false;
        let resolver = Resolver::with_config(config.resolver.clone());
        Ok(Self {
            config,
            resolver,
            clock,
            literal,
            refreshing: Semaphore::new(1),
            state: Mutex::new(DiscoveryState::default()),
        })
    }

    /// Refresh when due, returning true after publishing a successful lookup.
    ///
    /// False means another refresh already made this attempt unnecessary, or
    /// the success/error cooldown has not elapsed. Cancellation and authority
    /// checks precede even that no-work return.
    ///
    /// A positive TTL begins at completion and is capped by `poll_interval`.
    /// No-record/empty answers are errors and never withdraw working endpoints.
    pub async fn refresh(&self, cx: &Cx) -> Result<bool, AsyncDnsDiscoveryError> {
        // Erase the native resolver's large future once at this boundary,
        // keeping downstream Send proofs independent of its transport internals.
        let lookup: Pin<Box<dyn Future<Output = Result<LookupIp, DnsError>> + Send + '_>> =
            Box::pin(self.resolver.lookup_ip_native(cx, &self.config.hostname));
        self.refresh_with_lookup(cx, lookup).await
    }

    async fn refresh_with_lookup(
        &self,
        cx: &Cx,
        lookup: impl Future<Output = Result<LookupIp, DnsError>>,
    ) -> Result<bool, AsyncDnsDiscoveryError> {
        let mut owner = RefreshOwner::new(cx);
        let ambient = owner
            .ambient
            .as_ref()
            .map(|context| context.cancellation.cx().clone());
        let operation = async {
            let _permit = self
                .refreshing
                .acquire(cx, 1)
                .await
                .map_err(AsyncDnsDiscoveryError::Acquire)?;
            {
                let mut state = self.state.lock();
                if state
                    .next_refresh
                    .is_some_and(|deadline| self.clock.now() < deadline)
                {
                    return Ok(false);
                }
                state.invalidated = false;
            }

            let answer = match lookup.await {
                Ok(answer) if answer.is_empty() => {
                    Err(DnsError::NoRecords(self.config.hostname.clone()))
                }
                result => result,
            };
            // A producer/transport callback may have cancelled the owner on
            // the same poll that completed DNS. Never publish that result.
            check_context(cx)?;
            if let Some(ambient) = &ambient {
                check_context(ambient)?;
            }
            if let Some(current) = Cx::current() {
                check_context(&current)?;
            }
            let completed = self.clock.now();
            let mut state = self.state.lock();
            match answer {
                Ok(answer) => {
                    let lifetime = if self.literal {
                        self.config.poll_interval
                    } else {
                        self.config.poll_interval.min(answer.ttl())
                    };
                    let current = answer
                        .addresses()
                        .iter()
                        .map(|ip| SocketAddr::new(*ip, self.config.port))
                        .collect();
                    state.current = current;
                    state.resolve_count = state.resolve_count.saturating_add(1);
                    if !state.invalidated {
                        state.next_refresh = Some(completed + lifetime);
                    }
                    Ok(true)
                }
                Err(DnsError::Cancelled) => {
                    Err(AsyncDnsDiscoveryError::Resolve(DnsError::Cancelled))
                }
                Err(error) => {
                    state.error_count = state.error_count.saturating_add(1);
                    if !state.invalidated {
                        state.next_refresh = Some(completed + self.config.retry_interval);
                    }
                    Err(AsyncDnsDiscoveryError::Resolve(error))
                }
            }
        };
        let mut operation = std::pin::pin!(operation);
        poll_fn(|task| {
            owner.check(task)?;
            let timer = cx.timer_driver().ok_or(AsyncDnsDiscoveryError::Authority(
                "an authorized timer driver is required",
            ))?;
            if !timer.ptr_eq(&self.clock) {
                return Poll::Ready(Err(AsyncDnsDiscoveryError::Authority(
                    "refresh must use the discovery's original timer driver",
                )));
            }
            if cx.io_driver_handle().is_none() {
                return Poll::Ready(Err(AsyncDnsDiscoveryError::Authority(
                    "a native I/O driver is required",
                )));
            }
            operation.as_mut().poll(task)
        })
        .await
    }

    /// Make the next refresh eligible immediately without discarding endpoints.
    ///
    /// An invalidation during an active lookup survives that lookup's publication.
    pub fn invalidate(&self) {
        let mut state = self.state.lock();
        state.next_refresh = None;
        state.invalidated = true;
    }

    /// Number of successful nonempty lookups published.
    #[must_use]
    pub fn resolve_count(&self) -> u64 {
        self.state.lock().resolve_count
    }

    /// Number of DNS failures, excluding cancellation and admission failures.
    #[must_use]
    pub fn error_count(&self) -> u64 {
        self.state.lock().error_count
    }

    /// Hostname or literal this source resolves.
    #[must_use]
    pub fn hostname(&self) -> &str {
        &self.config.hostname
    }

    /// Port attached to every endpoint.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.config.port
    }
}

impl Discover for AsyncDnsServiceDiscovery {
    type Key = SocketAddr;
    type Error = Infallible;

    fn poll_discover(&self) -> Result<Vec<Change<SocketAddr>>, Infallible> {
        let mut state = self.state.lock();
        let changes = dns_changes(&state.delivered, &state.current);
        state.delivered = state.current.clone();
        Ok(changes)
    }

    fn endpoints(&self) -> Vec<SocketAddr> {
        sorted_socket_addrs(&self.state.lock().current)
    }
}

// A borrowed source lets a caller keep driving refresh while a health wrapper
// owns the discovery interface, without creating a second change cursor.
impl Discover for &AsyncDnsServiceDiscovery {
    type Key = SocketAddr;
    type Error = Infallible;

    fn poll_discover(&self) -> Result<Vec<Change<SocketAddr>>, Infallible> {
        AsyncDnsServiceDiscovery::poll_discover(self)
    }

    fn endpoints(&self) -> Vec<SocketAddr> {
        AsyncDnsServiceDiscovery::endpoints(self)
    }
}

impl fmt::Debug for AsyncDnsServiceDiscovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock();
        f.debug_struct("AsyncDnsServiceDiscovery")
            .field("hostname", &self.config.hostname)
            .field("port", &self.config.port)
            .field("endpoints", &state.current.len())
            .field("resolve_count", &state.resolve_count)
            .field("error_count", &state.error_count)
            .finish_non_exhaustive()
    }
}

fn check_context(cx: &Cx) -> Result<(), AsyncDnsDiscoveryError> {
    let _current = cx.clone().set_current_restricted();
    cx.checkpoint()
        .map_err(|_| AsyncDnsDiscoveryError::Resolve(DnsError::Cancelled))?;
    if !cx.runtime_mask.has(CapMask::IO) || !cx.runtime_mask.has(CapMask::TIME) {
        return Err(AsyncDnsDiscoveryError::Authority(
            "both I/O and time capabilities are required",
        ));
    }
    Ok(())
}

struct RefreshContext {
    cancellation: OwnedCancelRegistration,
    deadline: Option<Sleep>,
}

impl RefreshContext {
    fn new(cx: Cx) -> Self {
        let deadline = cx.budget_deadline_sleep();
        Self {
            cancellation: OwnedCancelRegistration::new(cx),
            deadline,
        }
    }

    fn check(&mut self, task: &mut Context<'_>) -> Result<(), AsyncDnsDiscoveryError> {
        self.cancellation.refresh(task.waker());
        if self
            .deadline
            .as_mut()
            .is_some_and(|deadline| Pin::new(deadline).poll_deadline(task).is_ready())
        {
            self.deadline = None;
        }
        check_context(self.cancellation.cx())
    }
}

/// Waiting for refresh admission needs the same independent cancellation wake
/// as the socket lookup. Keep each budget on its own clock, including a caller
/// different from the owner and a future moved to a subsequent polling task.
struct RefreshOwner {
    caller: RefreshContext,
    ambient: Option<RefreshContext>,
    poller: Option<RefreshContext>,
}

impl RefreshOwner {
    fn new(cx: &Cx) -> Self {
        Self {
            caller: RefreshContext::new(cx.clone()),
            ambient: Cx::current()
                .filter(|current| !Arc::ptr_eq(&current.inner, &cx.inner))
                .map(RefreshContext::new),
            poller: None,
        }
    }

    fn check(&mut self, task: &mut Context<'_>) -> Result<(), AsyncDnsDiscoveryError> {
        let current = Cx::current();
        // The same task identity can carry a narrower runtime capability mask.
        // Check that view even when no additional cancellation owner is needed.
        if let Some(current) = &current {
            check_context(current)?;
        }
        let current = current.filter(|current| {
            !Arc::ptr_eq(&current.inner, &self.caller.cancellation.cx().inner)
                && !self.ambient.as_ref().is_some_and(|ambient| {
                    Arc::ptr_eq(&current.inner, &ambient.cancellation.cx().inner)
                })
        });
        if let Some(current) = current {
            if self.poller.as_ref().is_none_or(|poller| {
                !Arc::ptr_eq(&current.inner, &poller.cancellation.cx().inner)
            }) {
                self.poller = Some(RefreshContext::new(current));
            }
        } else {
            self.poller = None;
        }
        self.caller.check(task)?;
        if let Some(ambient) = &mut self.ambient {
            ambient.check(task)?;
        }
        if let Some(poller) = &mut self.poller {
            poller.check(task)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "async_dns_tests.rs"]
mod tests;
