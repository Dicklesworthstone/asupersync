//! HTTP/1.1 server accept loop with graceful shutdown.
//!
//! [`Http1Listener`] binds a TCP listener, accepts connections, and dispatches
//! each to an [`Http1Server`] handler. Integrates with [`ConnectionManager`]
//! for capacity limits and [`ShutdownSignal`] for graceful drain.

use crate::http::body::admission::BodyBudget;
use crate::http::h1::server::{
    Http1Config, Http1ServeOutcome, Http1Server, Http1StreamingConfig, Http1StreamingServer,
    IntoHttp1Response,
};
use crate::http::h1::stream::{Http1ProducedResponse, StreamingServerRequest};
use crate::http::h1::types::{Request, Response};
#[cfg(not(target_arch = "wasm32"))]
use crate::http::handoff::{HandoffQueue, HandoffStream};
use crate::http::listener_cancel::ListenerCancellation;
#[cfg(feature = "tls")]
use crate::io::AsyncWriteExt;
use crate::net::tcp::listener::TcpListener;
use crate::net::tcp::stream::TcpStream;
#[cfg(unix)]
use crate::net::unix::{UnixListener, UnixStream};
use crate::runtime::{JoinHandle, RuntimeHandle, SpawnError};
use crate::server::connection::{ConnectionGuard, ConnectionManager};
use crate::server::shutdown::{
    DrainStep, GracefulDrainReport, GracefulDrainSupervisor, ShutdownPhase, ShutdownSignal,
    ShutdownStats,
};
use crate::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
#[cfg(feature = "tls")]
use crate::tls::TlsAcceptor;
use crate::tracing_compat::error;
use crate::web::sse::{Http1SseResponse, StreamingSseSource};
use crate::{
    cx::Cx,
    types::{CancelKind, Time},
};
use std::future::Future;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

const TRANSIENT_ACCEPT_BACKOFF_BASE: Duration = Duration::from_millis(2);
const TRANSIENT_ACCEPT_BACKOFF_CAP: Duration = Duration::from_millis(64);

/// Tick interval for the request-aware drain supervision loop
/// (br-asupersync-server-stack-hardening-eeexl1.2, D2.2b). Each tick samples
/// the shared in-flight request counter and feeds the
/// [`GracefulDrainSupervisor`] decision state machine.
const DRAIN_SUPERVISION_TICK: Duration = Duration::from_millis(10);

/// Waits one drain supervision tick from `now`, whether or not the listener
/// task is cancelled. A region-owned listener is shut down by cancelling its
/// task; a cancel-aware sleep then completed after one scheduler round trip,
/// and the supervision loop spun until the drain deadline
/// (br-asupersync-m8xsjx).
async fn drain_supervision_tick(now: Time) {
    let tick = crate::time::sleep(now, DRAIN_SUPERVISION_TICK);
    let mut tick = std::pin::pin!(tick);
    std::future::poll_fn(|cx| tick.as_mut().poll_deadline(cx)).await;
}

/// Low-overhead listener counters for diagnosing accept-path stalls and
/// observing graceful drains
/// (br-asupersync-server-stack-hardening-eeexl1.2, D2.4 AC6).
pub struct Http1ListenerStats {
    accepted_total: AtomicU64,
    transient_accept_errors_total: AtomicU64,
    spawn_failures_total: AtomicU64,
    last_accept_at_ms: AtomicU64,
    drains_started_total: AtomicU64,
    drain_escalations_total: AtomicU64,
    drain_hard_deadline_hits_total: AtomicU64,
    drains_quiescent_total: AtomicU64,
    last_drain_requests_at_start: AtomicU64,
    last_drain_requests_stranded: AtomicU64,
    last_drain_duration_ms: AtomicU64,
    body_budget: Arc<BodyBudget>,
    streaming_body_budget: Arc<BodyBudget>,
    time_getter: fn() -> Time,
}

/// Immutable snapshot of [`Http1ListenerStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Http1ListenerStatsSnapshot {
    /// Total successful accepts observed by the listener.
    pub accepted_total: u64,
    /// Total transient accept errors that triggered listener backoff.
    pub transient_accept_errors_total: u64,
    /// Total failures to spawn a per-connection task after accept succeeded.
    pub spawn_failures_total: u64,
    /// Logical runtime time in milliseconds when the listener last accepted a connection.
    pub last_accept_at_ms: u64,
    /// Total request-aware drains started by this listener.
    pub drains_started_total: u64,
    /// Total drains whose soft budget elapsed and escalated stragglers.
    pub drain_escalations_total: u64,
    /// Total drains that ended on the hard deadline with requests stranded.
    pub drain_hard_deadline_hits_total: u64,
    /// Total drains that reached quiescence (zero in-flight requests).
    pub drains_quiescent_total: u64,
    /// In-flight request count when the most recent drain started.
    pub last_drain_requests_at_start: u64,
    /// Requests still in flight when the most recent drain ended.
    pub last_drain_requests_stranded: u64,
    /// Duration of the most recent drain in whole milliseconds.
    pub last_drain_duration_ms: u64,
}

impl std::fmt::Debug for Http1ListenerStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http1ListenerStats")
            .field(
                "accepted_total",
                &self.accepted_total.load(Ordering::Relaxed),
            )
            .field(
                "transient_accept_errors_total",
                &self.transient_accept_errors_total.load(Ordering::Relaxed),
            )
            .field(
                "spawn_failures_total",
                &self.spawn_failures_total.load(Ordering::Relaxed),
            )
            .field(
                "last_accept_at_ms",
                &self.last_accept_at_ms.load(Ordering::Relaxed),
            )
            .field(
                "drains_started_total",
                &self.drains_started_total.load(Ordering::Relaxed),
            )
            .field(
                "drain_escalations_total",
                &self.drain_escalations_total.load(Ordering::Relaxed),
            )
            .field(
                "drain_hard_deadline_hits_total",
                &self.drain_hard_deadline_hits_total.load(Ordering::Relaxed),
            )
            .field(
                "drains_quiescent_total",
                &self.drains_quiescent_total.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Default for Http1ListenerStats {
    fn default() -> Self {
        Self::new(default_listener_time_getter)
    }
}

impl Http1ListenerStats {
    fn new(time_getter: fn() -> Time) -> Self {
        Self {
            accepted_total: AtomicU64::new(0),
            transient_accept_errors_total: AtomicU64::new(0),
            spawn_failures_total: AtomicU64::new(0),
            last_accept_at_ms: AtomicU64::new(0),
            drains_started_total: AtomicU64::new(0),
            drain_escalations_total: AtomicU64::new(0),
            drain_hard_deadline_hits_total: AtomicU64::new(0),
            drains_quiescent_total: AtomicU64::new(0),
            last_drain_requests_at_start: AtomicU64::new(0),
            last_drain_requests_stranded: AtomicU64::new(0),
            last_drain_duration_ms: AtomicU64::new(0),
            body_budget: Arc::new(BodyBudget::default()),
            streaming_body_budget: Arc::new(BodyBudget::default()),
            time_getter,
        }
    }

    /// Buffered request-body payload bytes reserved across this listener.
    ///
    /// This includes validated Content-Length and chunk lengths whose bytes
    /// have not arrived yet, and completed bodies still owned by handlers or
    /// responses. It is admission accounting, not measured allocated memory,
    /// and is maintained even without an aggregate limit.
    #[must_use]
    pub fn reserved_request_body_bytes(&self) -> usize {
        self.body_budget.reserved_bytes()
    }

    /// Requests or chunk appends refused by the shared body-byte budget.
    /// Existing per-request size-limit failures are not counted.
    #[must_use]
    pub fn body_budget_refusals_total(&self) -> u64 {
        self.body_budget.refusals()
    }

    /// Live-body buffering capacity reserved across this listener.
    ///
    /// Every admitted streaming, produced-response, or SSE request reserves its
    /// configured body queue plus parser and trailer allowances, including an
    /// empty body. This is capacity accounting, not a measurement of allocated
    /// memory, and is maintained even without an aggregate limit.
    #[must_use]
    pub fn reserved_streaming_request_bytes(&self) -> usize {
        self.streaming_body_budget.reserved_bytes()
    }

    /// Live requests refused by aggregate streaming capacity admission.
    /// Static policy, per-request size, and invalid-envelope failures are not
    /// counted. Buffered request-body admission has its own counter.
    #[must_use]
    pub fn streaming_body_budget_refusals_total(&self) -> u64 {
        self.streaming_body_budget.refusals()
    }

    fn record_accepted(&self) {
        self.accepted_total.fetch_add(1, Ordering::Relaxed);
        self.last_accept_at_ms
            .store((self.time_getter)().as_millis(), Ordering::Relaxed);
    }

    fn record_transient_accept_error(&self) {
        self.transient_accept_errors_total
            .fetch_add(1, Ordering::Relaxed);
    }

    fn record_spawn_failure(&self) {
        self.spawn_failures_total.fetch_add(1, Ordering::Relaxed);
    }

    fn record_drain_started(&self, in_flight: usize) {
        self.drains_started_total.fetch_add(1, Ordering::Relaxed);
        self.last_drain_requests_at_start.store(
            u64::try_from(in_flight).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    fn record_drain_escalated(&self) {
        self.drain_escalations_total.fetch_add(1, Ordering::Relaxed);
    }

    fn record_drain_hard_deadline(&self) {
        self.drain_hard_deadline_hits_total
            .fetch_add(1, Ordering::Relaxed);
    }

    fn record_drain_finished(&self, report: &GracefulDrainReport) {
        if report.reached_quiescence {
            self.drains_quiescent_total.fetch_add(1, Ordering::Relaxed);
        }
        self.last_drain_requests_stranded.store(
            u64::try_from(report.requests_stranded).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.last_drain_duration_ms.store(
            u64::try_from(report.drain_duration.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// Returns a point-in-time copy of the listener counters.
    #[must_use]
    pub fn snapshot(&self) -> Http1ListenerStatsSnapshot {
        Http1ListenerStatsSnapshot {
            accepted_total: self.accepted_total.load(Ordering::Relaxed),
            transient_accept_errors_total: self
                .transient_accept_errors_total
                .load(Ordering::Relaxed),
            spawn_failures_total: self.spawn_failures_total.load(Ordering::Relaxed),
            last_accept_at_ms: self.last_accept_at_ms.load(Ordering::Relaxed),
            drains_started_total: self.drains_started_total.load(Ordering::Relaxed),
            drain_escalations_total: self.drain_escalations_total.load(Ordering::Relaxed),
            drain_hard_deadline_hits_total: self
                .drain_hard_deadline_hits_total
                .load(Ordering::Relaxed),
            drains_quiescent_total: self.drains_quiescent_total.load(Ordering::Relaxed),
            last_drain_requests_at_start: self.last_drain_requests_at_start.load(Ordering::Relaxed),
            last_drain_requests_stranded: self.last_drain_requests_stranded.load(Ordering::Relaxed),
            last_drain_duration_ms: self.last_drain_duration_ms.load(Ordering::Relaxed),
        }
    }
}

fn default_listener_time_getter() -> Time {
    Cx::current()
        .and_then(|current| current.timer_driver())
        .map_or_else(crate::time::wall_now, |driver| driver.now())
}

fn shutdown_signal_for_time_getter(time_getter: fn() -> Time) -> ShutdownSignal {
    if std::ptr::fn_addr_eq(time_getter, default_listener_time_getter as fn() -> Time) {
        ShutdownSignal::new()
    } else {
        ShutdownSignal::with_time_getter(time_getter)
    }
}

/// Configuration for the HTTP/1.1 listener.
#[derive(Debug, Clone)]
pub struct Http1ListenerConfig {
    /// Per-connection HTTP configuration.
    pub http_config: Http1Config,
    /// Maximum concurrent connections. `None` means unlimited.
    pub max_connections: Option<usize>,
    /// Drain timeout for graceful shutdown.
    ///
    /// This is the soft budget of the request-aware drain: when it elapses
    /// with requests still in flight, the drain supervisor escalates
    /// stragglers through force-close
    /// (br-asupersync-server-stack-hardening-eeexl1.2, D2.2b).
    pub drain_timeout: Duration,
    /// Hard deadline budget for graceful shutdown.
    ///
    /// Measured from drain start like [`drain_timeout`](Self::drain_timeout);
    /// clamped up to at least `drain_timeout`. When it elapses the drain ends
    /// unconditionally and the drain report records `hard_deadline_hit`.
    pub hard_drain_timeout: Duration,
    /// Keep the listening socket bound (without accepting) until the drain
    /// completes (br-asupersync-server-stack-hardening-eeexl1.2, D2.4 AC5).
    ///
    /// Default `false`: the socket is closed as soon as draining starts, so
    /// new connection attempts fail fast with connection-refused. Set `true`
    /// for load balancers that treat refused connections as hard backend
    /// failure during connection draining — TCP handshakes then continue to
    /// succeed (queueing in the accept backlog, never served) until the
    /// drain finishes and the socket closes.
    pub lb_compat_keep_socket: bool,
    /// Time source for shutdown bookkeeping, connection metadata, and listener diagnostics.
    pub time_getter: fn() -> Time,
}

impl Default for Http1ListenerConfig {
    fn default() -> Self {
        Self {
            http_config: Http1Config::default(),
            max_connections: Some(10_000),
            drain_timeout: Duration::from_secs(30),
            hard_drain_timeout: Duration::from_secs(60),
            lb_compat_keep_socket: false,
            time_getter: default_listener_time_getter,
        }
    }
}

impl Http1ListenerConfig {
    /// Set the per-connection HTTP configuration.
    #[must_use]
    pub fn http_config(mut self, config: Http1Config) -> Self {
        self.http_config = config;
        self
    }

    /// Set the maximum number of concurrent connections.
    #[must_use]
    pub fn max_connections(mut self, max: Option<usize>) -> Self {
        self.max_connections = max;
        self
    }

    /// Set the drain timeout for graceful shutdown.
    #[must_use]
    pub fn drain_timeout(mut self, timeout: Duration) -> Self {
        self.drain_timeout = timeout;
        self
    }

    /// Set the hard drain deadline budget for graceful shutdown.
    #[must_use]
    pub fn hard_drain_timeout(mut self, timeout: Duration) -> Self {
        self.hard_drain_timeout = timeout;
        self
    }

    /// Keep the listening socket bound (not accepting) until drain completes.
    #[must_use]
    pub fn lb_compat_keep_socket(mut self, keep: bool) -> Self {
        self.lb_compat_keep_socket = keep;
        self
    }

    /// Set the time source for listener bookkeeping and shutdown coordination.
    #[must_use]
    pub fn time_getter(mut self, time_getter: fn() -> Time) -> Self {
        self.time_getter = time_getter;
        self
    }
}

/// HTTP/1.1 server listener that accepts connections and serves them.
///
/// Ties together [`TcpListener`], [`Http1Server`], [`ConnectionManager`],
/// and [`ShutdownSignal`] into a complete accept loop with graceful shutdown.
///
/// # Host policy
///
/// The default [`Http1Config`] uses
/// [`HostPolicy::RejectUnknown`](crate::http::h1::server::HostPolicy::RejectUnknown),
/// which refuses every request: `421 Misdirected Request` for a well-formed
/// `Host`, and `400 Bad Request` for a missing, duplicate or unparseable one
/// (RFC 9112 §3.2). A server built with [`Http1Listener::bind`]
/// and no further configuration therefore serves nothing. Name the hosts it
/// answers for with [`Http1Config::host_policy`] and
/// [`Http1Listener::bind_with_config`], as below.
///
/// Accepted TCP connections have `TCP_NODELAY` set, so small pieces of a response leave at once.
///
/// # Example
///
/// ```ignore
/// use asupersync::http::h1::listener::{Http1Listener, Http1ListenerConfig};
/// use asupersync::http::h1::server::{HostPolicy, Http1Config};
/// use asupersync::http::h1::types::Response;
/// use asupersync::runtime::RuntimeBuilder;
///
/// let runtime = RuntimeBuilder::current_thread().build()?;
/// let handle = runtime.handle();
/// runtime.block_on(async {
///     let config = Http1ListenerConfig::default().http_config(
///         Http1Config::default()
///             .host_policy(HostPolicy::AllowList(vec!["localhost".to_owned()])),
///     );
///     let listener = Http1Listener::bind_with_config(
///         "127.0.0.1:8080",
///         |req| async { Response::new(200, "OK", b"Hello".to_vec()) },
///         config,
///     )
///     .await?;
///
///     // In another task: listener.begin_drain();
///     let stats = listener.run(&handle).await?;
///     Ok::<_, std::io::Error>(stats)
/// })?;
/// ```
pub struct Http1Listener<F> {
    listener: H1AcceptSource,
    handler: Arc<F>,
    config: Http1ListenerConfig,
    streaming_config: Option<Http1StreamingConfig>,
    write_progress: crate::http::write_progress::WriteProgressOverrides,
    shutdown_signal: ShutdownSignal,
    connection_manager: ConnectionManager,
    stats: Arc<Http1ListenerStats>,
    /// Listener-wide live request count, shared with every connection's
    /// [`Http1Server`] (br-asupersync-server-stack-hardening-eeexl1.2,
    /// D2.2b). Strictly finer-grained than connection tracking: an idle
    /// keep-alive connection holds no in-flight request.
    in_flight_requests: Arc<AtomicUsize>,
}

impl<F, Fut> Http1Listener<F>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = crate::http::h1::types::Response> + Send + 'static,
{
    /// Bind a listener whose handler returns the established plain response
    /// type. The exact output preserves inference for existing handlers.
    ///
    /// It uses the default configuration, whose host policy rejects every
    /// request with `421`, or `400` for a malformed `Host` (see "Host policy"
    /// on [`Http1Listener`]). Use
    /// [`Self::bind_with_config`] to name the allowed hosts.
    pub async fn bind<A: ToSocketAddrs + Send + 'static>(addr: A, handler: F) -> io::Result<Self> {
        Self::bind_upgradeable(addr, handler).await
    }

    /// Bind a plain-response listener with custom configuration.
    pub async fn bind_with_config<A: ToSocketAddrs + Send + 'static>(
        addr: A,
        handler: F,
        config: Http1ListenerConfig,
    ) -> io::Result<Self> {
        Self::bind_upgradeable_with_config(addr, handler, config).await
    }

    /// Create a plain-response listener from an existing TCP listener.
    pub fn from_listener(
        tcp_listener: TcpListener,
        handler: F,
        config: Http1ListenerConfig,
    ) -> Self {
        Self::from_listener_upgradeable(tcp_listener, handler, config)
    }
}

impl<F, Fut, R> Http1Listener<F>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoHttp1Response + Send + 'static,
{
    /// Bind an upgrade-aware response handler with default configuration.
    pub async fn bind_upgradeable<A: ToSocketAddrs + Send + 'static>(
        addr: A,
        handler: F,
    ) -> io::Result<Self> {
        Self::bind_upgradeable_with_config(addr, handler, Http1ListenerConfig::default()).await
    }

    /// Bind an upgrade-aware response handler with custom configuration.
    pub async fn bind_upgradeable_with_config<A: ToSocketAddrs + Send + 'static>(
        addr: A,
        handler: F,
        config: Http1ListenerConfig,
    ) -> io::Result<Self> {
        let tcp_listener = TcpListener::bind(addr).await?;
        let shutdown_signal = shutdown_signal_for_time_getter(config.time_getter);
        let connection_manager = ConnectionManager::with_time_getter(
            config.max_connections,
            shutdown_signal.clone(),
            config.time_getter,
        );
        let stats = Arc::new(Http1ListenerStats::new(config.time_getter));

        Ok(Self {
            listener: H1AcceptSource::Tcp(tcp_listener),
            handler: Arc::new(handler),
            config,
            streaming_config: None,
            write_progress: crate::http::write_progress::WriteProgressOverrides::default(),
            shutdown_signal,
            connection_manager,
            stats,
            in_flight_requests: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Create an upgrade-aware listener from an existing [`TcpListener`].
    pub fn from_listener_upgradeable(
        tcp_listener: TcpListener,
        handler: F,
        config: Http1ListenerConfig,
    ) -> Self {
        let shutdown_signal = shutdown_signal_for_time_getter(config.time_getter);
        let connection_manager = ConnectionManager::with_time_getter(
            config.max_connections,
            shutdown_signal.clone(),
            config.time_getter,
        );
        let stats = Arc::new(Http1ListenerStats::new(config.time_getter));

        Self {
            listener: H1AcceptSource::Tcp(tcp_listener),
            handler: Arc::new(handler),
            config,
            streaming_config: None,
            write_progress: crate::http::write_progress::WriteProgressOverrides::default(),
            shutdown_signal,
            connection_manager,
            stats,
            in_flight_requests: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl<F, Fut> Http1Listener<F>
where
    F: Fn(Cx, StreamingServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    /// Bind a listener that publishes each validated request head before body EOF.
    pub async fn bind_streaming<A: ToSocketAddrs + Send + 'static>(
        addr: A,
        handler: F,
    ) -> io::Result<Self> {
        Self::bind_streaming_with_config(addr, handler, Http1ListenerConfig::default()).await
    }

    /// Bind a live request-body listener with custom connection configuration.
    pub async fn bind_streaming_with_config<A: ToSocketAddrs + Send + 'static>(
        addr: A,
        handler: F,
        config: Http1ListenerConfig,
    ) -> io::Result<Self> {
        let tcp_listener = TcpListener::bind(addr).await?;
        Ok(Self::from_listener_streaming(tcp_listener, handler, config))
    }

    /// Create a live request-body listener from an existing TCP listener.
    pub fn from_listener_streaming(
        tcp_listener: TcpListener,
        handler: F,
        config: Http1ListenerConfig,
    ) -> Self {
        let shutdown_signal = shutdown_signal_for_time_getter(config.time_getter);
        let connection_manager = ConnectionManager::with_time_getter(
            config.max_connections,
            shutdown_signal.clone(),
            config.time_getter,
        );
        let stats = Arc::new(Http1ListenerStats::new(config.time_getter));

        Self {
            listener: H1AcceptSource::Tcp(tcp_listener),
            handler: Arc::new(handler),
            config,
            streaming_config: None,
            write_progress: crate::http::write_progress::WriteProgressOverrides::default(),
            shutdown_signal,
            connection_manager,
            stats,
            in_flight_requests: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl<F, Fut> Http1Listener<F>
where
    F: Fn(Cx, StreamingServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Http1ProducedResponse> + Send + 'static,
{
    /// Bind a listener whose handler returns a supervised framed response.
    ///
    /// The handler receives the authoritative per-request capability context
    /// and streaming request-body handle used by [`Http1StreamingServer`].
    pub async fn bind_produced<A: ToSocketAddrs + Send + 'static>(
        addr: A,
        handler: F,
    ) -> io::Result<Self> {
        Self::bind_produced_with_config(addr, handler, Http1ListenerConfig::default()).await
    }

    /// Bind a supervised response listener with custom configuration.
    pub async fn bind_produced_with_config<A: ToSocketAddrs + Send + 'static>(
        addr: A,
        handler: F,
        config: Http1ListenerConfig,
    ) -> io::Result<Self> {
        let tcp_listener = TcpListener::bind(addr).await?;
        Ok(Self::from_listener_produced(tcp_listener, handler, config))
    }

    /// Create a supervised response listener from an existing TCP listener.
    pub fn from_listener_produced(
        tcp_listener: TcpListener,
        handler: F,
        config: Http1ListenerConfig,
    ) -> Self {
        let shutdown_signal = shutdown_signal_for_time_getter(config.time_getter);
        let connection_manager = ConnectionManager::with_time_getter(
            config.max_connections,
            shutdown_signal.clone(),
            config.time_getter,
        );
        let stats = Arc::new(Http1ListenerStats::new(config.time_getter));

        Self {
            listener: H1AcceptSource::Tcp(tcp_listener),
            handler: Arc::new(handler),
            config,
            streaming_config: None,
            write_progress: crate::http::write_progress::WriteProgressOverrides::default(),
            shutdown_signal,
            connection_manager,
            stats,
            in_flight_requests: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl<F, Fut, S> Http1Listener<F>
where
    F: Fn(Cx, StreamingServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Http1SseResponse<S>> + Send + 'static,
    S: StreamingSseSource + Send + 'static,
{
    /// Bind a listener whose handler returns one supervised live SSE response.
    pub async fn bind_sse<A: ToSocketAddrs + Send + 'static>(
        addr: A,
        handler: F,
    ) -> io::Result<Self> {
        Self::bind_sse_with_config(addr, handler, Http1ListenerConfig::default()).await
    }

    /// Bind a live-SSE listener with custom connection and drain configuration.
    pub async fn bind_sse_with_config<A: ToSocketAddrs + Send + 'static>(
        addr: A,
        handler: F,
        config: Http1ListenerConfig,
    ) -> io::Result<Self> {
        let tcp_listener = TcpListener::bind(addr).await?;
        Ok(Self::from_listener_sse(tcp_listener, handler, config))
    }

    /// Create a live-SSE listener from an existing TCP listener.
    pub fn from_listener_sse(
        tcp_listener: TcpListener,
        handler: F,
        config: Http1ListenerConfig,
    ) -> Self {
        let shutdown_signal = shutdown_signal_for_time_getter(config.time_getter);
        let connection_manager = ConnectionManager::with_time_getter(
            config.max_connections,
            shutdown_signal.clone(),
            config.time_getter,
        );
        let stats = Arc::new(Http1ListenerStats::new(config.time_getter));

        Self {
            listener: H1AcceptSource::Tcp(tcp_listener),
            handler: Arc::new(handler),
            config,
            streaming_config: None,
            write_progress: crate::http::write_progress::WriteProgressOverrides::default(),
            shutdown_signal,
            connection_manager,
            stats,
            in_flight_requests: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl<F, Fut> Http1Listener<F>
where
    F: Fn(Cx, StreamingServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    /// Run the accept loop for a live request-body handler.
    pub async fn run_streaming(self, runtime: &RuntimeHandle) -> io::Result<ShutdownStats> {
        self.run_with(runtime, spawn_streaming_connection::<F, Fut>)
            .await
    }

    /// Serve live incoming bodies in actual request tasks and child regions.
    ///
    /// Connections are owned by `cx`. Each admitted request owns its handler
    /// and incoming-body driver under a separate child region; bounded body
    /// queues still let the handler process uploads before body EOF. Response
    /// writes, keep-alive reuse, and listener drain wait for task retirement
    /// and the complete request subtree's cleanup.
    ///
    /// This entry point serves buffered responses over the listener's TCP,
    /// Unix, or handed-off transports. The existing [`Self::run_streaming`]
    /// entry point retains its established execution contract.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn run_streaming_owned_in(self, cx: &Cx) -> io::Result<ShutdownStats> {
        let _ =
            crate::http::h1::server::OwnedRequests::new(cx.clone()).map_err(io::Error::other)?;
        let spawner = cx.clone();
        self.run_with_spawner(
            Some(cx.clone()),
            move |stream, guard, handler, config, shutdown, in_flight| {
                spawner
                    .spawn(move |connection_cx| {
                        serve_owned_streaming_connection(
                            connection_cx,
                            stream,
                            guard,
                            handler,
                            config,
                            shutdown,
                            in_flight,
                        )
                    })
                    .map(ConnectionTask::Owned)
            },
        )
        .await
    }

    /// Serve live incoming request bodies over HTTPS in owned request tasks.
    ///
    /// This has [`Self::run_streaming_owned_in`]'s bounded body delivery and
    /// request-subtree retirement guarantees. TLS handshakes use the acceptor's
    /// timeout or the HTTP idle timeout, admit only HTTP/1.1 ALPN (or absent
    /// ALPN), and participate in connection capacity and cancellation. Buffered
    /// responses and TLS reuse wait for the complete request subtree to close.
    #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
    pub async fn run_streaming_tls_owned_in(
        self,
        cx: &Cx,
        acceptor: TlsAcceptor,
    ) -> io::Result<ShutdownStats> {
        let _ =
            crate::http::h1::server::OwnedRequests::new(cx.clone()).map_err(io::Error::other)?;
        let spawner = cx.clone();
        self.run_with_spawner(
            Some(cx.clone()),
            move |stream, guard, handler, config, shutdown, in_flight| {
                let acceptor = acceptor.clone();
                spawner
                    .spawn(move |connection_cx| async move {
                        let _guard = guard;
                        let peer_addr = stream.peer_addr();
                        let Some((stream, early_data_gate, bytes_written)) = accept_http1_tls(
                            stream,
                            acceptor,
                            config.idle_timeout,
                            &shutdown,
                            Some(connection_cx.clone()),
                        )
                        .await
                        else {
                            return;
                        };
                        let server = Http1StreamingServer::with_config(
                            move |request_cx, request| handler(request_cx, request),
                            config,
                        )
                        .with_shutdown_signal(shutdown)
                        .with_in_flight_requests(in_flight)
                        .with_early_data_gate(early_data_gate)
                        .with_optional_write_byte_counter(Some(bytes_written));
                        if let Err(error) = server
                            .serve_owned_with_peer_addr(&connection_cx, stream, peer_addr)
                            .await
                        {
                            connection_cx.trace(&format!(
                                "h1_owned_streaming_tls_connection_failed: {error}"
                            ));
                        }
                        let _ = connection_cx.checkpoint();
                    })
                    .map(ConnectionTask::Owned)
            },
        )
        .await
    }
}

impl<F, Fut, S> Http1Listener<F>
where
    F: Fn(Cx, StreamingServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Http1SseResponse<S>> + Send + 'static,
    S: StreamingSseSource + Send + 'static,
{
    /// Run the accept loop for a supervised live-SSE handler.
    pub async fn run_sse(self, runtime: &RuntimeHandle) -> io::Result<ShutdownStats> {
        self.run_with(runtime, spawn_sse_connection::<F, Fut, S>)
            .await
    }

    /// Serve live SSE with a real request task and child region per response.
    ///
    /// The handler, incoming-body driver, SSE source, and response writes run
    /// under the request's task context. Successful terminal framing waits
    /// for that task, its descendants, and its finalizers to retire. Listener
    /// drain includes the complete request lifetime; cancellation after the
    /// response starts closes the stream without a successful terminator.
    /// Each produced response uses the established one-response connection
    /// policy of [`Http1StreamingServer::serve_sse_owned`].
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn run_sse_owned_in(self, cx: &Cx) -> io::Result<ShutdownStats> {
        let _ =
            crate::http::h1::server::OwnedRequests::new(cx.clone()).map_err(io::Error::other)?;
        let spawner = cx.clone();
        self.run_with_spawner(
            Some(cx.clone()),
            move |stream, guard, handler, config, shutdown, in_flight| {
                spawner
                    .spawn(move |connection_cx| {
                        serve_owned_sse_connection(
                            connection_cx,
                            stream,
                            guard,
                            handler,
                            config,
                            shutdown,
                            in_flight,
                        )
                    })
                    .map(ConnectionTask::Owned)
            },
        )
        .await
    }

    /// Serve owned live SSE responses over HTTPS.
    ///
    /// The SSE source and body writes run in an actual request task, with
    /// successful terminal framing released only after request-subtree close.
    /// The acceptor controls TLS policy; non-HTTP/1.1 ALPN is refused before
    /// dispatch, and handshake cancellation releases the connection slot.
    /// Request cancellation after response admission truncates the stream.
    #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
    pub async fn run_sse_tls_owned_in(
        self,
        cx: &Cx,
        acceptor: TlsAcceptor,
    ) -> io::Result<ShutdownStats> {
        let _ =
            crate::http::h1::server::OwnedRequests::new(cx.clone()).map_err(io::Error::other)?;
        let spawner = cx.clone();
        self.run_with_spawner(
            Some(cx.clone()),
            move |stream, guard, handler, config, shutdown, in_flight| {
                let acceptor = acceptor.clone();
                spawner
                    .spawn(move |connection_cx| async move {
                        let _guard = guard;
                        let peer_addr = stream.peer_addr();
                        let Some((stream, early_data_gate, bytes_written)) = accept_http1_tls(
                            stream,
                            acceptor,
                            config.idle_timeout,
                            &shutdown,
                            Some(connection_cx.clone()),
                        )
                        .await
                        else {
                            return;
                        };
                        let server = Http1StreamingServer::with_config_sse(
                            move |request_cx, request| handler(request_cx, request),
                            config,
                        )
                        .with_shutdown_signal(shutdown)
                        .with_in_flight_requests(in_flight)
                        .with_early_data_gate(early_data_gate)
                        .with_optional_write_byte_counter(Some(bytes_written));
                        if let Err(error) = server
                            .serve_sse_owned_with_peer_addr(&connection_cx, stream, peer_addr)
                            .await
                        {
                            connection_cx
                                .trace(&format!("h1_owned_sse_tls_connection_failed: {error}"));
                        }
                        let _ = connection_cx.checkpoint();
                    })
                    .map(ConnectionTask::Owned)
            },
        )
        .await
    }
}

impl<F> Http1Listener<F> {
    /// Limits buffered request-body payload reservations across all connections.
    /// No aggregate limit is configured by default.
    ///
    /// A validated Content-Length reserves its entire body before further
    /// buffering; chunked requests reserve each declared chunk at its size line.
    /// Reservations therefore include bytes that have not arrived yet. Capacity
    /// exhaustion sends 503 with Connection: close before invoking the handler;
    /// a refused Content-Length request never receives 100 Continue. Existing
    /// per-request body-size limits still independently return 413.
    ///
    /// Completed bodies retain credit through handler execution and response
    /// retirement. Owned serving also retains credit through actual request
    /// descendants and finalizers, including abandoned serving futures. Observe
    /// it with [`Http1ListenerStats::reserved_request_body_bytes`].
    ///
    /// This payload admission limit excludes headers, framing, read-ahead,
    /// transient copies, spare allocation capacity, response bytes, and bodies
    /// retained by application code outside the request. Streaming, produced,
    /// and SSE serving APIs use their existing live-body queue limits and are
    /// not charged here. Buffered TCP, Unix, handoff, and TLS serving are covered.
    #[must_use]
    pub fn max_buffered_request_bytes(self, max: NonZeroUsize) -> Self {
        self.stats.body_budget.set_limit(max);
        self
    }

    /// Bound the buffering capacity reserved by live incoming request bodies.
    ///
    /// Streaming, produced-response, and SSE requests share this listener-wide
    /// pool across TCP, Unix, handoff, and TLS connections. After static request
    /// policy succeeds, every request reserves its configured queue byte limit,
    /// 256 KiB of parser capacity, and 16 KiB of trailer capacity, including
    /// requests with empty bodies. The default configuration reserves 784 KiB
    /// per request. Capacity refusal sends 503 with Connection: close before
    /// 100 Continue, handler execution, or body-obligation admission.
    ///
    /// The reservation remains live through response retirement. Owned serving
    /// also retains it through actual request descendants and finalizers, even
    /// if the serving future is abandoned. Observe capacity with
    /// [`Http1ListenerStats::reserved_streaming_request_bytes`]. The default is
    /// unlimited aggregate capacity with accounting enabled.
    ///
    /// This bounds admitted logical buffering capacity. It excludes connection
    /// read-ahead, transient copies, allocation and frame overhead, responses,
    /// and body frames retained by application code after dequeue. The
    /// separate buffered-body builder does not configure this pool.
    #[must_use]
    pub fn max_streaming_request_bytes(self, max: NonZeroUsize) -> Self {
        self.stats.streaming_body_budget.set_limit(max);
        self
    }

    /// Attach the one-port streaming allowance before sharing statistics.
    #[cfg(feature = "http2-streaming")]
    pub(crate) fn with_streaming_body_budget(
        mut self,
        budget: Arc<BodyBudget>,
    ) -> io::Result<Self> {
        let stats = Arc::get_mut(&mut self.stats).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP/1 streaming budget must be attached before statistics are shared",
            )
        })?;
        stats.streaming_body_budget = budget;
        Ok(self)
    }

    /// Attach a shared protocol budget before publishing the statistics handle.
    pub(crate) fn with_body_budget(mut self, budget: Arc<BodyBudget>) -> io::Result<Self> {
        let stats = Arc::get_mut(&mut self.stats).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP/1 body budget must be attached before statistics are shared",
            )
        })?;
        stats.body_budget = budget;
        Ok(self)
    }

    /// Returns a clone of the shutdown signal for external phase observation.
    #[must_use]
    pub fn shutdown_signal(&self) -> ShutdownSignal {
        self.shutdown_signal.clone()
    }

    /// Begins graceful shutdown using the listener's configured drain timeout.
    #[must_use]
    pub fn begin_drain(&self) -> bool {
        self.connection_manager
            .begin_drain(self.config.drain_timeout)
    }

    /// Returns a reference to the connection manager.
    #[must_use]
    pub fn connection_manager(&self) -> &ConnectionManager {
        &self.connection_manager
    }

    /// Returns the accept-path diagnostic counters for this listener.
    #[must_use]
    pub fn stats_handle(&self) -> Arc<Http1ListenerStats> {
        Arc::clone(&self.stats)
    }

    /// Returns the listener-wide in-flight request counter
    /// (br-asupersync-server-stack-hardening-eeexl1.2, D2.2b).
    ///
    /// The count covers requests whose head has been read but whose response
    /// has not yet been flushed, across every connection this listener
    /// serves.
    #[must_use]
    pub fn in_flight_requests(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.in_flight_requests)
    }

    /// Returns the local address this listener is bound to.
    ///
    /// A listener made with [`Self::from_unix_listener`] has no socket
    /// address and returns an `InvalidInput` error.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Serve on a Unix-domain socket listener instead of TCP, for any handler
    /// kind: drive it with the `run*` method of the matching TCP constructor
    /// (`run`, `run_in`, `run_tls`, `run_streaming`, `run_produced` or
    /// `run_sse`). A reverse proxy in front of the application (nginx's
    /// `proxy_pass http://unix:/run/app.sock`) is the usual client.
    ///
    /// Requests carry no `peer_addr` and no peer credentials, and every peer
    /// shares one entry in the connection manager's per-address accounting.
    /// Access control is the socket file's permissions, so bind a filesystem
    /// path: a listener from `UnixListener::bind_abstract` (Linux) has no
    /// file, and any process in its network namespace can connect to it.
    ///
    /// Upgrade actions made with
    /// `Http1Upgrade::new_any` (`WebSocketUpgrade::on_upgrade_any`) run on
    /// these connections; TCP-typed ones (`Http1Upgrade::new`, `on_upgrade`)
    /// are refused before the `101`. Router applications serve through this
    /// with `into_http_handler()`, or `into_http1_handler()` for WebSocket
    /// routes, as on TCP.
    #[cfg(unix)]
    pub fn from_unix_listener(
        listener: UnixListener,
        handler: F,
        config: Http1ListenerConfig,
    ) -> Self {
        Self::from_source(H1AcceptSource::Unix(listener), handler, config)
    }

    /// A listener that serves the connections `HttpAutoListener` hands over.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn from_handoff(
        queue: Arc<HandoffQueue>,
        handler: F,
        config: Http1ListenerConfig,
    ) -> Self {
        Self::from_source(H1AcceptSource::Handoff(queue), handler, config)
    }

    #[cfg(any(unix, not(target_arch = "wasm32")))]
    fn from_source(listener: H1AcceptSource, handler: F, config: Http1ListenerConfig) -> Self {
        let shutdown_signal = shutdown_signal_for_time_getter(config.time_getter);
        let connection_manager = ConnectionManager::with_time_getter(
            config.max_connections,
            shutdown_signal.clone(),
            config.time_getter,
        );
        let stats = Arc::new(Http1ListenerStats::new(config.time_getter));
        Self {
            listener,
            handler: Arc::new(handler),
            config,
            streaming_config: None,
            write_progress: crate::http::write_progress::WriteProgressOverrides::default(),
            shutdown_signal,
            connection_manager,
            stats,
            in_flight_requests: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl<F, Fut, R> Http1Listener<F>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoHttp1Response + Send + 'static,
{
    /// Run the accept loop until shutdown.
    ///
    /// Accepts connections, dispatches to handler, and on shutdown signal
    /// drains active connections within the configured timeout.
    /// Cancellation of the task polling this future also starts that drain.
    /// A fatal accept or connection-spawn error drains existing connections
    /// through the same path before returning the original error.
    ///
    /// Returns shutdown statistics upon completion.
    pub async fn run(self, runtime: &RuntimeHandle) -> io::Result<ShutdownStats> {
        let body_budget = Arc::clone(&self.stats.body_budget);
        self.run_with(
            runtime,
            move |stream, guard, handler, config, shutdown, in_flight, runtime| {
                let write_progress = config.write_progress_overrides();
                spawn_stream_connection::<F, Fut, R>(
                    stream,
                    guard,
                    handler,
                    config.connection,
                    write_progress,
                    shutdown,
                    in_flight,
                    Arc::clone(&body_budget),
                    runtime,
                )
            },
        )
        .await
    }

    /// Like [`Self::run`], but each connection task is spawned with `cx`, so
    /// it belongs to `cx`'s region instead of the runtime's root region.
    ///
    /// Run it inside a region that owns the service (for example a
    /// [`ChildRegion`](crate::cx::ChildRegion)). Cancelling or closing that
    /// region then cancels the accept loop and drains every connection with
    /// it: shutdown follows from region close, with no `RuntimeHandle` and no
    /// separate drain bookkeeping. A graceful drain through the connection
    /// manager behaves exactly as with [`Self::run`]
    /// (br-asupersync-issue65-criticisms-kpmoy5.4.5).
    pub async fn run_in(self, cx: &Cx) -> io::Result<ShutdownStats> {
        let body_budget = Arc::clone(&self.stats.body_budget);
        let spawner = cx.clone();
        self.run_with_spawner(
            Some(cx.clone()),
            move |stream, guard, handler, config, shutdown_signal, in_flight_requests| {
                let body_budget = Arc::clone(&body_budget);
                let write_progress = config.write_progress_overrides();
                spawner
                    .spawn(move |_connection_cx| {
                        serve_stream_connection::<F, Fut, R>(
                            stream,
                            guard,
                            handler,
                            config.connection,
                            write_progress,
                            shutdown_signal,
                            in_flight_requests,
                            body_budget,
                        )
                    })
                    .map(ConnectionTask::Owned)
            },
        )
        .await
    }

    /// Serve buffered requests in actual child regions owned by this listener.
    ///
    /// Connections belong to `cx`, and each accepted request gets a separate
    /// task and child region under its connection. A handler's descendants and
    /// finalizers finish before its response is written or keep-alive is reused.
    /// Request timeouts and force-close initiate cancellation while the listener
    /// continues to join admitted cleanup. Non-cooperative descendants can delay
    /// quiescence; elapsed drain timers alone never certify their retirement.
    ///
    /// This explicit opt-in preserves the established `run` and `run_in`
    /// behavior. It supports the existing TCP, Unix and handed-off connection
    /// sources. Upgrade sessions retain their separate connection-owned lifetime
    /// after the HTTP request closes. Streaming handlers use their existing
    /// serving APIs and are not implicitly changed by this method.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn run_owned_in(self, cx: &Cx) -> io::Result<ShutdownStats> {
        // Refuse a detached owner before accepting a connection.
        let _ =
            crate::http::h1::server::OwnedRequests::new(cx.clone()).map_err(io::Error::other)?;
        let body_budget = Arc::clone(&self.stats.body_budget);
        let spawner = cx.clone();
        self.run_with_spawner(
            Some(cx.clone()),
            move |stream, guard, handler, config, shutdown_signal, in_flight_requests| {
                let body_budget = Arc::clone(&body_budget);
                let write_progress = config.write_progress_overrides();
                spawner
                    .spawn(move |connection_cx| {
                        serve_owned_stream_connection(
                            connection_cx,
                            stream,
                            guard,
                            handler,
                            config.connection,
                            write_progress,
                            shutdown_signal,
                            in_flight_requests,
                            body_budget,
                        )
                    })
                    .map(ConnectionTask::Owned)
            },
        )
        .await
    }

    /// Run the accept loop over TLS until shutdown.
    ///
    /// This is the HTTPS/1.1 counterpart to [`Self::run`]. The supplied
    /// [`TlsAcceptor`] owns certificate, SNI, handshake-timeout, and TLS-level
    /// ALPN policy. After the handshake this listener admits only HTTP/1.1:
    /// clients that omit ALPN use the RFC-compatible HTTP/1.1 fallback, while
    /// any negotiated protocol other than `http/1.1` is refused before request
    /// bytes reach the handler.
    ///
    /// Upgrade actions made with
    /// [`Http1Upgrade::new_any`](crate::http::h1::Http1Upgrade::new_any) run
    /// on the TLS stream after the `101`, which is how a Router route serves
    /// `wss://` through `WebSocketUpgrade::on_upgrade_any`. TCP-typed actions
    /// (`Http1Upgrade::new`, `on_upgrade`) are refused before the `101`,
    /// because their callback receives the raw [`crate::net::TcpStream`].
    /// Ordinary responses, including Router responses, retain the same
    /// handler contract as [`Self::run`].
    ///
    /// The TCP connection is registered before its handshake begins, so the
    /// normal connection limit and drain accounting cover TLS peers. The
    /// handshake itself is bounded: by the acceptor's
    /// [`handshake_timeout`](TlsAcceptor::handshake_timeout) when one is set,
    /// otherwise by [`Http1Config::idle_timeout`], the same bound the plain-TCP
    /// path applies to reading the first request. A peer that has not
    /// completed TLS within that bound is dropped and its connection slot is
    /// released, so half-open handshakes cannot exhaust `max_connections`.
    /// Force-close interrupts an in-progress handshake by dropping its
    /// transport.
    #[cfg(feature = "tls")]
    pub async fn run_tls(
        self,
        runtime: &RuntimeHandle,
        acceptor: TlsAcceptor,
    ) -> io::Result<ShutdownStats> {
        let body_budget = Arc::clone(&self.stats.body_budget);
        self.run_with(
            runtime,
            move |stream, guard, handler, config, shutdown, in_flight, runtime| {
                let write_progress = config.write_progress_overrides();
                spawn_tls_connection::<F, Fut, R>(
                    stream,
                    guard,
                    handler,
                    config.connection,
                    write_progress,
                    shutdown,
                    in_flight,
                    Arc::clone(&body_budget),
                    acceptor.clone(),
                    runtime,
                )
            },
        )
        .await
    }

    /// Serve HTTPS/1.1 with region-owned connections and buffered requests.
    ///
    /// This combines [`Self::run_owned_in`]'s request ownership with
    /// [`Self::run_tls`]'s TLS handshake bounds, HTTP/1.1 ALPN admission, and
    /// transport-generic upgrades. The handler runs in a real request task;
    /// its descendants and finalizers retire before the response is written,
    /// the TLS connection is reused, or an upgrade session begins.
    ///
    /// The supplied `cx` must admit child regions. Cancellation also wakes
    /// an incomplete handshake, drops its transport, and releases its
    /// connection slot. Admitted request cleanup is still joined through the
    /// normal listener drain, even when a drain deadline has elapsed.
    #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
    pub async fn run_tls_owned_in(
        self,
        cx: &Cx,
        acceptor: TlsAcceptor,
    ) -> io::Result<ShutdownStats> {
        let _ =
            crate::http::h1::server::OwnedRequests::new(cx.clone()).map_err(io::Error::other)?;
        let body_budget = Arc::clone(&self.stats.body_budget);
        let spawner = cx.clone();
        self.run_with_spawner(
            Some(cx.clone()),
            move |stream, guard, handler, config, shutdown, in_flight| {
                let acceptor = acceptor.clone();
                let body_budget = Arc::clone(&body_budget);
                let write_progress = config.write_progress_overrides();
                spawner
                    .spawn(move |connection_cx| {
                        serve_owned_tls_connection(
                            connection_cx,
                            stream,
                            guard,
                            handler,
                            config.connection,
                            write_progress,
                            shutdown,
                            in_flight,
                            body_budget,
                            acceptor,
                        )
                    })
                    .map(ConnectionTask::Owned)
            },
        )
        .await
    }
}

impl<F, Fut> Http1Listener<F>
where
    F: Fn(Cx, StreamingServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Http1ProducedResponse> + Send + 'static,
{
    /// Run the accept loop for a supervised response handler.
    pub async fn run_produced(self, runtime: &RuntimeHandle) -> io::Result<ShutdownStats> {
        self.run_with(runtime, spawn_produced_connection::<F, Fut>)
            .await
    }

    /// Serve framed responses in actual request tasks and child regions.
    ///
    /// Incoming-body delivery, the handler, response producer, and wire
    /// progress share the request task's capability context. Successful final
    /// framing is withheld until the request subtree closes, without buffering
    /// the whole response. A cancellation or failed finalizer after response
    /// admission closes the connection without certifying a complete response.
    /// This keeps the established one-response connection policy and accepts
    /// the listener's TCP, Unix, and handed-off transports.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn run_produced_owned_in(self, cx: &Cx) -> io::Result<ShutdownStats> {
        let _ =
            crate::http::h1::server::OwnedRequests::new(cx.clone()).map_err(io::Error::other)?;
        let spawner = cx.clone();
        self.run_with_spawner(
            Some(cx.clone()),
            move |stream, guard, handler, config, shutdown, in_flight| {
                spawner
                    .spawn(move |connection_cx| {
                        serve_owned_produced_connection(
                            connection_cx,
                            stream,
                            guard,
                            handler,
                            config,
                            shutdown,
                            in_flight,
                        )
                    })
                    .map(ConnectionTask::Owned)
            },
        )
        .await
    }

    /// Serve owned framed response producers over HTTPS.
    ///
    /// This combines [`Self::run_produced_owned_in`]'s request ownership and
    /// final-framing barrier with bounded, cancellation-aware TLS handshakes.
    /// Only HTTP/1.1 (or absent) ALPN reaches the handler. Connection accounting
    /// covers both the handshake and the complete produced-response lifetime.
    #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
    pub async fn run_produced_tls_owned_in(
        self,
        cx: &Cx,
        acceptor: TlsAcceptor,
    ) -> io::Result<ShutdownStats> {
        let _ =
            crate::http::h1::server::OwnedRequests::new(cx.clone()).map_err(io::Error::other)?;
        let spawner = cx.clone();
        self.run_with_spawner(
            Some(cx.clone()),
            move |stream, guard, handler, config, shutdown, in_flight| {
                let acceptor = acceptor.clone();
                spawner
                    .spawn(move |connection_cx| async move {
                        let _guard = guard;
                        let peer_addr = stream.peer_addr();
                        let Some((stream, early_data_gate, bytes_written)) = accept_http1_tls(
                            stream,
                            acceptor,
                            config.idle_timeout,
                            &shutdown,
                            Some(connection_cx.clone()),
                        )
                        .await
                        else {
                            return;
                        };
                        let server = Http1StreamingServer::with_config_produced(
                            move |request_cx, request| handler(request_cx, request),
                            config,
                        )
                        .with_shutdown_signal(shutdown)
                        .with_in_flight_requests(in_flight)
                        .with_early_data_gate(early_data_gate)
                        .with_optional_write_byte_counter(Some(bytes_written));
                        if let Err(error) = server
                            .serve_produced_owned_with_peer_addr(&connection_cx, stream, peer_addr)
                            .await
                        {
                            connection_cx.trace(&format!(
                                "h1_owned_produced_tls_connection_failed: {error}"
                            ));
                        }
                        let _ = connection_cx.checkpoint();
                    })
                    .map(ConnectionTask::Owned)
            },
        )
        .await
    }
}

impl<F> Http1Listener<F> {
    /// Configure live-body admission, queue backpressure, and unread-body drain.
    ///
    /// The connection settings replace this listener's HTTP connection
    /// configuration. All streaming, produced-response, and SSE entry points,
    /// including HTTPS, receive the complete configuration. Listener capacity,
    /// shutdown budgets, and the time source remain separately configured by
    /// [`Http1ListenerConfig`]. Buffered entry points use only its connection
    /// settings.
    ///
    /// Pass the configuration returned by
    /// [`crate::web::Router::into_http1_streaming_parts`] or
    /// [`crate::web::Router::into_http1_produced_parts`] here to enforce static
    /// route limits before `100 Continue` or incoming-body admission.
    #[must_use]
    pub fn with_streaming_config(mut self, config: Http1StreamingConfig) -> Self {
        self.config.http_config = config.connection.clone();
        self.streaming_config = Some(config);
        self
    }

    /// Configure the minimum sustained response write rate enforced while
    /// writes are pending across all connections accepted by this listener
    /// (default 240 B/s after one `idle_timeout` grace period when
    /// `idle_timeout` is `Some`). Pass `None` to disable the rate bound.
    #[must_use]
    pub fn response_write_min_rate(
        mut self,
        min_bytes_per_sec: Option<u64>,
        grace_period: Duration,
    ) -> Self {
        self.write_progress = self
            .write_progress
            .with_min_rate(min_bytes_per_sec, grace_period);
        self
    }

    /// Configure an optional total active-write bound per response across all
    /// connections accepted by this listener. Time spent waiting for producers
    /// or idle between requests is not charged.
    #[must_use]
    pub fn response_write_total_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.write_progress = self.write_progress.with_total_timeout(timeout);
        self
    }

    async fn run_with<Spawn>(
        self,
        runtime: &RuntimeHandle,
        spawn_connection: Spawn,
    ) -> io::Result<ShutdownStats>
    where
        F: Send + Sync,
        Spawn: Fn(
                H1Stream,
                ConnectionGuard,
                Arc<F>,
                Http1StreamingConfig,
                ShutdownSignal,
                Arc<AtomicUsize>,
                &RuntimeHandle,
            ) -> Result<JoinHandle<()>, SpawnError>
            + Send,
    {
        self.run_with_spawner(
            None,
            move |stream, guard, handler, config, shutdown_signal, in_flight_requests| {
                spawn_connection(
                    stream,
                    guard,
                    handler,
                    config,
                    shutdown_signal,
                    in_flight_requests,
                    runtime,
                )
                .map(ConnectionTask::Root)
            },
        )
        .await
    }

    /// The accept loop and drain behind every `run*` method. `owner` is the
    /// context whose region owns the connection tasks, when the spawner puts
    /// them there; the drain joins them through it.
    async fn run_with_spawner<Spawn>(
        self,
        owner: Option<Cx>,
        spawn_connection: Spawn,
    ) -> io::Result<ShutdownStats>
    where
        F: Send + Sync,
        Spawn: Fn(
                H1Stream,
                ConnectionGuard,
                Arc<F>,
                Http1StreamingConfig,
                ShutdownSignal,
                Arc<AtomicUsize>,
            ) -> Result<ConnectionTask, SpawnError>
            + Send,
    {
        // The connection owner and the task polling this listener may differ.
        // Either cancellation ends accepting; each needs its own enrollment
        // before a quiet socket can park the coordinator.
        let mut owner_cancel = ListenerCancellation::new(owner.clone());
        let mut coordinator_cancel = ListenerCancellation::new(Cx::current());
        let mut tasks = ConnectionTasks::new(owner);
        let mut shutdown_rx = self.shutdown_signal.subscribe();
        let mut transient_accept_streak: u32 = 0;
        // Keep the original failure until the existing connections have
        // drained. Returning directly here would abandon root-owned tasks
        // and leave the shutdown signal permanently in Running.
        let accept_result = loop {
            let owner_cancelled = owner_cancel.is_requested();
            let coordinator_cancelled = coordinator_cancel.is_requested();
            if self.shutdown_signal.is_shutting_down() || owner_cancelled || coordinator_cancelled {
                break Ok(());
            }

            // Race accept against shutdown phase change
            let result = {
                let accept_fut = self.listener.accept();
                let shutdown_fut = shutdown_rx.wait();
                // Pin both futures on the stack
                let mut accept_fut = core::pin::pin!(accept_fut);
                let mut shutdown_fut = core::pin::pin!(shutdown_fut);

                std::future::poll_fn(|cx| {
                    // Enroll both authorities before checking either result.
                    let owner_cancelled = owner_cancel.poll_cancelled(cx);
                    let coordinator_cancelled = coordinator_cancel.poll_cancelled(cx);
                    if self.shutdown_signal.is_shutting_down()
                        || owner_cancelled
                        || coordinator_cancelled
                    {
                        return Poll::Ready(AcceptOrShutdown::Shutdown);
                    }

                    // Poll shutdown
                    if shutdown_fut.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(AcceptOrShutdown::Shutdown);
                    }

                    // Poll accept
                    if let Poll::Ready(r) = accept_fut.as_mut().poll(cx) {
                        return Poll::Ready(AcceptOrShutdown::Accept(r));
                    }

                    Poll::Pending
                })
                .await
            };

            let accept_result = match result {
                AcceptOrShutdown::Shutdown => break Ok(()),
                AcceptOrShutdown::Accept(r) => r,
            };

            let (stream, addr) = match accept_result {
                Ok(conn) => {
                    self.stats.record_accepted();
                    transient_accept_streak = 0;
                    conn
                }
                Err(ref e) if is_transient_accept_error(e) => {
                    self.stats.record_transient_accept_error();
                    transient_accept_streak = transient_accept_streak.saturating_add(1);
                    crate::time::sleep(
                        transient_accept_now(),
                        transient_accept_backoff_delay(transient_accept_streak),
                    )
                    .await;
                    continue;
                }
                Err(e) => break Err(e),
            };

            // Register with connection manager (enforces capacity + shutdown)
            #[cfg(unix)]
            let registered_addr = addr.unwrap_or(UNIX_PEER_PLACEHOLDER);
            #[cfg(not(unix))]
            let Some(registered_addr) = addr else {
                drop(stream);
                continue;
            };
            let Some(guard) = self.connection_manager.register(registered_addr) else {
                drop(stream);
                continue;
            };

            // Spawn connection handler
            let handler = Arc::clone(&self.handler);
            let mut http_config = self
                .streaming_config
                .as_ref()
                .map_or_else(
                    || Http1StreamingConfig::from(self.config.http_config.clone()),
                    Clone::clone,
                )
                .with_streaming_body_budget(Arc::clone(&self.stats.streaming_body_budget));
            if self.write_progress != crate::http::write_progress::WriteProgressOverrides::default()
            {
                http_config = http_config.with_write_progress_overrides(self.write_progress);
            }
            let shutdown_signal = self.shutdown_signal.clone();
            let in_flight_requests = Arc::clone(&self.in_flight_requests);
            let handle = match spawn_connection(
                stream,
                guard,
                handler,
                http_config,
                shutdown_signal,
                in_flight_requests,
            ) {
                Ok(handle) => handle,
                Err(err) => {
                    self.stats.record_spawn_failure();
                    if should_retry_after_spawn_failure(&err) {
                        continue;
                    }
                    break Err(io::Error::other(format!(
                        "failed to spawn connection task: {err}"
                    )));
                }
            };
            tasks.push(handle);
        };

        owner_cancel.stop_observing();
        coordinator_cancel.stop_observing();

        // Drain phase: socket lifetime is explicit
        // (br-asupersync-server-stack-hardening-eeexl1.2, D2.4 AC5). By
        // default the listening socket closes here so new connection
        // attempts fail fast with connection-refused; with
        // `lb_compat_keep_socket` it stays bound (never accepting) until the
        // drain completes so LB health probes still see TCP-connectable.
        let parked_socket = self.config.lb_compat_keep_socket.then_some(self.listener);

        if self.shutdown_signal.phase() == ShutdownPhase::Running {
            // Inlined begin_drain(): `self.listener` has been moved out
            // above, so whole-`self` method calls are no longer possible.
            let _ = self
                .connection_manager
                .begin_drain(self.config.drain_timeout);
        }

        // Request-aware drain supervision
        // (br-asupersync-server-stack-hardening-eeexl1.2, D2.2b): drive the
        // GracefulDrainSupervisor over the shared in-flight request counter,
        // CONCURRENTLY with the connection manager's own drain so the
        // established connection-level accounting (drained vs force_closed
        // snapshots taken synchronously at force-close time) is untouched.
        // The soft deadline (`drain_timeout`) escalates stragglers through
        // force-close (race_force_close interrupts in-flight handlers; the
        // request region's drop path is the cancellation backstop); the hard
        // deadline ends the supervision unconditionally. A duplicate
        // begin_force_close from whichever side fires second is a no-op.
        let supervise = async {
            let drain_start = (self.config.time_getter)();
            let in_flight_at_start = self.in_flight_requests.load(Ordering::Acquire);
            self.stats.record_drain_started(in_flight_at_start);
            let mut supervisor = GracefulDrainSupervisor::new(
                in_flight_at_start,
                drain_start,
                self.config.drain_timeout,
                self.config.hard_drain_timeout,
            );
            let mut hard_deadline_hit = false;
            loop {
                let now = (self.config.time_getter)();
                if self.shutdown_signal.phase() as u8 >= ShutdownPhase::ForceClosing as u8
                    && now >= supervisor.drain_deadline()
                    && supervisor.record_external_escalation()
                {
                    self.stats.record_drain_escalated();
                }
                match supervisor.observe(self.in_flight_requests.load(Ordering::Acquire), now) {
                    DrainStep::Continue => {
                        // Pace ticks on the runtime clock: the listener's
                        // configured time_getter may be a frozen virtual
                        // clock in tests, while the tick needs real
                        // scheduling time to let in-flight work progress.
                        let sleep_now = Cx::current()
                            .and_then(|cx| cx.timer_driver())
                            .map_or_else(crate::time::wall_now, |timer| timer.now());
                        drain_supervision_tick(sleep_now).await;
                    }
                    DrainStep::Escalate => {
                        self.stats.record_drain_escalated();
                        let _ = self.connection_manager.begin_force_close();
                    }
                    DrainStep::Quiescent => break,
                    DrainStep::HardDeadline => {
                        hard_deadline_hit = true;
                        self.stats.record_drain_hard_deadline();
                        let _ = self.connection_manager.begin_force_close();
                        break;
                    }
                }
            }
            let report = supervisor.finish((self.config.time_getter)(), hard_deadline_hit);
            self.stats.record_drain_finished(&report);
            report
        };
        let drain = self.connection_manager.drain_with_stats();

        let mut supervise = core::pin::pin!(supervise);
        let mut drain = core::pin::pin!(drain);
        let mut report_slot = None;
        let mut stats_slot = None;
        std::future::poll_fn(|cx| {
            if report_slot.is_none()
                && let Poll::Ready(report) = supervise.as_mut().poll(cx)
            {
                report_slot = Some(report);
            }
            if stats_slot.is_none()
                && let Poll::Ready(stats) = drain.as_mut().poll(cx)
            {
                stats_slot = Some(stats);
            }
            if report_slot.is_some() && stats_slot.is_some() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        let mut stats = stats_slot.take().expect("drain stats present after join");
        stats.drain_report = report_slot.take();

        // If drain_with_stats returned due to a timeout, it transitioned the phase
        // to ForceClosing, but stats.duration only reflects the time up to the timeout.
        // We must re-collect stats after join_all() finishes waiting for tasks.
        let is_force_closing = self.shutdown_signal.phase() == ShutdownPhase::ForceClosing;

        tasks.join_all().await;

        if self.connection_manager.is_empty() {
            self.shutdown_signal.mark_stopped();
            if is_force_closing {
                let drain_report = stats.drain_report.take();
                stats = self
                    .shutdown_signal
                    .collect_stats(stats.drained, stats.force_closed);
                stats.drain_report = drain_report;
            }
        }

        // lb_compat: the parked socket stays bound for the whole drain and
        // closes only now, after quiescence (D2.4 AC5).
        drop(parked_socket);
        // Cancellation may have arrived while the existing drain was running.
        // Its terminal statistics must survive the task's acknowledgement gate.
        let _ = owner_cancel.is_requested();
        let _ = coordinator_cancel.is_requested();
        accept_result.map(|()| stats)
    }
}

/// A connection the listener accepted.
enum H1Stream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
    /// A connection handed over by `HttpAutoListener`, with its peer.
    #[cfg(not(target_arch = "wasm32"))]
    Handoff(HandoffStream, Option<SocketAddr>),
}

impl H1Stream {
    fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(stream) => stream.peer_addr().ok(),
            #[cfg(unix)]
            Self::Unix(_) => None,
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(_, peer) => *peer,
        }
    }

    fn external_write_byte_counter(&self) -> Option<Arc<AtomicU64>> {
        match self {
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream, _) => stream.socket_bytes_written_counter().cloned(),
            _ => None,
        }
    }
}

impl crate::io::AsyncRead for H1Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut crate::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream, _) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl crate::io::AsyncWrite for H1Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream, _) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream, _) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(stream) => stream.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix(stream) => stream.is_write_vectored(),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream, _) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream, _) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream, _) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// The socket a listener accepts connections on.
enum H1AcceptSource {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(UnixListener),
    /// Connections `HttpAutoListener` hands over.
    #[cfg(not(target_arch = "wasm32"))]
    Handoff(Arc<HandoffQueue>),
}

/// Stands in for a Unix-domain peer in the connection manager, which keys its
/// per-IP accounting by socket address: every local peer of a Unix-domain
/// listener shares this one entry.
#[cfg(unix)]
const UNIX_PEER_PLACEHOLDER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

impl H1AcceptSource {
    async fn accept(&self) -> io::Result<(H1Stream, Option<SocketAddr>)> {
        match self {
            Self::Tcp(listener) => listener
                .accept()
                .await
                .map(|(stream, addr)| (H1Stream::Tcp(stream.without_nagle()), Some(addr))),
            #[cfg(unix)]
            Self::Unix(listener) => listener
                .accept()
                .await
                .map(|(stream, _)| (H1Stream::Unix(stream), None)),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(queue) => queue
                .accept()
                .await
                .map(|(stream, peer)| (H1Stream::Handoff(stream, peer), peer)),
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(listener) => listener.local_addr(),
            #[cfg(unix)]
            Self::Unix(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a Unix-domain HTTP/1 listener has no socket address",
            )),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a handed-off HTTP/1 listener has no socket of its own",
            )),
        }
    }
}

/// Result of racing accept against shutdown.
enum AcceptOrShutdown {
    /// A new connection was accepted.
    Accept(io::Result<(H1Stream, Option<SocketAddr>)>),
    /// Shutdown was signaled.
    Shutdown,
}

/// [`spawn_connection`] for a connection of either transport.
#[allow(clippy::too_many_arguments)]
fn spawn_stream_connection<F, Fut, R>(
    stream: H1Stream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1Config,
    write_progress: crate::http::write_progress::WriteProgressOverrides,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
    body_budget: Arc<BodyBudget>,
    runtime: &RuntimeHandle,
) -> Result<JoinHandle<()>, SpawnError>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoHttp1Response + Send + 'static,
{
    match stream {
        H1Stream::Tcp(stream) => spawn_connection(
            stream,
            guard,
            handler,
            config,
            write_progress,
            shutdown_signal,
            in_flight_requests,
            body_budget,
            runtime,
        ),
        #[cfg(unix)]
        H1Stream::Unix(stream) => runtime.try_spawn(serve_without_upgrades(
            stream,
            None,
            None,
            guard,
            handler,
            config,
            write_progress,
            shutdown_signal,
            in_flight_requests,
            body_budget,
        )),
        #[cfg(not(target_arch = "wasm32"))]
        H1Stream::Handoff(stream, peer) => {
            let counter = stream.socket_bytes_written_counter().cloned();
            runtime.try_spawn(serve_without_upgrades(
                stream,
                peer,
                counter,
                guard,
                handler,
                config,
                write_progress,
                shutdown_signal,
                in_flight_requests,
                body_budget,
            ))
        }
    }
}

/// Opt-in request ownership on every accepted native transport.
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
async fn serve_owned_stream_connection<F, Fut, R>(
    cx: Cx,
    stream: H1Stream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1Config,
    write_progress: crate::http::write_progress::WriteProgressOverrides,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
    body_budget: Arc<BodyBudget>,
) where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoHttp1Response + Send + 'static,
{
    use crate::http::h1::server::{OwnedRequests, UpgradeAdmission};

    let _guard = guard;
    let peer_addr = stream.peer_addr();
    let external_counter = stream.external_write_byte_counter();
    let admission = match &stream {
        H1Stream::Tcp(_) => UpgradeAdmission::Any,
        #[cfg(unix)]
        H1Stream::Unix(_) => UpgradeAdmission::TransportGeneric,
        H1Stream::Handoff(_, _) => UpgradeAdmission::TransportGeneric,
    };
    let executor = match OwnedRequests::new(cx.clone()) {
        Ok(executor) => executor,
        Err(error) => {
            cx.trace(&format!("h1_owned_connection_refused: {error}"));
            return;
        }
    };
    let server = Http1Server::with_config_upgradeable(move |request| handler(request), config)
        .with_shutdown_signal(shutdown_signal.clone())
        .with_in_flight_requests(in_flight_requests)
        .with_body_budget(body_budget)
        .with_write_progress_overrides(write_progress)
        .with_optional_write_byte_counter(external_counter);
    match server
        .serve_connection_using(
            stream,
            peer_addr,
            admission,
            Some(cx.clone()),
            move |handler, request, config| executor.clone().execute(handler, request, config),
        )
        .await
    {
        Ok(Http1ServeOutcome::Closed(_)) => {}
        Ok(Http1ServeOutcome::Upgraded {
            io,
            read_ahead,
            upgrade,
        }) => match io {
            H1Stream::Tcp(stream) => {
                let session = upgrade.run(cx.clone(), stream, read_ahead);
                run_upgrade_session(&shutdown_signal, cx.clone(), session).await;
            }
            stream => {
                if let Some(session) = upgrade.run_on(cx.clone(), stream, read_ahead) {
                    run_upgrade_session(&shutdown_signal, cx.clone(), session).await;
                }
            }
        },
        Err(error) => cx.trace(&format!("h1_owned_connection_failed: {error}")),
    }
    // Preserve terminal bookkeeping through ordinary Cx::spawn after the
    // connection has completed its protocol and request-subtree cleanup.
    let _ = cx.checkpoint();
}

/// [`serve_connection`] for a connection of either transport.
#[allow(clippy::too_many_arguments)]
async fn serve_stream_connection<F, Fut, R>(
    stream: H1Stream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1Config,
    write_progress: crate::http::write_progress::WriteProgressOverrides,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
    body_budget: Arc<BodyBudget>,
) where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoHttp1Response + Send + 'static,
{
    match stream {
        H1Stream::Tcp(stream) => {
            serve_connection(
                stream,
                guard,
                handler,
                config,
                write_progress,
                shutdown_signal,
                in_flight_requests,
                body_budget,
            )
            .await;
        }
        #[cfg(unix)]
        H1Stream::Unix(stream) => {
            serve_without_upgrades(
                stream,
                None,
                None,
                guard,
                handler,
                config,
                write_progress,
                shutdown_signal,
                in_flight_requests,
                body_budget,
            )
            .await;
        }
        #[cfg(not(target_arch = "wasm32"))]
        H1Stream::Handoff(stream, peer) => {
            let counter = stream.socket_bytes_written_counter().cloned();
            serve_without_upgrades(
                stream,
                peer,
                counter,
                guard,
                handler,
                config,
                write_progress,
                shutdown_signal,
                in_flight_requests,
                body_budget,
            )
            .await;
        }
    }
}

/// One HTTP/1.1 connection on a transport other than the listener's own TCP
/// socket (a Unix-domain socket or a handed-off connection). Upgrade actions
/// made with `Http1Upgrade::new_any` run on it; TCP-typed ones are refused
/// before the `101`.
#[cfg(any(unix, not(target_arch = "wasm32")))]
#[allow(clippy::too_many_arguments)]
async fn serve_without_upgrades<S, F, Fut, R>(
    stream: S,
    peer_addr: Option<SocketAddr>,
    external_counter: Option<Arc<AtomicU64>>,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1Config,
    write_progress: crate::http::write_progress::WriteProgressOverrides,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
    body_budget: Arc<BodyBudget>,
) where
    S: crate::io::AsyncRead + crate::io::AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoHttp1Response + Send + 'static,
{
    let _guard = guard;
    let server = Http1Server::with_config_upgradeable(move |req| handler(req), config)
        .with_shutdown_signal(shutdown_signal.clone())
        .with_in_flight_requests(in_flight_requests)
        .with_body_budget(body_budget)
        .with_write_progress_overrides(write_progress)
        .with_optional_write_byte_counter(external_counter);
    serve_with_transport_upgrades(server, stream, peer_addr, &shutdown_signal).await;
}

/// Serves `stream`, then runs the transport-generic upgrade action a response
/// committed, if any.
#[cfg(any(unix, not(target_arch = "wasm32"), feature = "tls"))]
async fn serve_with_transport_upgrades<S, F, Fut, R>(
    server: Http1Server<F>,
    stream: S,
    peer_addr: Option<SocketAddr>,
    shutdown_signal: &ShutdownSignal,
) where
    S: crate::io::AsyncRead + crate::io::AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoHttp1Response + Send + 'static,
{
    if let Ok(Http1ServeOutcome::Upgraded {
        io,
        read_ahead,
        upgrade,
    }) = server
        .serve_transport_upgradeable_with_peer_addr(stream, peer_addr)
        .await
        && let Some(session_cx) = Cx::current()
        && let Some(session) = upgrade.run_on(session_cx.clone(), io, read_ahead)
    {
        run_upgrade_session(shutdown_signal, session_cx, session).await;
    }
}

/// Spawn a connection handler as a runtime task.
///
/// The connection guard is held for the lifetime of the handler,
/// ensuring proper tracking during drain.
#[allow(clippy::too_many_arguments)]
fn spawn_connection<F, Fut, R>(
    stream: crate::net::tcp::stream::TcpStream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1Config,
    write_progress: crate::http::write_progress::WriteProgressOverrides,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
    body_budget: Arc<BodyBudget>,
    runtime: &RuntimeHandle,
) -> Result<JoinHandle<()>, SpawnError>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoHttp1Response + Send + 'static,
{
    runtime.try_spawn(serve_connection(
        stream,
        guard,
        handler,
        config,
        write_progress,
        shutdown_signal,
        in_flight_requests,
        body_budget,
    ))
}

/// One HTTP/1.1 connection, from first byte to close or upgrade session end.
/// The connection guard is held for the whole future.
#[allow(clippy::too_many_arguments)]
async fn serve_connection<F, Fut, R>(
    stream: crate::net::tcp::stream::TcpStream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1Config,
    write_progress: crate::http::write_progress::WriteProgressOverrides,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
    body_budget: Arc<BodyBudget>,
) where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoHttp1Response + Send + 'static,
{
    let _guard = guard;
    let server = Http1Server::with_config_upgradeable(move |req| handler(req), config)
        .with_shutdown_signal(shutdown_signal.clone())
        .with_in_flight_requests(in_flight_requests)
        .with_body_budget(body_budget)
        .with_write_progress_overrides(write_progress);
    let peer_addr = stream.peer_addr().ok();
    if let Ok(Http1ServeOutcome::Upgraded {
        io,
        read_ahead,
        upgrade,
        ..
    }) = server
        .serve_upgradeable_with_peer_addr(stream, peer_addr)
        .await
        && let Some(session_cx) = Cx::current()
    {
        let session = upgrade.run(session_cx.clone(), io, read_ahead);
        run_upgrade_session(&shutdown_signal, session_cx, session).await;
    }
}

/// Spawn one HTTPS/1.1 connection as a runtime task.
///
/// The manager guard deliberately enters the task before the TLS handshake.
/// A force-close phase wins the handshake race and drops the socket, preventing
/// silent peers from keeping listener shutdown non-quiescent indefinitely.
#[cfg(feature = "tls")]
#[allow(clippy::too_many_arguments)]
fn spawn_tls_connection<F, Fut, R>(
    stream: H1Stream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1Config,
    write_progress: crate::http::write_progress::WriteProgressOverrides,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
    body_budget: Arc<BodyBudget>,
    acceptor: TlsAcceptor,
    runtime: &RuntimeHandle,
) -> Result<JoinHandle<()>, SpawnError>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoHttp1Response + Send + 'static,
{
    let handle = runtime.try_spawn(async move {
        let _guard = guard;
        let peer_addr = stream.peer_addr();
        let Some((tls_stream, early_data_gate, bytes_written)) = accept_http1_tls(
            stream,
            acceptor,
            config.idle_timeout,
            &shutdown_signal,
            None,
        )
        .await
        else {
            return;
        };

        let server = Http1Server::with_config_upgradeable(move |req| handler(req), config)
            .with_shutdown_signal(shutdown_signal.clone())
            .with_in_flight_requests(in_flight_requests)
            .with_body_budget(body_budget)
            .with_early_data_gate(early_data_gate)
            .with_write_progress_overrides(write_progress)
            .with_optional_write_byte_counter(Some(bytes_written));
        // `wss://`: upgrade actions made with `Http1Upgrade::new_any` run over
        // the TLS stream; TCP-typed ones are refused before the `101`.
        serve_with_transport_upgrades(server, tls_stream, peer_addr, &shutdown_signal).await;
    })?;
    Ok(handle)
}

/// One handshake policy for both legacy and region-owned HTTPS listeners.
///
/// Wraps the underlying socket in [`crate::http::write_progress::WriteByteCounter`]
/// before TLS termination so response write progress counts ciphertext bytes
/// accepted by the transport beneath TLS.
///
/// When `acceptor.early_data_enabled()` is true, accepts TLS 1.3 0-RTT via
/// [`TlsAcceptor::accept_with_early_data`] and returns the paired
/// [`crate::tls::EarlyDataRequestGate`] so the HTTP/1 server screens every
/// request against trustworthy transport provenance before application dispatch.
#[cfg(feature = "tls")]
async fn accept_http1_tls(
    stream: H1Stream,
    acceptor: TlsAcceptor,
    idle_timeout: Option<Duration>,
    shutdown_signal: &ShutdownSignal,
    owner: Option<Cx>,
) -> Option<(
    crate::tls::TlsStream<crate::http::write_progress::WriteByteCounter<H1Stream>>,
    Option<crate::tls::EarlyDataRequestGate>,
    Arc<AtomicU64>,
)> {
    let peer_addr = stream.peer_addr();
    let bytes_written = stream
        .external_write_byte_counter()
        .unwrap_or_else(|| Arc::new(AtomicU64::new(0)));
    let stream =
        crate::http::write_progress::WriteByteCounter::new(stream, Arc::clone(&bytes_written));
    // asupersync-hylbr1: the acceptor enforces its own timeout, if any.
    // Otherwise a silent TLS peer has the same bound as the first HTTP head.
    let handshake_bound = match acceptor.handshake_timeout() {
        Some(_) => None,
        None => idle_timeout,
    };
    let handshake_acceptor = acceptor.clone();
    let handshake = async move {
        if handshake_acceptor.early_data_enabled() {
            handshake_acceptor.accept_with_early_data(stream).await
        } else {
            handshake_acceptor.accept(stream).await
        }
    };
    let mut handshake = core::pin::pin!(async move {
        match handshake_bound {
            Some(bound) => {
                match crate::time::timeout(transient_accept_now(), bound, handshake).await {
                    Ok(result) => result,
                    Err(_elapsed) => Err(crate::tls::TlsError::Timeout(bound)),
                }
            }
            None => handshake.await,
        }
    });
    let mut force_closing =
        core::pin::pin!(shutdown_signal.wait_for_phase(ShutdownPhase::ForceClosing));
    let mut cancellation = ListenerCancellation::new(owner);
    let tls_stream = std::future::poll_fn(|task_cx| {
        if cancellation.poll_cancelled(task_cx)
            || shutdown_signal.phase() as u8 >= ShutdownPhase::ForceClosing as u8
            || force_closing.as_mut().poll(task_cx).is_ready()
        {
            return Poll::Ready(None);
        }
        handshake.as_mut().poll(task_cx).map(Some)
    })
    .await;
    let mut tls_stream = match tls_stream {
        Some(Ok(tls_stream)) => tls_stream,
        Some(Err(crate::tls::TlsError::Timeout(bound))) => {
            crate::tracing_compat::warn!(
                peer = ?peer_addr,
                bound = ?bound,
                "TLS handshake did not complete within its bound; dropping the connection"
            );
            let _ = (peer_addr, bound);
            return None;
        }
        Some(Err(_)) | None => return None,
    };

    if !matches!(tls_stream.alpn_protocol(), None | Some(b"http/1.1")) {
        let _ = tls_stream.shutdown().await;
        return None;
    }
    let gate = acceptor.early_data_request_gate(&tls_stream);
    Some((tls_stream, gate, bytes_written))
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[allow(clippy::too_many_arguments)]
async fn serve_owned_tls_connection<F, Fut, R>(
    cx: Cx,
    stream: H1Stream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1Config,
    write_progress: crate::http::write_progress::WriteProgressOverrides,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
    body_budget: Arc<BodyBudget>,
    acceptor: TlsAcceptor,
) where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoHttp1Response + Send + 'static,
{
    use crate::http::h1::server::{OwnedRequests, UpgradeAdmission};

    let _guard = guard;
    let peer_addr = stream.peer_addr();
    let Some((tls_stream, early_data_gate, bytes_written)) = accept_http1_tls(
        stream,
        acceptor,
        config.idle_timeout,
        &shutdown_signal,
        Some(cx.clone()),
    )
    .await
    else {
        return;
    };
    let executor = match OwnedRequests::new(cx.clone()) {
        Ok(executor) => executor,
        Err(error) => {
            cx.trace(&format!("h1_owned_tls_connection_refused: {error}"));
            return;
        }
    };
    let server = Http1Server::with_config_upgradeable(move |request| handler(request), config)
        .with_shutdown_signal(shutdown_signal.clone())
        .with_in_flight_requests(in_flight_requests)
        .with_body_budget(body_budget)
        .with_early_data_gate(early_data_gate)
        .with_write_progress_overrides(write_progress)
        .with_optional_write_byte_counter(Some(bytes_written));
    match server
        .serve_connection_using(
            tls_stream,
            peer_addr,
            UpgradeAdmission::TransportGeneric,
            Some(cx.clone()),
            move |handler, request, config| executor.clone().execute(handler, request, config),
        )
        .await
    {
        Ok(Http1ServeOutcome::Closed(_)) => {}
        Ok(Http1ServeOutcome::Upgraded {
            io,
            read_ahead,
            upgrade,
        }) => {
            if let Some(session) = upgrade.run_on(cx.clone(), io, read_ahead) {
                run_upgrade_session(&shutdown_signal, cx.clone(), session).await;
            }
        }
        Err(error) => cx.trace(&format!("h1_owned_tls_connection_failed: {error}")),
    }
    let _ = cx.checkpoint();
}

/// Serve a native connection with owned incoming streaming requests.
#[cfg(not(target_arch = "wasm32"))]
async fn serve_owned_streaming_connection<F, Fut>(
    cx: Cx,
    stream: H1Stream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1StreamingConfig,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
) where
    F: Fn(Cx, StreamingServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    let _guard = guard;
    let peer_addr = stream.peer_addr();
    let external_counter = stream.external_write_byte_counter();
    let server = Http1StreamingServer::with_config(
        move |request_cx, request| handler(request_cx, request),
        config,
    )
    .with_shutdown_signal(shutdown_signal)
    .with_in_flight_requests(in_flight_requests)
    .with_optional_write_byte_counter(external_counter);
    if let Err(error) = server
        .serve_owned_with_peer_addr(&cx, stream, peer_addr)
        .await
    {
        cx.trace(&format!("h1_owned_streaming_connection_failed: {error}"));
    }
    let _ = cx.checkpoint();
}

/// Serve a native connection with an owned produced-response exchange.
#[cfg(not(target_arch = "wasm32"))]
async fn serve_owned_produced_connection<F, Fut>(
    cx: Cx,
    stream: H1Stream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1StreamingConfig,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
) where
    F: Fn(Cx, StreamingServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Http1ProducedResponse> + Send + 'static,
{
    let _guard = guard;
    let peer_addr = stream.peer_addr();
    let external_counter = stream.external_write_byte_counter();
    let server = Http1StreamingServer::with_config_produced(
        move |request_cx, request| handler(request_cx, request),
        config,
    )
    .with_shutdown_signal(shutdown_signal)
    .with_in_flight_requests(in_flight_requests)
    .with_optional_write_byte_counter(external_counter);
    if let Err(error) = server
        .serve_produced_owned_with_peer_addr(&cx, stream, peer_addr)
        .await
    {
        cx.trace(&format!("h1_owned_produced_connection_failed: {error}"));
    }
    let _ = cx.checkpoint();
}

/// Serve a native connection with an owned live-SSE exchange.
#[cfg(not(target_arch = "wasm32"))]
async fn serve_owned_sse_connection<F, Fut, S>(
    cx: Cx,
    stream: H1Stream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1StreamingConfig,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
) where
    F: Fn(Cx, StreamingServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Http1SseResponse<S>> + Send + 'static,
    S: StreamingSseSource + Send + 'static,
{
    let _guard = guard;
    let peer_addr = stream.peer_addr();
    let external_counter = stream.external_write_byte_counter();
    let server = Http1StreamingServer::with_config_sse(
        move |request_cx, request| handler(request_cx, request),
        config,
    )
    .with_shutdown_signal(shutdown_signal)
    .with_in_flight_requests(in_flight_requests)
    .with_optional_write_byte_counter(external_counter);
    if let Err(error) = server
        .serve_sse_owned_with_peer_addr(&cx, stream, peer_addr)
        .await
    {
        cx.trace(&format!("h1_owned_sse_connection_failed: {error}"));
    }
    let _ = cx.checkpoint();
}

/// Spawn a connection whose request heads are dispatched before body EOF.
fn spawn_streaming_connection<F, Fut>(
    stream: H1Stream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1StreamingConfig,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
    runtime: &RuntimeHandle,
) -> Result<JoinHandle<()>, SpawnError>
where
    F: Fn(Cx, StreamingServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    let handle = runtime.try_spawn(async move {
        let _guard = guard;
        let peer_addr = stream.peer_addr();
        let external_counter = stream.external_write_byte_counter();
        let server = Http1StreamingServer::with_config(
            move |request_cx, request| handler(request_cx, request),
            config,
        )
        .with_shutdown_signal(shutdown_signal)
        .with_in_flight_requests(in_flight_requests)
        .with_optional_write_byte_counter(external_counter);
        let Some(connection_cx) = Cx::current() else {
            return;
        };
        let _ = server
            .serve_with_peer_addr(&connection_cx, stream, peer_addr)
            .await;
    })?;
    Ok(handle)
}

/// Spawn a supervised produced-response connection as a runtime task.
///
/// The connection task owns the manager guard, and the streaming server mints
/// each request context beneath the runtime-provided connection context.
fn spawn_produced_connection<F, Fut>(
    stream: H1Stream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1StreamingConfig,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
    runtime: &RuntimeHandle,
) -> Result<JoinHandle<()>, SpawnError>
where
    F: Fn(Cx, StreamingServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Http1ProducedResponse> + Send + 'static,
{
    let handle = runtime.try_spawn(async move {
        let _guard = guard;
        let peer_addr = stream.peer_addr();
        let external_counter = stream.external_write_byte_counter();
        let server = Http1StreamingServer::with_config_produced(
            move |request_cx, request| handler(request_cx, request),
            config,
        )
        .with_shutdown_signal(shutdown_signal)
        .with_in_flight_requests(in_flight_requests)
        .with_optional_write_byte_counter(external_counter);
        let Some(connection_cx) = Cx::current() else {
            return;
        };
        let _ = server
            .serve_produced_with_peer_addr(&connection_cx, stream, peer_addr)
            .await;
    })?;
    Ok(handle)
}

/// Spawn a supervised live-SSE connection as a runtime task.
fn spawn_sse_connection<F, Fut, S>(
    stream: H1Stream,
    guard: ConnectionGuard,
    handler: Arc<F>,
    config: Http1StreamingConfig,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
    runtime: &RuntimeHandle,
) -> Result<JoinHandle<()>, SpawnError>
where
    F: Fn(Cx, StreamingServerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Http1SseResponse<S>> + Send + 'static,
    S: StreamingSseSource + Send + 'static,
{
    let handle = runtime.try_spawn(async move {
        let _guard = guard;
        let peer_addr = stream.peer_addr();
        let external_counter = stream.external_write_byte_counter();
        let server = Http1StreamingServer::with_config_sse(
            move |request_cx, request| handler(request_cx, request),
            config,
        )
        .with_shutdown_signal(shutdown_signal)
        .with_in_flight_requests(in_flight_requests)
        .with_optional_write_byte_counter(external_counter);
        let Some(connection_cx) = Cx::current() else {
            return;
        };
        let _ = server
            .serve_sse_with_peer_addr(&connection_cx, stream, peer_addr)
            .await;
    })?;
    Ok(handle)
}

async fn run_upgrade_session<F>(shutdown: &ShutdownSignal, session_cx: Cx, session: F)
where
    F: Future<Output = ()>,
{
    let mut session = core::pin::pin!(session);
    let mut draining = core::pin::pin!(shutdown.wait_for_phase(ShutdownPhase::Draining));
    let mut force_closing = core::pin::pin!(shutdown.wait_for_phase(ShutdownPhase::ForceClosing));
    let mut drain_signalled = false;

    std::future::poll_fn(|task_cx| {
        if shutdown.phase() as u8 >= ShutdownPhase::ForceClosing as u8
            || force_closing.as_mut().poll(task_cx).is_ready()
        {
            return Poll::Ready(());
        }

        if !drain_signalled
            && (shutdown.phase() as u8 >= ShutdownPhase::Draining as u8
                || draining.as_mut().poll(task_cx).is_ready())
        {
            drain_signalled = true;
            session_cx.cancel_with(
                CancelKind::Shutdown,
                Some("HTTP/1 upgraded session draining"),
            );
        }

        session.as_mut().poll(task_cx)
    })
    .await;
}

/// A spawned connection: a root-region task ([`Http1Listener::run`]) or a
/// task owned by the region of the context given to [`Http1Listener::run_in`].
enum ConnectionTask {
    Root(JoinHandle<()>),
    Owned(crate::runtime::TaskHandle<()>),
}

impl ConnectionTask {
    fn is_finished(&self) -> bool {
        match self {
            Self::Root(handle) => handle.is_finished(),
            Self::Owned(handle) => handle.is_finished(),
        }
    }
}

#[derive(Default)]
struct ConnectionTasks {
    handles: Vec<ConnectionTask>,
    push_count: u64,
    /// Joins [`ConnectionTask::Owned`] handles.
    owner: Option<Cx>,
}

impl ConnectionTasks {
    fn new(owner: Option<Cx>) -> Self {
        Self {
            owner,
            ..Self::default()
        }
    }

    fn push(&mut self, handle: ConnectionTask) {
        self.handles.push(handle);
        self.push_count = self.push_count.wrapping_add(1);
        // Clean up finished tasks periodically to prevent unbounded memory growth
        // Check every 64 connections using an independent counter to avoid
        // pathological O(N^2) scanning if active connection count hovers near 64.
        if self.push_count.is_multiple_of(64) {
            self.handles.retain(|h| !h.is_finished());
        }
    }

    async fn join_all(&mut self) {
        for task in self.handles.drain(..) {
            match task {
                ConnectionTask::Root(handle) => {
                    let result = CatchUnwind { inner: handle }.await;
                    if let Err(payload) = result {
                        let _ = &payload;
                        error!(
                            message = %crate::cx::scope::payload_to_string(&payload),
                            "connection task panicked"
                        );
                    }
                }
                ConnectionTask::Owned(mut handle) => {
                    let owner = self
                        .owner
                        .as_ref()
                        .expect("an owned connection task has an owner context");
                    if let Err(crate::runtime::JoinError::Panicked(payload)) =
                        handle.join(owner).await
                    {
                        let _ = &payload;
                        error!(message = %payload, "connection task panicked");
                    }
                }
            }
        }
    }
}

#[pin_project::pin_project]
struct CatchUnwind<F> {
    #[pin]
    inner: F,
}

impl<F: Future> Future for CatchUnwind<F> {
    type Output = std::thread::Result<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            this.inner.as_mut().poll(cx)
        }));
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
            Err(payload) => Poll::Ready(Err(payload)),
        }
    }
}

/// Returns `true` for accept errors that are transient and should be retried.
fn is_transient_accept_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    ) || crate::net::tcp::listener::is_accept_resource_exhaustion(err)
}

fn transient_accept_backoff_delay(streak: u32) -> Duration {
    let exponent = (streak.saturating_sub(1) / 16).min(5);
    TRANSIENT_ACCEPT_BACKOFF_BASE
        .saturating_mul(1u32 << exponent)
        .min(TRANSIENT_ACCEPT_BACKOFF_CAP)
}

fn transient_accept_now() -> Time {
    default_listener_time_getter()
}

fn should_retry_after_spawn_failure(err: &SpawnError) -> bool {
    matches!(err, SpawnError::RegionAtCapacity { .. })
}

#[cfg(test)]
#[path = "listener_inline_tests.rs"]
mod tests;
