//! HTTP/2 server listener surface (br-asupersync-eprpk6).
//!
//! Increment 1: request/response mapping between the h2 frame layer
//! ([`crate::http::h2::connection::ReceivedFrame::Headers`] header blocks)
//! and the shared [`crate::http::h1::types`] `Request`/`Response` handler
//! types, so one `Fn(Request) -> impl Future<Output = Response>` handler
//! serves both the HTTP/1.1 and HTTP/2 listener stacks. H2-aware handlers can
//! instead return [`Http2Response`] to opt into explicit server push.
//!
//! The accept-loop `Http2Listener` and per-connection frame-pump driver land
//! in the next increments (full design recorded on the bead): preface +
//! SETTINGS handshake over a private framed codec, per-stream
//! handler dispatch through a response funnel, and request-aware graceful
//! drain via the D2.3 two-stage GOAWAY primitives on
//! [`crate::http::h2::connection::Connection`].

use crate::channel::mpsc;
use crate::codec::Framed;
use crate::cx::Cx;
use crate::cx::child_region::{ChildRegion, ChildRegionSpec};
use crate::http::body::admission::{BodyBudget, BodyReservation};
use crate::http::body::{Frame as BodyFrame, HeaderMap};
use crate::http::h1::HttpError;
use crate::http::h1::server::{HostPolicy, parse_request_timeout_header, validate_host_header};
use crate::http::h1::stream::{BodyKind, OutgoingBody, OutgoingBodySender};
use crate::http::h1::types::{Method, Request, Response, Version};
use crate::http::h2::connection::{
    CLIENT_PREFACE, Connection, DecodedFrame, ListenerFrameCodec, ReceivedFrame,
};
use crate::http::h2::error::{ErrorCode, H2Error};
use crate::http::h2::frame::{Frame, PingFrame};
use crate::http::h2::hpack::Header;
use crate::http::h2::settings::Settings;
use crate::http::h2::stream::StreamState;
#[cfg(not(target_arch = "wasm32"))]
use crate::http::handoff::{HandoffQueue, HandoffStream};
use crate::http::listener_cancel::ListenerCancellation;
use crate::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, ReadBuf};
use crate::net::tcp::listener::TcpListener;
use crate::net::tcp::stream::TcpStream;
#[cfg(unix)]
use crate::net::unix::{UnixListener, UnixStream};
use crate::runtime::{JoinError, JoinHandle, RuntimeHandle, SpawnError, TaskHandle};
use crate::server::connection::ConnectionManager;
use crate::server::shutdown::{
    DrainStep, GracefulDrainReport, GracefulDrainSupervisor, ShutdownPhase, ShutdownSignal,
    ShutdownStats,
};
use crate::stream::Stream;
use crate::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
#[cfg(feature = "tls")]
use crate::tls::{TlsAcceptor, TlsStream};
#[cfg(feature = "tls")]
use crate::tracing_compat::debug;
use crate::tracing_compat::error;
use crate::types::{Budget, CancelKind, CancelReason, Time};
use crate::web::WebBodyDiagnostic;
use crate::web::request_region::{
    HTTP_DEADLINE_EXHAUSTED_DIAGNOSTIC, RequestBudgetSource, ServerHopOutcome,
    ServerProducerCancellation, ServerRequestDeadline, ServerRequestRegion,
    classify_server_producer_cancellation, derive_request_budget,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

mod ownership;
use ownership::{H2RequestLimits, H2RequestOwners};
mod flow_control;
use flow_control::{H2FlowControlProgress, reset_flow_control_stream};

#[cfg(feature = "http2-streaming")]
mod streaming;
#[cfg(feature = "http2-streaming")]
pub use streaming::Http2StreamingListenerConfig;
#[cfg(feature = "http2-streaming")]
use streaming::{StreamingDispatch, StreamingRequests};

/// Tick interval for the listener's drain supervision loop and for the
/// stage-1 → stage-2 GOAWAY spacing inside the connection driver (one
/// round-trip-ish window for racing in-flight stream creation, RFC 9113
/// §6.8).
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

/// Capacity of the per-connection handler-response funnel.
const RESPONSE_FUNNEL_CAPACITY: usize = 64;

#[derive(Clone, Copy)]
struct H2TransportTimeouts {
    #[cfg(feature = "tls")]
    tls_handshake: Duration,
    preface: Duration,
    write_progress: Duration,
    write_progress_overrides: crate::http::write_progress::WriteProgressOverrides,
    flow_control: Duration,
    keepalive: Option<H2Keepalive>,
}

impl Default for H2TransportTimeouts {
    fn default() -> Self {
        Self {
            #[cfg(feature = "tls")]
            tls_handshake: Duration::from_secs(10),
            preface: Duration::from_secs(10),
            write_progress: Duration::from_secs(10),
            write_progress_overrides: crate::http::write_progress::WriteProgressOverrides::default(
            ),
            flow_control: Duration::from_secs(10),
            keepalive: None,
        }
    }
}

impl H2TransportTimeouts {
    fn write_policy(&self) -> crate::http::write_progress::WriteProgressPolicy {
        self.write_progress_overrides
            .resolve(Some(self.write_progress))
    }
}

/// Server keepalive ([`Http2Listener::keepalive`]): PING the client after
/// `interval` without a frame from it, and close the connection when no frame
/// arrives within `timeout` of that PING.
#[derive(Clone, Copy)]
struct H2Keepalive {
    interval: Duration,
    timeout: Duration,
}

/// One connection's keepalive clock: when it last read a frame, and when its
/// outstanding PING was written.
struct H2KeepaliveState {
    config: H2Keepalive,
    read_at: Time,
    ping_sent_at: Option<Time>,
    pings_sent: u64,
}

impl H2KeepaliveState {
    fn new(config: H2Keepalive, now: Time) -> Self {
        Self {
            config,
            read_at: now,
            ping_sent_at: None,
            pings_sent: 0,
        }
    }

    /// When to send the next PING, or, with one outstanding, when to give up.
    fn deadline(&self) -> Time {
        match self.ping_sent_at {
            None => self.read_at + self.config.interval,
            Some(sent_at) => sent_at + self.config.timeout,
        }
    }

    /// Any frame from the client shows it is alive, as in gRPC.
    fn frame_read(&mut self, now: Time) {
        self.read_at = now;
        self.ping_sent_at = None;
    }
}

/// The clock the connection driver arms its deadlines on.
fn h2_driver_now() -> Time {
    Cx::current()
        .and_then(|cx| cx.timer_driver())
        .map_or_else(crate::time::wall_now, |timer| timer.now())
}

/// Count socket writes beneath TLS, where flushing encrypted records can make
/// progress after the framed plaintext buffer has already emptied.
struct H2Socket<S = TcpStream> {
    stream: S,
    bytes_written: Arc<crate::sync::atomic::AtomicU64>,
}

impl<S> H2Socket<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            bytes_written: Arc::new(crate::sync::atomic::AtomicU64::new(0)),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for H2Socket<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for H2Socket<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &result
            && *written > 0
        {
            self.bytes_written
                .fetch_add(*written as u64, crate::sync::atomic::Ordering::Relaxed);
        }
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(written)) = &result
            && *written > 0
        {
            self.bytes_written
                .fetch_add(*written as u64, crate::sync::atomic::Ordering::Relaxed);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Keep the frame pump identical for cleartext and authenticated TLS listeners.
enum H2Transport {
    Plain(H2Socket),
    #[cfg(unix)]
    Unix(H2Socket<UnixStream>),
    /// A connection handed over by `HttpAutoListener`, which has done any TLS.
    #[cfg(not(target_arch = "wasm32"))]
    Handoff(H2Socket<HandoffStream>),
    #[cfg(feature = "tls")]
    Tls(Box<TlsStream<H2Socket>>),
}

impl H2Transport {
    fn bytes_written_counter(&self) -> Arc<crate::sync::atomic::AtomicU64> {
        match self {
            Self::Plain(socket) => Arc::clone(&socket.bytes_written),
            #[cfg(unix)]
            Self::Unix(socket) => Arc::clone(&socket.bytes_written),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(socket) => {
                if let Some(counter) = socket.stream.socket_bytes_written_counter() {
                    Arc::clone(counter)
                } else {
                    Arc::clone(&socket.bytes_written)
                }
            }
            #[cfg(feature = "tls")]
            Self::Tls(stream) => Arc::clone(&stream.get_ref().bytes_written),
        }
    }
}

impl AsyncRead for H2Transport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            Self::Tls(stream) => {
                match Pin::new(stream.as_mut()).poll_read(cx, buf) {
                    Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::UnexpectedEof => {
                        // Transport closed without close_notify: cleartext closes cleanly on EOF.
                        // Treat UnexpectedEof as EOF so the H2 transport terminates gracefully
                        // instead of turning it into INTERNAL_ERROR and queueing a broken-pipe GOAWAY.
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                }
            }
        }
    }
}

impl AsyncWrite for H2Transport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            #[cfg(feature = "tls")]
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(stream) => stream.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix(stream) => stream.is_write_vectored(),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream) => stream.is_write_vectored(),
            #[cfg(feature = "tls")]
            Self::Tls(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(feature = "tls")]
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// A connection the listener accepted.
enum H2Accepted {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
    #[cfg(not(target_arch = "wasm32"))]
    Handoff(HandoffStream),
}

/// The socket a listener accepts connections on.
enum H2AcceptSource {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(UnixListener),
    /// Connections `HttpAutoListener` hands over.
    #[cfg(not(target_arch = "wasm32"))]
    Handoff(Arc<HandoffQueue>),
}

/// Stands in for a Unix-domain peer in the connection manager, which keys its
/// per-IP accounting by socket address: every local peer of a Unix-domain
/// listener shares this one entry. Requests from such a peer carry no
/// `peer_addr`.
#[cfg(unix)]
const UNIX_PEER_PLACEHOLDER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

impl H2AcceptSource {
    async fn accept(&self) -> io::Result<(H2Accepted, Option<SocketAddr>)> {
        match self {
            Self::Tcp(listener) => listener
                .accept()
                .await
                .map(|(stream, addr)| (H2Accepted::Tcp(stream.without_nagle()), Some(addr))),
            #[cfg(unix)]
            Self::Unix(listener) => listener
                .accept()
                .await
                .map(|(stream, _)| (H2Accepted::Unix(stream), None)),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(queue) => queue
                .accept()
                .await
                .map(|(stream, peer)| (H2Accepted::Handoff(stream), peer)),
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(listener) => listener.local_addr(),
            #[cfg(unix)]
            Self::Unix(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a Unix-domain HTTP/2 listener has no socket address",
            )),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Handoff(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a handed-off HTTP/2 listener has no socket of its own",
            )),
        }
    }

    /// Whether the listener accepts raw TCP connections, the only ones its
    /// own TLS acceptor wraps.
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    const fn is_tcp(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }
}

/// Default maximum DATA bytes retained in one produced-response frame.
/// Default maximum DATA frame accepted from a produced HTTP/2 response.
pub const DEFAULT_H2_PRODUCED_FRAME_BYTES: usize = 16 * 1024;

/// Default per-stream request-body buffering cap (mirrors the HTTP/1.1
/// listener's `max_body_size`). HTTP/2 flow control auto-replenishes stream
/// and connection windows, so without an explicit cap a single stream could
/// buffer unbounded bytes and exhaust server memory.
const DEFAULT_H2_MAX_BODY_SIZE: usize = 16 * 1024 * 1024;

/// Base delay for the exponential accept-error backoff (h1 parity).
const TRANSIENT_ACCEPT_BACKOFF_BASE: Duration = Duration::from_millis(2);

/// Cap for the exponential accept-error backoff (h1 parity).
const TRANSIENT_ACCEPT_BACKOFF_CAP: Duration = Duration::from_millis(64);

/// Low-overhead listener counters for diagnosing HTTP/2 accept-path stalls
/// and observing graceful drains (h1 D2.4 AC6 parity).
pub struct Http2ListenerStats {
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
    tls_handshake_rejections_total: AtomicU64,
    body_budget: Arc<BodyBudget>,
    #[cfg(feature = "http2-streaming")]
    streaming_body_budget: Arc<BodyBudget>,
    time_getter: fn() -> Time,
}

/// Immutable snapshot of [`Http2ListenerStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Http2ListenerStatsSnapshot {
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
    /// Total TLS handshake failures, timeouts, and ALPN rejections.
    pub tls_handshake_rejections_total: u64,
}

impl std::fmt::Debug for Http2ListenerStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http2ListenerStats")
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
            .field(
                "tls_handshake_rejections_total",
                &self.tls_handshake_rejections_total.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Default for Http2ListenerStats {
    fn default() -> Self {
        Self::new(default_h2_listener_time_getter)
    }
}

impl Http2ListenerStats {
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
            tls_handshake_rejections_total: AtomicU64::new(0),
            body_budget: Arc::new(BodyBudget::default()),
            #[cfg(feature = "http2-streaming")]
            streaming_body_budget: Arc::new(BodyBudget::default()),
            time_getter,
        }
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

    /// Record a rejected TLS handshake (failure, timeout, or ALPN mismatch).
    pub fn record_tls_handshake_rejection(&self) {
        self.tls_handshake_rejections_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Returns the total TLS handshake failures, timeouts, and ALPN rejections.
    #[must_use]
    pub fn tls_handshake_rejections_total(&self) -> u64 {
        self.tls_handshake_rejections_total.load(Ordering::Relaxed)
    }

    /// Original buffered request-body payload bytes still charged to this
    /// listener, including requests executing in handlers or draining responses.
    ///
    /// This is admission accounting, not a measurement of allocated memory.
    /// Streaming request bodies, headers, responses, and application copies are
    /// outside this counter. It is maintained even without an aggregate limit.
    #[must_use]
    pub fn buffered_request_body_bytes(&self) -> usize {
        self.body_budget.reserved_bytes()
    }

    /// DATA appends refused by the listener-wide buffered request-body limit.
    ///
    /// Existing per-stream and per-connection body refusals are not counted.
    #[must_use]
    pub fn body_budget_refusals_total(&self) -> u64 {
        self.body_budget.refusals()
    }

    /// Live request-body capacity reserved across all streaming connections.
    ///
    /// Each admitted stream reserves its body queue, outstanding receive
    /// credit and bounded trailer allowance, including an empty request. The
    /// reservation survives request-subtree cleanup and response retirement.
    /// This is capacity admission accounting, not resident-memory measurement,
    /// and remains active when no aggregate streaming limit is configured.
    #[cfg(feature = "http2-streaming")]
    #[must_use]
    pub fn reserved_streaming_request_bytes(&self) -> usize {
        self.streaming_body_budget.reserved_bytes()
    }

    /// Streaming HEADERS admissions refused by the listener-wide body budget.
    ///
    /// Per-request body limits, per-connection reservations and request-count
    /// limits are independent and do not increment this counter.
    #[cfg(feature = "http2-streaming")]
    #[must_use]
    pub fn streaming_body_budget_refusals_total(&self) -> u64 {
        self.streaming_body_budget.refusals()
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
    pub fn snapshot(&self) -> Http2ListenerStatsSnapshot {
        Http2ListenerStatsSnapshot {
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
            tls_handshake_rejections_total: self
                .tls_handshake_rejections_total
                .load(Ordering::Relaxed),
        }
    }
}

/// Accept errors that are transient and should be retried (h1 parity).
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

/// Exponential backoff delay for a streak of transient accept errors so a
/// persistent accept failure does not busy-spin the accept loop (h1 parity).
fn transient_accept_backoff_delay(streak: u32) -> Duration {
    let exponent = (streak.saturating_sub(1) / 16).min(5);
    TRANSIENT_ACCEPT_BACKOFF_BASE
        .saturating_mul(1u32 << exponent)
        .min(TRANSIENT_ACCEPT_BACKOFF_CAP)
}

/// A connection-spawn failure that is connection-scoped (the runtime is at
/// task capacity) should drop that one connection and keep accepting, not
/// tear down the whole listener (h1 parity).
fn should_retry_after_spawn_failure(err: &SpawnError) -> bool {
    matches!(err, SpawnError::RegionAtCapacity { .. })
}

/// Connection-specific h1 headers that MUST NOT be carried into HTTP/2
/// messages (RFC 9113 §8.2.2). `te` is handled separately: it is permitted
/// with the single value `trailers`.
const CONNECTION_SPECIFIC_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// Build a handler [`Request`] from a decoded h2 request header block plus
/// its assembled body.
///
/// The caller (the connection driver) is expected to feed header blocks that
/// already passed the connection's RFC 9113 §8.3.1 pseudo-header structural
/// validation; this function extracts `:method` / `:path` / `:authority`,
/// surfaces the authority as a `host` header for h1 handler parity (unless
/// the request carried an explicit `host`), and rejects shapes it cannot
/// represent (`CONNECT` requests have no `:path` and are not supported by
/// this listener surface yet).
///
/// # Errors
///
/// Returns a protocol-level [`H2Error`] when required pseudo-headers are
/// missing, the method token is invalid, or an unknown request pseudo-header
/// appears.
// Currently exercised only by unit tests (production paths go through
// `request_from_h2_parts` with trailers); keep it compiling under the
// crate-level `deny(dead_code)` for non-test builds of downstream consumers.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn request_from_h2_headers(
    headers: Vec<Header>,
    body: Vec<u8>,
    peer_addr: Option<SocketAddr>,
) -> Result<Request, H2Error> {
    request_from_h2_parts(headers, body, Vec::new(), peer_addr)
}

fn request_from_h2_parts(
    headers: Vec<Header>,
    body: Vec<u8>,
    trailers: Vec<Header>,
    peer_addr: Option<SocketAddr>,
) -> Result<Request, H2Error> {
    let mut method = None;
    let mut path = None;
    let mut authority = None;
    let mut regular = Vec::with_capacity(headers.len());
    let mut declared_length = None;
    for header in headers {
        match header.name.as_str() {
            ":method" => method = Some(header.value),
            ":path" => path = Some(header.value),
            ":authority" => authority = Some(header.value),
            // `:scheme` has no h1 `Request` equivalent; `:protocol` is the
            // RFC 8441 extended-CONNECT marker, validated upstream.
            ":scheme" | ":protocol" => {}
            name if name.starts_with(':') => {
                return Err(H2Error::protocol(format!(
                    "unexpected request pseudo-header {name}"
                )));
            }
            _ => {
                if header.name == "content-length" {
                    let value = header.value.as_str();
                    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                        return Err(H2Error::protocol("invalid request content-length"));
                    }
                    let length = value
                        .parse::<u64>()
                        .map_err(|_| H2Error::protocol("invalid request content-length"))?;
                    if declared_length
                        .replace(length)
                        .is_some_and(|old| old != length)
                    {
                        return Err(H2Error::protocol("conflicting request content-length"));
                    }
                }
                regular.push((header.name, header.value));
            }
        }
    }
    if declared_length.is_some_and(|length| length != body.len() as u64) {
        return Err(H2Error::protocol(
            "request content-length does not match DATA bytes",
        ));
    }
    let method_text = method.ok_or_else(|| H2Error::protocol(":method pseudo-header missing"))?;
    let method = Method::from_bytes(method_text.as_bytes())
        .ok_or_else(|| H2Error::protocol("invalid :method token"))?;
    let uri = path.ok_or_else(|| {
        H2Error::protocol(":path pseudo-header missing (CONNECT is not supported by this listener)")
    })?;
    let mut request_headers = Vec::with_capacity(regular.len() + 1);
    if let Some(authority) = authority
        && !regular
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        // RFC 9113 §8.3.1: the authority carries what h1 put in Host.
        request_headers.push(("host".to_owned(), authority));
    }
    request_headers.extend(regular);
    let mut request_trailers = Vec::with_capacity(trailers.len());
    for trailer in trailers {
        if trailer.name.starts_with(':') {
            return Err(H2Error::protocol(format!(
                "unexpected request trailer pseudo-header {}",
                trailer.name
            )));
        }
        request_trailers.push((trailer.name, trailer.value));
    }
    Ok(Request {
        method,
        uri,
        version: Version::Http2,
        headers: request_headers,
        body,
        trailers: request_trailers,
        peer_addr,
    })
}

#[cfg(feature = "http2-streaming")]
struct H2StreamingRequestHead {
    head: crate::http::h1::stream::RequestHead,
    declared_length: Option<u64>,
    extended_connect: Option<(String, String, String)>,
    connect_authority: Option<String>,
}

#[cfg(feature = "http2-streaming")]
fn request_head_from_h2_headers(headers: Vec<Header>) -> Result<H2StreamingRequestHead, H2Error> {
    let mut method = None;
    let mut path = None;
    let mut authority = None;
    let mut scheme = None;
    let mut protocol = None;
    let mut regular = Vec::with_capacity(headers.len());
    let mut declared_length = None;
    for header in headers {
        match header.name.as_str() {
            ":method" => method = Some(header.value),
            ":path" => path = Some(header.value),
            ":authority" => authority = Some(header.value),
            ":scheme" => scheme = Some(header.value),
            ":protocol" => protocol = Some(header.value),
            name if name.starts_with(':') => {
                return Err(H2Error::protocol(format!(
                    "unexpected request pseudo-header {name}"
                )));
            }
            _ => {
                if header.name == "content-length" {
                    let value = header.value.as_str();
                    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                        return Err(H2Error::protocol("invalid request content-length"));
                    }
                    let length = value
                        .parse::<u64>()
                        .map_err(|_| H2Error::protocol("invalid request content-length"))?;
                    if declared_length
                        .replace(length)
                        .is_some_and(|old| old != length)
                    {
                        return Err(H2Error::protocol("conflicting request content-length"));
                    }
                }
                regular.push((header.name, header.value));
            }
        }
    }

    let method_text = method.ok_or_else(|| H2Error::protocol(":method pseudo-header missing"))?;
    let method = Method::from_bytes(method_text.as_bytes())
        .ok_or_else(|| H2Error::protocol("invalid :method token"))?;
    let connect_authority = if method == Method::Connect && protocol.is_none() {
        if path.is_some() || scheme.is_some() {
            return Err(H2Error::protocol(
                "ordinary CONNECT forbids :path and :scheme",
            ));
        }
        let target = authority
            .as_ref()
            .ok_or_else(|| H2Error::protocol("CONNECT requires :authority"))?;
        crate::http::h2::validate_connect_authority(target).map_err(H2Error::protocol)?;
        let mut host_seen = false;
        for (name, value) in &regular {
            if matches!(name.as_str(), "content-length" | "te" | "trailer")
                || CONNECTION_SPECIFIC_HEADERS.contains(&name.as_str())
            {
                return Err(H2Error::protocol(
                    "CONNECT cannot declare HTTP body framing",
                ));
            }
            if name.eq_ignore_ascii_case("host") {
                if host_seen || !value.eq_ignore_ascii_case(target) {
                    return Err(H2Error::protocol("CONNECT Host conflicts with :authority"));
                }
                host_seen = true;
            }
        }
        Some(target.clone())
    } else {
        None
    };
    let uri = match &connect_authority {
        Some(target) => target.clone(),
        None => path.ok_or_else(|| H2Error::protocol(":path pseudo-header missing"))?,
    };

    let extended_connect = match protocol {
        Some(protocol) => {
            let authority = authority
                .as_ref()
                .ok_or_else(|| H2Error::protocol("extended CONNECT requires :authority"))?;
            if regular.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("host") && !value.eq_ignore_ascii_case(authority)
            }) {
                return Err(H2Error::protocol(
                    "extended CONNECT Host conflicts with :authority",
                ));
            }
            Some((
                protocol,
                scheme.ok_or_else(|| H2Error::protocol("extended CONNECT requires :scheme"))?,
                authority.clone(),
            ))
        }
        None => None,
    };
    let mut request_headers = Vec::with_capacity(regular.len() + 1);
    if let Some(authority) = authority
        && !regular
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        // RFC 9113 §8.3.1: the authority carries what h1 put in Host.
        request_headers.push(("host".to_owned(), authority));
    }
    request_headers.extend(regular);

    Ok(H2StreamingRequestHead {
        head: crate::http::h1::stream::RequestHead {
            method,
            uri,
            version: Version::Http2,
            headers: request_headers,
        },
        declared_length,
        extended_connect,
        connect_authority,
    })
}

fn should_strip_h2_response_header(lowered: &str, value: &str) -> bool {
    CONNECTION_SPECIFIC_HEADERS.contains(&lowered)
        || (lowered == "te" && !value.eq_ignore_ascii_case("trailers"))
}

fn is_h2_response_header_name_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'a'..=b'z'
            | b'A'..=b'Z'
    )
}

fn validate_h2_response_header_name(name: &str) -> Result<(), H2Error> {
    if name.is_empty() || name.starts_with(':') {
        return Err(H2Error::connection(
            ErrorCode::InternalError,
            "invalid h2 response header name",
        ));
    }
    if !name.bytes().all(is_h2_response_header_name_byte) {
        return Err(H2Error::connection(
            ErrorCode::InternalError,
            "invalid h2 response header name",
        ));
    }
    Ok(())
}

fn validate_h2_response_header_value(value: &str) -> Result<(), H2Error> {
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(H2Error::connection(
            ErrorCode::InternalError,
            "invalid h2 response header value",
        ));
    }
    Ok(())
}

fn parse_h2_content_length(value: &str) -> Result<usize, H2Error> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(H2Error::connection(
            ErrorCode::InternalError,
            "invalid h2 response content-length",
        ));
    }
    value.parse::<usize>().map_err(|_| {
        H2Error::connection(
            ErrorCode::InternalError,
            "invalid h2 response content-length",
        )
    })
}

fn validate_h2_response_for_queue(
    response: &Response,
    enforce_content_length: bool,
) -> Result<(), H2Error> {
    let mut content_length = None;
    for (name, value) in &response.headers {
        let lowered = name.to_ascii_lowercase();
        if should_strip_h2_response_header(lowered.as_str(), value) {
            continue;
        }
        validate_h2_response_header_name(name)?;
        validate_h2_response_header_value(value)?;
        if lowered == "content-length" {
            let declared = parse_h2_content_length(value)?;
            if content_length.replace(declared).is_some() {
                return Err(H2Error::connection(
                    ErrorCode::InternalError,
                    "duplicate h2 response content-length",
                ));
            }
        }
    }
    for (name, value) in &response.trailers {
        let lowered = name.to_ascii_lowercase();
        if should_strip_h2_response_header(lowered.as_str(), value) {
            continue;
        }
        validate_h2_response_header_name(name)?;
        validate_h2_response_header_value(value)?;
    }
    if enforce_content_length
        && let Some(declared) = content_length
        && declared != response.body.len()
    {
        return Err(H2Error::connection(
            ErrorCode::InternalError,
            "h2 response content-length does not match body length",
        ));
    }
    Ok(())
}

fn validate_h2_produced_head_for_queue(response: &Response) -> Result<(), H2Error> {
    validate_h2_response_for_queue(response, false)?;
    if !response.body.is_empty() || !response.trailers.is_empty() {
        return Err(H2Error::connection(
            ErrorCode::InternalError,
            "produced h2 response head must not carry buffered body or trailers",
        ));
    }
    Ok(())
}

fn validate_h2_produced_response_for_queue(response: &Response) -> Result<(), H2Error> {
    validate_h2_produced_head_for_queue(response)?;
    if matches!(response.status, 100..=199 | 204 | 205 | 304) {
        return Err(H2Error::connection(
            ErrorCode::InternalError,
            "produced h2 response requires a body-allowed status",
        ));
    }
    if response.headers.iter().any(|(name, _)| {
        name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
    }) {
        return Err(H2Error::connection(
            ErrorCode::InternalError,
            "produced h2 response owns message framing",
        ));
    }
    Ok(())
}

fn validate_h2_produced_connect_response(response: &Response) -> Result<(), H2Error> {
    validate_h2_produced_head_for_queue(response)?;
    if !(200..300).contains(&response.status)
        || response.headers.iter().any(|(name, _)| {
            let lowered = name.to_ascii_lowercase();
            matches!(lowered.as_str(), "content-length" | "te" | "trailer")
                || CONNECTION_SPECIFIC_HEADERS.contains(&lowered.as_str())
        })
    {
        return Err(H2Error::connection(
            ErrorCode::InternalError,
            "accepted CONNECT requires a 2xx head without HTTP body framing",
        ));
    }
    Ok(())
}

fn invalid_h2_response_fallback() -> Http2Response {
    Http2Response::new(Response::new(500, "Internal Server Error", Vec::new()))
}

/// Map a handler [`Response`] to an h2 response header block.
///
/// Emits `:status` first (RFC 9113 §8.3.2), lowercases field names (h2
/// field names are lowercase on the wire), validates handler-supplied fields,
/// and strips connection-specific h1 headers that MUST NOT appear in h2
/// messages (RFC 9113 §8.2.2), including any `te` value other than
/// `trailers`.
pub(crate) fn h2_headers_from_response(response: &Response) -> Result<Vec<Header>, H2Error> {
    validate_h2_response_for_queue(response, false)?;
    let mut out = Vec::with_capacity(response.headers.len() + 1);
    out.push(Header::new(":status", response.status.to_string()));
    for (name, value) in &response.headers {
        let lowered = name.to_ascii_lowercase();
        if should_strip_h2_response_header(lowered.as_str(), value) {
            continue;
        }
        out.push(Header::new(lowered, value.clone()));
    }
    Ok(out)
}

fn h2_trailers_from_response(response: &Response) -> Result<Vec<Header>, H2Error> {
    let mut out = Vec::with_capacity(response.trailers.len());
    for (name, value) in &response.trailers {
        let lowered = name.to_ascii_lowercase();
        if should_strip_h2_response_header(lowered.as_str(), value) {
            continue;
        }
        validate_h2_response_header_name(name)?;
        validate_h2_response_header_value(value)?;
        out.push(Header::new(lowered, value.clone()));
    }
    Ok(out)
}

/// H2-only response wrapper that can carry explicit server-push promises.
///
/// Plain [`Response`] handlers still work through [`IntoHttp2Response`]. A
/// handler that wants HTTP/2 server push returns this wrapper and appends
/// [`Http2ServerPush`] entries in deterministic order.
#[derive(Debug, Clone)]
pub struct Http2Response {
    /// Main response for the associated request stream.
    pub response: Response,
    /// Ordered server-push entries to promise before the main response.
    pub pushes: Vec<Http2ServerPush>,
}

impl Http2Response {
    /// Create a response wrapper with no pushes.
    #[must_use]
    pub fn new(response: Response) -> Self {
        Self {
            response,
            pushes: Vec::new(),
        }
    }

    /// Add one server-push entry.
    #[must_use]
    pub fn with_push(mut self, push: Http2ServerPush) -> Self {
        self.pushes.push(push);
        self
    }

    /// Add multiple server-push entries in caller-provided order.
    #[must_use]
    pub fn with_pushes(mut self, pushes: impl IntoIterator<Item = Http2ServerPush>) -> Self {
        self.pushes.extend(pushes);
        self
    }
}

impl From<Response> for Http2Response {
    fn from(response: Response) -> Self {
        Self::new(response)
    }
}

/// Conversion trait accepted by the HTTP/2 listener handler.
pub trait IntoHttp2Response {
    /// Convert into the H2 response envelope consumed by the listener.
    fn into_h2_response(self) -> Http2Response;
}

impl IntoHttp2Response for Response {
    fn into_h2_response(self) -> Http2Response {
        self.into()
    }
}

impl IntoHttp2Response for Http2Response {
    fn into_h2_response(self) -> Http2Response {
        self
    }
}

/// The response of an upgrade-aware HTTP/1 handler (such as
/// `Router::into_http1_handler`), so one handler can serve both protocols
/// (`HttpAutoListener`). An HTTP/2 stream cannot switch protocols: a response
/// that carries an upgrade action is answered `500` instead.
impl IntoHttp2Response for crate::http::h1::server::Http1Response {
    fn into_h2_response(self) -> Http2Response {
        self.into_plain().map_or_else(
            || {
                Response::new(
                    500,
                    "Internal Server Error",
                    b"a protocol upgrade is not available over HTTP/2".to_vec(),
                )
                .into()
            },
            Into::into,
        )
    }
}

type Http2ProducerFuture =
    Pin<Box<dyn Future<Output = Result<Http2BodySender, HttpError>> + Send + 'static>>;
type Http2ProducerFactory =
    Box<dyn FnOnce(Cx, Http2BodySender) -> Http2ProducerFuture + Send + 'static>;

/// Sender handed to a supervised HTTP/2 response-body producer.
///
/// The underlying channel has a fixed frame capacity. This wrapper additionally
/// rejects any DATA frame larger than `max_frame_bytes`, so transport-owned
/// retained DATA in the producer channel is bounded by
/// `frame_capacity * max_frame_bytes`. One additional frame may be retained by
/// the H2 connection after it leaves the channel, plus codec write buffering.
/// Memory held by the application before it calls [`Self::send_bytes`] is
/// outside that transport envelope.
#[derive(Debug)]
pub struct Http2BodySender {
    inner: OutgoingBodySender,
    max_frame_bytes: NonZeroUsize,
    terminal: Http2ProducerTerminal,
    // Only a validated ordinary CONNECT admission installs this lifetime
    // output limit. Its DATA has no HTTP Content-Length or response trailers.
    connect_limit: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Http2ProducerTerminal {
    Open,
    Finished,
    Trailers,
}

impl Http2BodySender {
    pub(crate) fn send_initial_headers(&mut self, headers: HeaderMap) -> Result<(), HttpError> {
        self.inner.send_initial_headers(headers)
    }

    pub(crate) fn initial_headers_pending(&self) -> bool {
        self.inner.initial_headers_pending()
    }

    /// Maximum DATA bytes accepted by one send operation.
    #[must_use]
    pub fn max_frame_bytes(&self) -> NonZeroUsize {
        self.max_frame_bytes
    }

    /// Total DATA bytes committed into the bounded body channel.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.inner.total_bytes()
    }

    /// Whether the producer has explicitly finished with EOF or trailers.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.inner.is_finished()
    }

    fn check_data_size(&self, length: usize) -> Result<(), HttpError> {
        let length = u64::try_from(length).unwrap_or(u64::MAX);
        if length > self.max_frame_bytes.get() as u64 {
            return Err(HttpError::BodyTooLargeDetailed {
                actual: length,
                limit: self.max_frame_bytes.get() as u64,
            });
        }
        if let Some(limit) = self.connect_limit {
            let total = self.inner.total_bytes().checked_add(length);
            if total.is_none_or(|total| total > limit) {
                return Err(HttpError::BodyTooLargeDetailed {
                    actual: total.unwrap_or(u64::MAX),
                    limit,
                });
            }
        }
        Ok(())
    }

    /// Commit one bounded DATA frame.
    pub async fn send_bytes(
        &mut self,
        cx: &Cx,
        data: crate::bytes::Bytes,
    ) -> Result<(), HttpError> {
        self.check_data_size(data.len())?;
        self.inner.send_bytes(cx, data).await
    }

    /// Copy and commit one bounded DATA frame.
    pub async fn send_chunk(&mut self, cx: &Cx, data: &[u8]) -> Result<(), HttpError> {
        self.check_data_size(data.len())?;
        self.inner.send_chunk(cx, data).await
    }

    /// Finish the response with a trailing HEADERS block.
    pub async fn send_trailers(&mut self, cx: &Cx, trailers: HeaderMap) -> Result<(), HttpError> {
        if self.connect_limit.is_some() {
            return Err(HttpError::TrailersNotAllowed);
        }
        self.inner.send_trailers(cx, trailers).await?;
        self.terminal = Http2ProducerTerminal::Trailers;
        Ok(())
    }

    /// Finish the response without trailers.
    ///
    /// For a successful, explicitly enabled CONNECT, the listener
    /// may publish this output half-close while the request still drains its
    /// input. Its request region and in-flight credit remain owned until the
    /// producer and all descendants retire. Ordinary responses retain their
    /// existing producer-completion barrier before terminal END_STREAM.
    pub fn finish(&mut self, cx: &Cx) -> Result<(), HttpError> {
        if self.terminal == Http2ProducerTerminal::Trailers {
            return Ok(());
        }
        self.inner.finish(cx)?;
        self.terminal = Http2ProducerTerminal::Finished;
        Ok(())
    }
}

/// Source-compatible response accepted by [`Http2Listener::run_produced`].
///
/// Buffered responses retain the existing [`Http2Response`] path. Streaming
/// responses defer channel creation and producer startup until the listener has
/// validated the response head and minted a request-derived capability context.
pub struct Http2ProducedResponse {
    kind: Http2ProducedResponseKind,
}

enum Http2ProducedResponseKind {
    Buffered(Http2Response),
    Streaming {
        response: Response,
        frame_capacity: NonZeroUsize,
        max_frame_bytes: NonZeroUsize,
        deferred_initial_headers: bool,
        producer: Http2ProducerFactory,
    },
}

impl std::fmt::Debug for Http2ProducedResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.kind {
            Http2ProducedResponseKind::Buffered(response) => f
                .debug_tuple("Http2ProducedResponse::Buffered")
                .field(response)
                .finish(),
            Http2ProducedResponseKind::Streaming {
                response,
                frame_capacity,
                max_frame_bytes,
                ..
            } => f
                .debug_struct("Http2ProducedResponse::Streaming")
                .field("response", response)
                .field("frame_capacity", frame_capacity)
                .field("max_frame_bytes", max_frame_bytes)
                .finish_non_exhaustive(),
        }
    }
}

impl Http2ProducedResponse {
    /// Preserve an ordinary buffered H2 response in the produced-listener lane.
    #[must_use]
    pub fn buffered(response: impl IntoHttp2Response) -> Self {
        Self {
            kind: Http2ProducedResponseKind::Buffered(response.into_h2_response()),
        }
    }

    /// Create a bounded, deferred HTTP/2 response producer.
    #[must_use]
    pub fn streaming<P, Fut>(
        response: Response,
        frame_capacity: NonZeroUsize,
        max_frame_bytes: NonZeroUsize,
        producer: P,
    ) -> Self
    where
        P: FnOnce(Cx, Http2BodySender) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Http2BodySender, HttpError>> + Send + 'static,
    {
        Self {
            kind: Http2ProducedResponseKind::Streaming {
                response,
                frame_capacity,
                max_frame_bytes,
                deferred_initial_headers: false,
                producer: Box::new(move |cx, sender| Box::pin(producer(cx, sender))),
            },
        }
    }

    pub(crate) fn defer_initial_headers(mut self) -> Self {
        if let Http2ProducedResponseKind::Streaming {
            deferred_initial_headers,
            ..
        } = &mut self.kind
        {
            *deferred_initial_headers = true;
        }
        self
    }

    fn into_driver_response(self) -> H2DispatchResponse {
        match self.kind {
            Http2ProducedResponseKind::Buffered(response) => H2DispatchResponse::Buffered(response),
            Http2ProducedResponseKind::Streaming {
                response,
                frame_capacity,
                max_frame_bytes,
                deferred_initial_headers,
                producer,
            } => H2DispatchResponse::Produced(Http2ProducedPlan {
                response,
                frame_capacity,
                max_frame_bytes,
                deferred_initial_headers,
                producer,
            }),
        }
    }
}

struct Http2ProducedPlan {
    response: Response,
    frame_capacity: NonZeroUsize,
    max_frame_bytes: NonZeroUsize,
    deferred_initial_headers: bool,
    producer: Http2ProducerFactory,
}

impl Http2ProducedPlan {
    fn into_parts(
        self,
        cx: &Cx,
    ) -> (
        Response,
        OutgoingBody,
        Http2BodySender,
        Http2ProducerFactory,
    ) {
        let (mut inner, mut body) =
            OutgoingBody::channel_with_capacity(cx, BodyKind::Chunked, self.frame_capacity.get());
        if self.deferred_initial_headers {
            body.defer_initial_headers(&mut inner);
        }
        let sender = Http2BodySender {
            inner,
            max_frame_bytes: self.max_frame_bytes,
            terminal: Http2ProducerTerminal::Open,
            connect_limit: None,
        };
        (self.response, body, sender, self.producer)
    }
}

enum H2DispatchResponse {
    Buffered(Http2Response),
    Produced(Http2ProducedPlan),
}

/// One server-push promise plus the response to send on the promised stream.
#[derive(Debug, Clone)]
pub struct Http2ServerPush {
    /// Request header block carried by PUSH_PROMISE.
    pub request_headers: Vec<Header>,
    /// Response to send on the promised stream.
    pub response: Response,
}

impl Http2ServerPush {
    /// Create a server-push entry with a caller-supplied promised request block.
    #[must_use]
    pub fn new(request_headers: Vec<Header>, response: Response) -> Self {
        Self {
            request_headers,
            response,
        }
    }

    /// Create a GET push promise for an HTTPS resource.
    #[must_use]
    pub fn get(path: impl Into<String>, authority: impl Into<String>, response: Response) -> Self {
        Self::get_with_scheme("https", path, authority, response)
    }

    /// Create a GET push promise with an explicit scheme.
    #[must_use]
    pub fn get_with_scheme(
        scheme: impl Into<String>,
        path: impl Into<String>,
        authority: impl Into<String>,
        response: Response,
    ) -> Self {
        Self {
            request_headers: vec![
                Header::new(":method", "GET"),
                Header::new(":scheme", scheme),
                Header::new(":path", path),
                Header::new(":authority", authority),
            ],
            response,
        }
    }

    /// Append a regular request header to the promised request block.
    #[must_use]
    pub fn with_request_header(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.request_headers.push(Header::new(name, value));
        self
    }
}

/// Outcome for each requested server push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http2PushOutcome {
    /// PUSH_PROMISE was queued and a promised stream was reserved.
    Promised {
        /// Associated client-initiated request stream.
        associated_stream_id: u32,
        /// Reserved promised stream id.
        promised_stream_id: u32,
    },
    /// Push was not queued; the main response can still proceed.
    NotPushed {
        /// Associated client-initiated request stream.
        associated_stream_id: u32,
        /// Reason the push was not emitted.
        reason: Http2PushRejection,
    },
}

/// Typed reason a server push could not be queued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http2PushRejection {
    /// Peer advertised `SETTINGS_ENABLE_PUSH = 0`.
    PeerDisabled,
    /// Associated request stream was cancelled or closed before push could start.
    ParentCancelled,
    /// GOAWAY or drain state prevents opening new promised streams.
    ConnectionClosing,
    /// Any other H2 rejection, captured without requiring `H2Error: Clone`.
    Rejected {
        /// H2 error code.
        code: ErrorCode,
        /// Optional stream id attached by the connection layer.
        stream_id: Option<u32>,
        /// Human-readable reason from the connection layer.
        message: String,
    },
}

fn classify_push_rejection(err: &H2Error) -> Http2PushRejection {
    if err.code == ErrorCode::RefusedStream && err.message == "peer disabled server push" {
        Http2PushRejection::PeerDisabled
    } else if err.code == ErrorCode::StreamClosed && err.message.contains("PUSH_PROMISE on") {
        Http2PushRejection::ParentCancelled
    } else if err.message.contains("GOAWAY") {
        Http2PushRejection::ConnectionClosing
    } else {
        Http2PushRejection::Rejected {
            code: err.code,
            stream_id: err.stream_id,
            message: err.message.clone(),
        }
    }
}

/// Keep assembly storage and its reservation together on every refusal path.
/// Field order drops the `Vec` before making its admission credit reusable.
struct BufferedRequestBody {
    data: Vec<u8>,
    charge: Option<BodyReservation>,
}

impl BufferedRequestBody {
    fn new(budget: Arc<BodyBudget>) -> Self {
        Self {
            data: Vec::new(),
            charge: Some(BodyReservation::new(budget)),
        }
    }

    fn len(&self) -> usize {
        self.data.len()
    }

    fn try_extend_from_slice(&mut self, data: &[u8]) -> bool {
        if let Some(charge) = &mut self.charge
            && charge.try_grow(data.len()).is_err()
        {
            return false;
        }
        self.data.extend_from_slice(data);
        true
    }
}

// Existing dispatch unit fixtures construct complete bodies directly, without
// a listener or network admission. Production assembly always uses new().
#[cfg(test)]
impl From<Vec<u8>> for BufferedRequestBody {
    fn from(data: Vec<u8>) -> Self {
        Self { data, charge: None }
    }
}

/// RAII in-flight request counter guard (mirrors the HTTP/1.1 server's
/// guard): acquired at buffered dispatch or live-body HEADERS admission,
/// released after request ownership and queued response frames have retired.
struct InFlightRequestGuard {
    counter: Option<Arc<AtomicUsize>>,
    request_body: Option<BodyReservation>,
}

impl InFlightRequestGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < limit).then(|| active + 1)
            })
            .ok()
            .map(|_| Self {
                counter: Some(Arc::clone(counter)),
                request_body: None,
            })
    }

    #[cfg(any(test, feature = "http2-streaming"))]
    fn acquire(counter: Option<&Arc<AtomicUsize>>) -> Self {
        if let Some(counter) = counter {
            counter.fetch_add(1, Ordering::AcqRel);
        }
        Self {
            counter: counter.cloned(),
            request_body: None,
        }
    }
}

impl Drop for InFlightRequestGuard {
    fn drop(&mut self) {
        // A zero in-flight count also observes released request-body credit.
        drop(self.request_body.take());
        if let Some(counter) = &self.counter {
            counter.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Race `fut` against the shutdown signal reaching `ForceClosing`
/// (HTTP/1.1 server parity): `None` means force-close fired and the future
/// was dropped without completing.
async fn race_force_close<F: Future>(signal: &ShutdownSignal, fut: F) -> Option<F::Output> {
    let mut fut = std::pin::pin!(fut);
    let mut force_close_fut = std::pin::pin!(signal.wait_for_phase(ShutdownPhase::ForceClosing));
    std::future::poll_fn(|cx| {
        if signal.phase() as u8 >= ShutdownPhase::ForceClosing as u8 {
            return Poll::Ready(None);
        }
        if force_close_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        fut.as_mut().poll(cx).map(Some)
    })
    .await
}

#[derive(Clone, Copy)]
struct OwnedH2HopConfig {
    budget: Budget,
    started_at: Time,
    source: RequestBudgetSource,
    drain_grace: Duration,
    idle_timeout: Option<Duration>,
}

struct OwnedH2HopCompletion<T = H2DispatchResponse> {
    /// The actual protocol return is distinct from task-level cancellation.
    hop: ServerHopOutcome<T>,
    task_outcome: Option<Result<(), JoinError>>,
    idle_expired: bool,
}

struct OwnedH2Request {
    region: Option<ChildRegion>,
    body: Option<TaskHandle<()>>,
}

struct H2ParentCancellation<'a> {
    cx: &'a Cx,
    registration: Option<crate::cx::CancelWakerToken>,
}

impl H2ParentCancellation<'_> {
    fn clear(&mut self) {
        if let Some(registration) = self.registration.take() {
            self.cx.clear_cancel_waker(registration);
        }
    }
}

impl Drop for H2ParentCancellation<'_> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Preserve the producer's own cancellation channel (body rejection, peer
/// reset, or response abandonment), while also forwarding owner cancellation.
/// Replacing that channel with only the coordinator would strand a producer
/// parked in an operation that does not itself inspect its request context.
async fn forward_h2_producer_cancellation<F: Future>(
    owner: &Cx,
    producer: &Cx,
    future: F,
) -> F::Output {
    let mut registration = H2ParentCancellation {
        cx: owner,
        registration: None,
    };
    let mut forwarded = false;
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|cx| {
        if !forwarded {
            registration.registration =
                Some(owner.refresh_cancel_waker(registration.registration, cx.waker()));
            if owner.is_cancel_requested() {
                producer.cancel_with(
                    CancelKind::ParentCancelled,
                    Some("HTTP/2 request coordinator cancelled its producer"),
                );
                forwarded = true;
                registration.clear();
            }
        }
        future.as_mut().poll(cx)
    })
    .await
}

impl Drop for OwnedH2Request {
    fn drop(&mut self) {
        // Abandonment requests cancellation; it cannot certify quiescence.
        // Normal dispatch always joins and closes before releasing its guard.
        if let Some(body) = &self.body {
            body.abort();
        }
    }
}

fn h2_request_cancel_reason(cx: &Cx, kind: CancelKind) -> CancelReason {
    let mut reason = CancelReason::with_origin(kind, cx.region_id(), cx.now());
    reason.origin_task = Some(cx.task_id());
    reason
}

impl OwnedH2Request {
    async fn join(
        &mut self,
        cx: &Cx,
        signal: &ShutdownSignal,
        mut idle: Option<(Time, ServerRequestDeadline)>,
        handler_finished_at: Option<&parking_lot::Mutex<Option<Time>>>,
    ) -> (Result<(), JoinError>, bool) {
        let mut force = std::pin::pin!(signal.wait_for_phase(ShutdownPhase::ForceClosing));
        let mut cancellation_sent = false;
        let mut idle_expired = false;
        let mut parent = H2ParentCancellation {
            cx,
            registration: None,
        };
        let result = std::future::poll_fn(|poll_cx| {
            if !cancellation_sent {
                parent.registration =
                    Some(cx.refresh_cancel_waker(parent.registration, poll_cx.waker()));
                let forced = signal.phase() as u8 >= ShutdownPhase::ForceClosing as u8
                    || force.as_mut().poll(poll_cx).is_ready();
                let cancelled = cx.is_cancel_requested();
                if forced || cancelled {
                    let reason = if forced {
                        h2_request_cancel_reason(cx, CancelKind::Shutdown)
                    } else {
                        cx.cancel_reason().unwrap_or_else(|| {
                            h2_request_cancel_reason(cx, CancelKind::ParentCancelled)
                        })
                    };
                    self.cancel(cx, reason);
                    cancellation_sent = true;
                    idle = None;
                    parent.clear();
                }
            }
            // Produced responses keep this task alive after the handler has
            // returned. Only a handler that met its deadline retires that
            // timer; a delayed coordinator cannot forgive an overdue return.
            if idle.as_ref().is_some_and(|(deadline, _)| {
                handler_finished_at
                    .and_then(|finished| *finished.lock())
                    .is_some_and(|finished| finished <= *deadline)
            }) {
                idle = None;
            }
            // Match timeout_at's strict-overdue rule before observing ready
            // work. A body can finish while its coordinator is not scheduled;
            // that delayed join does not extend the admitted idle deadline.
            // At exact equality, the completed body still wins below.
            if !cancellation_sent
                && idle
                    .as_ref()
                    .is_some_and(|(deadline, _)| cx.now() > *deadline)
            {
                idle_expired = true;
                cancellation_sent = true;
                idle = None;
                parent.clear();
                self.cancel(cx, h2_request_cancel_reason(cx, CancelKind::Timeout));
            }
            // No join(cx) cancellation shortcut: retain the actual body until
            // it has finished protocol cleanup and terminal publication.
            let joined = self.body.as_mut().expect("owned body").poll_join(poll_cx);
            if joined.is_ready() {
                return joined;
            }
            if !cancellation_sent
                && idle
                    .as_mut()
                    .is_some_and(|(_, wait)| Pin::new(wait).poll(poll_cx).is_ready())
            {
                idle_expired = true;
                cancellation_sent = true;
                idle = None;
                parent.clear();
                self.cancel(cx, h2_request_cancel_reason(cx, CancelKind::Timeout));
            }
            Poll::Pending
        })
        .await;
        self.body = None;
        (result, idle_expired)
    }

    fn cancel(&self, cx: &Cx, reason: CancelReason) {
        if let Err(error) = self.region.as_ref().expect("owned region").cancel(reason) {
            cx.trace(&format!("h2_owned_request_cancel_failed: {error}"));
        }
    }
}

async fn execute_owned_h2_body<F, Fut, T>(
    body_cx: Cx,
    config: OwnedH2HopConfig,
    signal: ShutdownSignal,
    factory: F,
) -> ServerHopOutcome<T>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let region = ServerRequestRegion::from_body_cx("h2", body_cx.clone(), config.started_at);
    // A shutdown may win after the spawn post but before its first poll. Do
    // not invoke user code in that interval; the owner still joins and closes.
    if signal.phase() as u8 >= ShutdownPhase::ForceClosing as u8 {
        region.finish("cancelled");
        return ServerHopOutcome::Cancelled;
    }
    // The erased type ends the compiler's search for `Send` here, as in HTTP/1.1.
    let mut execution: Pin<
        Box<dyn Future<Output = std::thread::Result<ServerHopOutcome<T>>> + Send>,
    > = Box::pin(CatchUnwind {
        inner: region.run_with_protocol_drain(
            config.source,
            Some(body_cx),
            config.drain_grace,
            async move { factory().await },
        ),
    });
    let returned = execution.as_mut().await;
    let retired = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(execution)));
    match (returned, retired) {
        (Err(payload), retirement) => {
            if let Err(secondary) = retirement {
                std::mem::forget(secondary);
            }
            ServerHopOutcome::Panicked(crate::cx::scope::payload_to_string(&payload))
        }
        (Ok(_), Err(payload)) => {
            ServerHopOutcome::Panicked(crate::cx::scope::payload_to_string(&payload))
        }
        (Ok(outcome), Ok(())) => outcome,
    }
}

#[cfg(feature = "http2-streaming")]
async fn run_owned_h2_hop_with_cx<F, Fut, T>(
    cx: &Cx,
    signal: &ShutdownSignal,
    config: OwnedH2HopConfig,
    retained_guard: Arc<InFlightRequestGuard>,
    factory: F,
) -> Result<OwnedH2HopCompletion<T>, String>
where
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    run_owned_h2_hop_observing_handler(cx, signal, config, None, Some(retained_guard), move || {
        // This factory runs inside the actual admitted child task.
        factory(Cx::current().expect("owned HTTP/2 request task context"))
    })
    .await
}

#[cfg(test)]
async fn run_owned_h2_hop<F, Fut, T>(
    cx: &Cx,
    signal: &ShutdownSignal,
    config: OwnedH2HopConfig,
    factory: F,
) -> Result<OwnedH2HopCompletion<T>, String>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    run_owned_h2_hop_observing_handler(cx, signal, config, None, None, factory).await
}

async fn run_owned_h2_hop_observing_handler<F, Fut, T>(
    cx: &Cx,
    signal: &ShutdownSignal,
    config: OwnedH2HopConfig,
    handler_finished_at: Option<Arc<parking_lot::Mutex<Option<Time>>>>,
    retained_request_guard: Option<Arc<InFlightRequestGuard>>,
    factory: F,
) -> Result<OwnedH2HopCompletion<T>, String>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let timer = cx
        .timer_driver()
        .ok_or("H2 owned request requires a timer driver")?;
    // Opening has no Drop close backstop. Always obtain actual ownership even
    // when shutdown arrives while the admission command is pending.
    let region = cx
        .open_child_region(ChildRegionSpec::inherit().with_budget(config.budget))
        .await
        .map_err(|error| error.to_string())?;
    let mut owner = OwnedH2Request {
        region: Some(region),
        body: None,
    };
    if let Some(guard) = retained_request_guard {
        // A coordinator can be abandoned while its child is still cleaning
        // up. Enroll the charge before user work, so the region's acknowledged
        // LIFO finalizer retains it through descendants and user finalizers.
        if let Err(error) = owner
            .region
            .as_ref()
            .expect("owned region")
            .retain_until_finalized(guard)
            .await
        {
            owner
                .region
                .take()
                .expect("owned region")
                .close()
                .await
                .map_err(|close_error| close_error.to_string())?;
            return Err(error.to_string());
        }
    }
    let idle_expired = config
        .idle_timeout
        .is_some_and(|timeout| timer.now() > config.started_at + timeout);
    if signal.phase() as u8 >= ShutdownPhase::ForceClosing as u8
        || cx.is_cancel_requested()
        || idle_expired
    {
        let kind = if idle_expired {
            CancelKind::Timeout
        } else {
            CancelKind::Shutdown
        };
        owner.cancel(cx, h2_request_cancel_reason(cx, kind));
        owner
            .region
            .take()
            .expect("owned region")
            .close()
            .await
            .map_err(|error| error.to_string())?;
        return Ok(OwnedH2HopCompletion {
            hop: ServerHopOutcome::Cancelled,
            task_outcome: None,
            idle_expired,
        });
    }
    let publication = Arc::new(parking_lot::Mutex::new(None));
    let body_publication = Arc::clone(&publication);
    let body_signal = signal.clone();
    let region = owner.region.as_ref().expect("owned region");
    let scope = region.cx().scope();
    let spawned = region
        .cx()
        .spawn_in_cancellation_dominant(&scope, move |body_cx| async move {
            let outcome = execute_owned_h2_body(body_cx, config, body_signal, factory).await;
            *body_publication.lock() = Some(outcome);
        });
    match spawned {
        Ok(body) => owner.body = Some(body),
        Err(error) => {
            owner
                .region
                .take()
                .expect("owned region")
                .close()
                .await
                .map_err(|close_error| close_error.to_string())?;
            return Err(error.to_string());
        }
    }
    let idle = config.idle_timeout.map(|timeout| {
        let deadline = config.started_at + timeout;
        (deadline, ServerRequestDeadline::new(timer, deadline))
    });
    let (task_outcome, idle_expired) = owner
        .join(cx, signal, idle, handler_finished_at.as_deref())
        .await;
    let closed = owner
        .region
        .take()
        .expect("owned region")
        .close_with_outcome()
        .await
        .map_err(|error| error.to_string())?;
    let returned = publication.lock().take();
    // Only the produced-owned adapter records a produced-plan return here.
    // Preserve established buffered semantics while requiring this new lane
    // to distinguish actual quiescence from successful request cleanup.
    let close_failure = if handler_finished_at
        .as_ref()
        .is_some_and(|finished| finished.lock().is_some())
    {
        use crate::types::Outcome;
        match (
            closed.descendant_panic,
            closed.cleanup_outcome,
            closed.outcome,
        ) {
            (Some(panic), _, _)
            | (_, Some(Outcome::Panicked(panic)), _)
            | (_, _, Outcome::Panicked(panic)) => Some(panic.to_string()),
            (_, Some(cleanup), _) if !matches!(cleanup, Outcome::Ok(())) => Some(format!(
                "HTTP/2 produced request cleanup failed: {cleanup:?}"
            )),
            (_, _, Outcome::Err(error)) => Some(format!(
                "HTTP/2 produced request descendant failed: {error:?}"
            )),
            // Closing deliberately cancels remaining descendants. That
            // aggregate cancellation alone is not a failed finalizer.
            _ => None,
        }
    } else {
        None
    };
    let hop = match (close_failure, &task_outcome, returned) {
        (Some(failure), _, _) => ServerHopOutcome::Panicked(failure),
        (_, Err(JoinError::Panicked(payload)), _) => {
            ServerHopOutcome::Panicked(payload.to_string())
        }
        (_, _, Some(outcome)) => outcome,
        (_, Err(JoinError::Cancelled(_)), None) => ServerHopOutcome::Cancelled,
        (_, _, None) => {
            ServerHopOutcome::Panicked("H2 body omitted terminal publication".to_owned())
        }
    };
    Ok(OwnedH2HopCompletion {
        hop,
        task_outcome: Some(task_outcome),
        idle_expired,
    })
}

/// A handler outcome travelling back to the connection driver.
enum FunnelItem {
    /// A live request's actual child region has closed before publication.
    #[cfg(feature = "http2-streaming")]
    StreamingDone {
        stream_id: u32,
        response: Option<Http2Response>,
        guard: Arc<InFlightRequestGuard>,
        suppress_response_body: bool,
    },
    /// A completed response. The guard is retained until its queued frames
    /// have flushed; `suppress_response_body` records HEAD semantics.
    Response {
        stream_id: u32,
        response: Http2Response,
        guard: InFlightRequestGuard,
        suppress_response_body: bool,
    },
    /// The request stream exceeded its inactivity budget while the handler
    /// future was pending. The driver owns the mutable connection and emits
    /// RST_STREAM(CANCEL); dropping the guard releases in-flight accounting.
    StreamIdleTimeout {
        stream_id: u32,
        guard: InFlightRequestGuard,
    },
    /// A validated produced response is ready. The driver owns the body receiver
    /// and polls it only when the stream has usable send credit.
    ProducedStart {
        stream_id: u32,
        response: Response,
        body: OutgoingBody,
        cancellation: ProducedCancellationGuard,
        guard: Arc<InFlightRequestGuard>,
    },
    /// The supervised producer reached a terminal outcome.
    ProducedDone {
        stream_id: u32,
        outcome: Http2ProducerOutcome,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Http2ProducerOutcome {
    Finished {
        total_bytes: u64,
        terminal: Http2ProducerTerminal,
    },
    Failed,
    DeadlineExceeded,
    ConnectionLost,
    Cancelled,
}

fn classify_h2_producer_hop(
    hop: Option<ServerHopOutcome<Result<Http2BodySender, HttpError>>>,
    producer_cx: &Cx,
) -> Http2ProducerOutcome {
    match hop {
        Some(ServerHopOutcome::Ok(Ok(sender))) if sender.is_finished() => {
            Http2ProducerOutcome::Finished {
                total_bytes: sender.total_bytes(),
                terminal: sender.terminal,
            }
        }
        Some(ServerHopOutcome::Ok(Err(HttpError::BodyCancelled))) => {
            match classify_server_producer_cancellation(producer_cx) {
                ServerProducerCancellation::DeadlineExceeded => {
                    Http2ProducerOutcome::DeadlineExceeded
                }
                ServerProducerCancellation::Cancelled => Http2ProducerOutcome::Cancelled,
            }
        }
        Some(ServerHopOutcome::Ok(Ok(_) | Err(_)) | ServerHopOutcome::Panicked(_)) => {
            Http2ProducerOutcome::Failed
        }
        Some(ServerHopOutcome::DeadlineExceeded) => Http2ProducerOutcome::DeadlineExceeded,
        Some(ServerHopOutcome::ConnectionLost) => Http2ProducerOutcome::ConnectionLost,
        Some(ServerHopOutcome::Cancelled) | None => Http2ProducerOutcome::Cancelled,
    }
}

struct ActiveProducedBody {
    body: OutgoingBody,
    pending_initial_response: Option<Response>,
    cancellation: ProducedCancellationGuard,
    guard: Option<Arc<InFlightRequestGuard>>,
    producer_outcome: Option<Http2ProducerOutcome>,
    emitted_bytes: u64,
    body_eof: bool,
    pending_trailers: Option<HeaderMap>,
    failure_drain_deadline: Option<Time>,
    receive: ProducedReceive,
}

/// How the listener reads a produced body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProducedReceive {
    /// Committed frames, then the producer's cancellation, while it runs.
    Live,
    /// A receive observed the producer's cancellation. The producer can still
    /// commit terminal frames under a mask before it returns.
    Cancelled,
    /// The producer returned: drain what it queued, then end the body.
    Queued,
}

struct ProducedCancellationGuard {
    producer_cx: Cx,
    armed: bool,
    // Minted only for a transport-admitted, successful CONNECT.
    duplex_tunnel: bool,
    // The ordinary CONNECT profile has a finite output cap and forbids HTTP
    // trailers/framing, including any deferred initial header publication.
    connect_limit: Option<u64>,
    // Output may close while the same owned request still drains its input.
    half_closed: bool,
}

impl ProducedCancellationGuard {
    fn new(producer_cx: Cx) -> Self {
        Self {
            producer_cx,
            armed: true,
            duplex_tunnel: false,
            connect_limit: None,
            half_closed: false,
        }
    }

    #[cfg(feature = "http2-streaming")]
    fn with_duplex_tunnel(mut self, enabled: bool) -> Self {
        self.duplex_tunnel = enabled;
        self
    }

    #[cfg(feature = "http2-streaming")]
    fn with_connect_limit(mut self, limit: Option<u64>) -> Self {
        self.connect_limit = limit;
        self
    }

    fn validate_response(&self, response: &Response) -> Result<(), H2Error> {
        if self.connect_limit.is_some() {
            validate_h2_produced_connect_response(response)
        } else {
            validate_h2_produced_response_for_queue(response)
        }
    }

    fn reset_code(&self) -> ErrorCode {
        if self.duplex_tunnel {
            ErrorCode::Cancel
        } else {
            ErrorCode::InternalError
        }
    }

    fn explicit_tunnel_finish_bytes(&self, body: &OutgoingBody) -> Option<u64> {
        #[cfg(feature = "http2-streaming")]
        if self.duplex_tunnel {
            return body.explicit_finish_bytes();
        }
        let _ = body;
        None
    }

    fn poll_tunnel_finish_bytes(
        &self,
        body: &OutgoingBody,
        task_cx: &mut std::task::Context<'_>,
    ) -> Option<u64> {
        #[cfg(feature = "http2-streaming")]
        if self.duplex_tunnel {
            return match body.poll_explicit_finish_bytes(task_cx) {
                Poll::Ready(total) => Some(total),
                Poll::Pending => None,
            };
        }
        let _ = (body, task_cx);
        None
    }

    fn cancel(&mut self, message: &'static str) {
        if self.armed {
            self.producer_cx
                .cancel_with(crate::types::CancelKind::ParentCancelled, Some(message));
            self.armed = false;
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ProducedCancellationGuard {
    fn drop(&mut self) {
        self.cancel("HTTP/2 connection dropped a produced response");
    }
}

impl ActiveProducedBody {
    fn cancel(&mut self, message: &'static str) {
        self.cancellation.cancel(message);
    }

    fn ready_for_tunnel_half_close(&self) -> bool {
        self.cancellation.duplex_tunnel
            && !self.cancellation.half_closed
            && self.body_eof
            && self.pending_initial_response.is_none()
            && self.pending_trailers.is_none()
            && self.receive != ProducedReceive::Cancelled
            && self.cancellation.producer_cx.checkpoint().is_ok()
            && self.cancellation.explicit_tunnel_finish_bytes(&self.body)
                == Some(self.emitted_bytes)
    }
}

enum ProducedBodyEvent {
    InitialHeaders {
        stream_id: u32,
        headers: Result<HeaderMap, HttpError>,
    },
    Frame {
        stream_id: u32,
        frame: Result<BodyFrame<crate::bytes::BytesCursor>, HttpError>,
    },
    Eof {
        stream_id: u32,
    },
}

fn h2_trailers_from_body_map(trailers: &HeaderMap) -> Result<Vec<Header>, H2Error> {
    trailers
        .iter()
        .map(|(name, value)| {
            let value = value.to_str().map_err(|_| {
                H2Error::connection(ErrorCode::InternalError, "invalid h2 trailer value")
            })?;
            validate_h2_response_header_name(name.as_str())?;
            validate_h2_response_header_value(value)?;
            Ok(Header::new(name.as_str(), value))
        })
        .collect()
}

fn cancel_produced_body(
    produced_bodies: &mut BTreeMap<u32, ActiveProducedBody>,
    stream_id: u32,
    message: &'static str,
) {
    if let Some(mut state) = produced_bodies.remove(&stream_id) {
        state.cancel(message);
    }
}

fn record_h2_body_diagnostic(stream_id: u32, diagnostic: WebBodyDiagnostic, cause: &'static str) {
    record_h2_body_diagnostic_code(stream_id, diagnostic.code(), cause);
}

fn record_h2_body_diagnostic_code(stream_id: u32, diagnostic: &'static str, cause: &'static str) {
    let _ = (stream_id, diagnostic, cause);
    error!(
        stream_id,
        diagnostic,
        cause,
        "[{}] h2 body stream terminated without a clean response-body boundary",
        diagnostic
    );
}

fn h2_producer_outcome_diagnostic(
    outcome: Http2ProducerOutcome,
) -> Option<(&'static str, &'static str)> {
    match outcome {
        Http2ProducerOutcome::Failed => Some((
            WebBodyDiagnostic::ResponseProducerFailure.code(),
            "response producer returned an error or panicked",
        )),
        Http2ProducerOutcome::DeadlineExceeded => Some((
            "ASUP-E501",
            "response producer exhausted its request-region deadline",
        )),
        Http2ProducerOutcome::ConnectionLost => Some((
            WebBodyDiagnostic::ClientAbort.code(),
            "response producer lost its client connection",
        )),
        Http2ProducerOutcome::Finished { .. } | Http2ProducerOutcome::Cancelled => None,
    }
}

fn cancel_all_produced_bodies(
    produced_bodies: &mut BTreeMap<u32, ActiveProducedBody>,
    message: &'static str,
) {
    for (_, mut state) in std::mem::take(produced_bodies) {
        state.cancel(message);
    }
}

fn mark_h2_peer_reset_before_response(
    dispatched_streams: &mut HashSet<u32>,
    peer_reset_before_response: &mut HashSet<u32>,
    stream_id: u32,
) -> bool {
    let dispatched = dispatched_streams.remove(&stream_id);
    if dispatched {
        peer_reset_before_response.insert(stream_id);
    }
    dispatched
}

fn finalize_produced_body_if_ready(
    conn: &mut Connection,
    stream_id: u32,
    produced_bodies: &mut BTreeMap<u32, ActiveProducedBody>,
    response_guards: &mut HashMap<u32, Arc<InFlightRequestGuard>>,
) {
    enum FinalizeAction {
        Wait,
        TunnelHalfClose,
        Reset {
            diagnostic: Option<(&'static str, &'static str)>,
        },
        EmptyEof,
        Trailers(Vec<Header>),
        Redrain,
    }

    let action = {
        let Some(state) = produced_bodies.get(&stream_id) else {
            return;
        };
        match state.producer_outcome {
            None if state.ready_for_tunnel_half_close() => FinalizeAction::TunnelHalfClose,
            None => FinalizeAction::Wait,
            // The body saw the cancellation before the producer committed its
            // terminal frames under a mask (br-asupersync-o3oqer). The producer
            // has returned, so everything it sent is queued: read it again.
            Some(Http2ProducerOutcome::Finished { .. })
                if state.receive == ProducedReceive::Cancelled =>
            {
                FinalizeAction::Redrain
            }
            Some(
                Http2ProducerOutcome::Failed
                | Http2ProducerOutcome::DeadlineExceeded
                | Http2ProducerOutcome::ConnectionLost
                | Http2ProducerOutcome::Cancelled,
            ) if state.body_eof || state.pending_trailers.is_some() => {
                FinalizeAction::Reset { diagnostic: None }
            }
            Some(
                Http2ProducerOutcome::Failed
                | Http2ProducerOutcome::DeadlineExceeded
                | Http2ProducerOutcome::ConnectionLost
                | Http2ProducerOutcome::Cancelled,
            ) => FinalizeAction::Wait,
            Some(Http2ProducerOutcome::Finished {
                total_bytes,
                terminal: _,
            }) if state.emitted_bytes > total_bytes
                || (state.body_eof && state.emitted_bytes != total_bytes) =>
            {
                FinalizeAction::Reset {
                    diagnostic: Some((
                        WebBodyDiagnostic::ResponseProducerFailure.code(),
                        "producer byte count did not match the emitted body terminal state",
                    )),
                }
            }
            Some(Http2ProducerOutcome::Finished {
                total_bytes,
                terminal: Http2ProducerTerminal::Finished,
            }) if state.body_eof && state.emitted_bytes == total_bytes => FinalizeAction::EmptyEof,
            Some(Http2ProducerOutcome::Finished {
                total_bytes,
                terminal: Http2ProducerTerminal::Trailers,
            }) if state.emitted_bytes == total_bytes => match state.pending_trailers.as_ref() {
                Some(trailers) => h2_trailers_from_body_map(trailers).map_or(
                    FinalizeAction::Reset {
                        diagnostic: Some((
                            WebBodyDiagnostic::ResponseProducerFailure.code(),
                            "producer trailers could not be encoded",
                        )),
                    },
                    FinalizeAction::Trailers,
                ),
                // The queue ended without the trailers the producer reported.
                None if state.body_eof => FinalizeAction::Reset {
                    diagnostic: Some((
                        WebBodyDiagnostic::ResponseProducerFailure.code(),
                        "producer reported trailers it never committed",
                    )),
                },
                None => FinalizeAction::Wait,
            },
            Some(Http2ProducerOutcome::Finished {
                terminal: Http2ProducerTerminal::Open,
                ..
            }) => FinalizeAction::Reset {
                diagnostic: Some((
                    WebBodyDiagnostic::ResponseProducerFailure.code(),
                    "producer returned without a terminal body operation",
                )),
            },
            Some(Http2ProducerOutcome::Finished { .. }) => FinalizeAction::Wait,
        }
    };

    match action {
        FinalizeAction::Wait => {}
        FinalizeAction::TunnelHalfClose => {
            // RFC 8441 maps server-first WebSocket transport closure to this
            // END_STREAM. The exact explicit-finish witness and observed body
            // EOF prove every committed DATA byte precedes it. Keep the body,
            // cancellation guard, request owner and in-flight credit until the
            // peer input and the actual request region finish independently.
            if conn
                .send_data(stream_id, crate::bytes::Bytes::new(), true)
                .is_ok()
            {
                if let Some(state) = produced_bodies.get_mut(&stream_id) {
                    state.cancellation.half_closed = true;
                }
            } else {
                record_h2_body_diagnostic(
                    stream_id,
                    WebBodyDiagnostic::ResponseProducerFailure,
                    "CONNECT output half-close could not be queued",
                );
                conn.reset_stream(stream_id, ErrorCode::Cancel);
                cancel_produced_body(
                    produced_bodies,
                    stream_id,
                    "HTTP/2 tunnel output half-close failed",
                );
            }
        }
        FinalizeAction::Redrain => {
            if let Some(state) = produced_bodies.get_mut(&stream_id) {
                state.body_eof = false;
                state.receive = ProducedReceive::Queued;
            }
        }
        FinalizeAction::Reset { diagnostic } => {
            if let Some((code, cause)) = diagnostic {
                record_h2_body_diagnostic_code(stream_id, code, cause);
            }
            let code = produced_bodies
                .get(&stream_id)
                .map_or(ErrorCode::InternalError, |state| {
                    state.cancellation.reset_code()
                });
            conn.reset_stream(stream_id, code);
            cancel_produced_body(
                produced_bodies,
                stream_id,
                "HTTP/2 produced response failed before clean terminalization",
            );
        }
        terminal_action @ (FinalizeAction::EmptyEof | FinalizeAction::Trailers(_)) => {
            let mut state = produced_bodies
                .remove(&stream_id)
                .expect("produced body exists for terminal action");
            let result = match terminal_action {
                FinalizeAction::EmptyEof if state.cancellation.half_closed => Ok(()),
                FinalizeAction::EmptyEof => {
                    conn.send_data(stream_id, crate::bytes::Bytes::new(), true)
                }
                FinalizeAction::Trailers(trailers) => conn.send_headers(stream_id, trailers, true),
                FinalizeAction::Wait
                | FinalizeAction::TunnelHalfClose
                | FinalizeAction::Redrain
                | FinalizeAction::Reset { .. } => {
                    unreachable!()
                }
            };
            if result.is_ok() {
                state.cancellation.disarm();
                if conn.has_pending_frames_for_stream(stream_id)
                    && let Some(guard) = state.guard.take()
                {
                    let previous = response_guards.insert(stream_id, guard);
                    debug_assert!(previous.is_none());
                }
            } else {
                record_h2_body_diagnostic(
                    stream_id,
                    WebBodyDiagnostic::ResponseProducerFailure,
                    "terminal response frame could not be queued",
                );
                conn.reset_stream(stream_id, state.cancellation.reset_code());
                state.cancel("HTTP/2 terminal produced response frame could not be queued");
            }
        }
    }
}

fn release_flushed_response_guards(
    conn: &Connection,
    response_guards: &mut HashMap<u32, Arc<InFlightRequestGuard>>,
) {
    response_guards.retain(|stream_id, _| conn.has_pending_frames_for_stream(*stream_id));
}

fn queue_h2_response(
    conn: &mut Connection,
    stream_id: u32,
    response: impl IntoHttp2Response,
    guard: InFlightRequestGuard,
    suppress_response_body: bool,
    response_guards: &mut HashMap<u32, Arc<InFlightRequestGuard>>,
) -> Vec<Http2PushOutcome> {
    queue_h2_response_with_shared_guard(
        conn,
        stream_id,
        response,
        Arc::new(guard),
        suppress_response_body,
        response_guards,
    )
}

fn queue_h2_response_with_shared_guard(
    conn: &mut Connection,
    stream_id: u32,
    response: impl IntoHttp2Response,
    guard: Arc<InFlightRequestGuard>,
    suppress_response_body: bool,
    response_guards: &mut HashMap<u32, Arc<InFlightRequestGuard>>,
) -> Vec<Http2PushOutcome> {
    let mut response = response.into_h2_response();
    if suppress_response_body {
        suppress_response_body_for_head(&mut response.response);
    }
    if let Err(err) = validate_h2_response_for_queue(&response.response, !suppress_response_body) {
        let _ = &err;
        error!(error = %err, "invalid h2 response headers; synthesizing fallback response");
        response = invalid_h2_response_fallback();
    }
    let push_outcomes = queue_h2_server_pushes(conn, stream_id, &response.pushes);

    let header_block = h2_headers_from_response(&response.response)
        .expect("fallback h2 response headers must be valid after validation");
    let trailer_block = h2_trailers_from_response(&response.response)
        .expect("fallback h2 response trailers must be valid after validation");
    let body = std::mem::take(&mut response.response.body);
    let has_trailers = !trailer_block.is_empty();
    let end_stream = body.is_empty() && !has_trailers;
    let mut queued_response = false;
    if conn
        .send_headers(stream_id, header_block, end_stream)
        .is_ok()
    {
        queued_response = true;
        if !end_stream {
            if !body.is_empty() {
                let _ = conn.send_data(stream_id, crate::bytes::Bytes::from(body), !has_trailers);
            }
            if has_trailers {
                let _ = conn.send_headers(stream_id, trailer_block, true);
            }
        }
    }

    if queued_response && conn.has_pending_frames_for_stream(stream_id) {
        let previous = response_guards.insert(stream_id, guard);
        debug_assert!(
            previous.is_none(),
            "one response guard should be active per h2 stream"
        );
    } else {
        drop(guard);
    }

    push_outcomes
}

fn queue_h2_server_pushes(
    conn: &mut Connection,
    associated_stream_id: u32,
    pushes: &[Http2ServerPush],
) -> Vec<Http2PushOutcome> {
    if !associated_stream_accepts_push(conn, associated_stream_id) {
        return pushes
            .iter()
            .map(|_| Http2PushOutcome::NotPushed {
                associated_stream_id,
                reason: Http2PushRejection::ParentCancelled,
            })
            .collect();
    }

    let mut outcomes = Vec::with_capacity(pushes.len());
    for push in pushes {
        let mut pushed_response = push.response.clone();
        if let Err(err) = validate_h2_response_for_queue(&pushed_response, true) {
            outcomes.push(Http2PushOutcome::NotPushed {
                associated_stream_id,
                reason: classify_push_rejection(&err),
            });
            continue;
        }

        let promised_stream_id =
            match conn.send_push_promise(associated_stream_id, push.request_headers.clone()) {
                Ok(promised_stream_id) => promised_stream_id,
                Err(err) => {
                    outcomes.push(Http2PushOutcome::NotPushed {
                        associated_stream_id,
                        reason: classify_push_rejection(&err),
                    });
                    continue;
                }
            };

        let header_block = h2_headers_from_response(&pushed_response)
            .expect("validated pushed h2 response headers must encode");
        let trailer_block =
            h2_trailers_from_response(&pushed_response).expect("validated pushed h2 trailers");
        let body = std::mem::take(&mut pushed_response.body);
        let has_trailers = !trailer_block.is_empty();
        let end_stream = body.is_empty() && !has_trailers;
        if let Err(err) = conn.send_headers(promised_stream_id, header_block, end_stream) {
            conn.reset_stream(promised_stream_id, err.code);
            outcomes.push(Http2PushOutcome::NotPushed {
                associated_stream_id,
                reason: classify_push_rejection(&err),
            });
            continue;
        }
        if !body.is_empty()
            && let Err(err) = conn.send_data(
                promised_stream_id,
                crate::bytes::Bytes::from(body),
                !has_trailers,
            )
        {
            conn.reset_stream(promised_stream_id, err.code);
            outcomes.push(Http2PushOutcome::NotPushed {
                associated_stream_id,
                reason: classify_push_rejection(&err),
            });
            continue;
        }
        if has_trailers && let Err(err) = conn.send_headers(promised_stream_id, trailer_block, true)
        {
            conn.reset_stream(promised_stream_id, err.code);
            outcomes.push(Http2PushOutcome::NotPushed {
                associated_stream_id,
                reason: classify_push_rejection(&err),
            });
            continue;
        }

        outcomes.push(Http2PushOutcome::Promised {
            associated_stream_id,
            promised_stream_id,
        });
    }
    outcomes
}

fn associated_stream_accepts_push(conn: &Connection, stream_id: u32) -> bool {
    conn.stream(stream_id).is_some_and(|stream| {
        matches!(
            stream.state(),
            StreamState::Open | StreamState::HalfClosedRemote
        )
    })
}

fn record_promised_pushes(
    associated_pushes: &mut HashMap<u32, Vec<u32>>,
    outcomes: &[Http2PushOutcome],
) {
    for outcome in outcomes {
        if let Http2PushOutcome::Promised {
            associated_stream_id,
            promised_stream_id,
        } = outcome
        {
            associated_pushes
                .entry(*associated_stream_id)
                .or_default()
                .push(*promised_stream_id);
        }
    }
}

fn reset_associated_pushes(
    conn: &mut Connection,
    associated_pushes: &mut HashMap<u32, Vec<u32>>,
    associated_stream_id: u32,
) {
    let Some(promised_streams) = associated_pushes.remove(&associated_stream_id) else {
        return;
    };

    for promised_stream_id in promised_streams {
        let should_reset = conn
            .stream(promised_stream_id)
            .is_some_and(|stream| !stream.state().is_closed())
            || conn.has_pending_frames_for_stream(promised_stream_id);
        if should_reset {
            conn.reset_stream(promised_stream_id, ErrorCode::Cancel);
        }
    }
}

fn replace_or_insert_header(resp: &mut Response, header_name: &str, header_value: String) {
    let mut replaced = false;
    resp.headers.retain_mut(|(name, value)| {
        if name.eq_ignore_ascii_case(header_name) {
            if replaced {
                false
            } else {
                header_value.clone_into(value);
                replaced = true;
                true
            }
        } else {
            true
        }
    });
    if !replaced {
        resp.headers.push((header_name.to_owned(), header_value));
    }
}

fn remove_header(resp: &mut Response, header_name: &str) -> bool {
    let before = resp.headers.len();
    resp.headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case(header_name));
    resp.headers.len() != before
}

fn suppress_response_body_for_head(resp: &mut Response) {
    let body_len = resp.body.len();
    let has_content_length = resp
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
    let had_transfer_encoding = remove_header(resp, "transfer-encoding");
    let _ = remove_header(resp, "trailer");

    // RFC 9110 section 9.3.2: HEAD responses carry the same Content-Length
    // as an equivalent GET response but never send a message body.
    if !has_content_length && (body_len != 0 || had_transfer_encoding) {
        replace_or_insert_header(resp, "Content-Length", body_len.to_string());
    }

    resp.trailers.clear();
    resp.body.clear();
}

/// One wake-up of the connection driver's event select.
enum DriverEvent {
    /// A coordinator has joined after its request subtree closed.
    RequestRetired(u32, Result<(), JoinError>),
    /// Request-body consumption, source publication, or terminal progress.
    #[cfg(feature = "http2-streaming")]
    StreamingProgress,
    /// An incoming frame (or EOF when `None`).
    Frame(Option<Result<DecodedFrame, H2Error>>),
    /// A handler finished and its response is ready to encode.
    Response(FunnelItem),
    /// One credit-admitted frame or EOF from an active produced body.
    ProducedBody(ProducedBodyEvent),
    /// The shutdown signal entered `Draining`: begin the stage-1 GOAWAY.
    DrainRequested,
    /// One drain tick elapsed with the stage-1 warning outstanding:
    /// advertise the definitive stage-2 GOAWAY.
    FinalizeTick,
    /// The shutdown signal entered `ForceClosing`: drop the transport.
    ForceClose,
    /// The connection was fully quiescent past its idle budget: close it with
    /// a NO_ERROR GOAWAY (br-asupersync-mfqfst L4).
    IdleTimeout,
    /// The keepalive deadline passed: send a PING, or, with one outstanding,
    /// close the connection.
    KeepaliveDue,
    /// An incomplete HEADERS/PUSH_PROMISE CONTINUATION sequence stalled past
    /// the configured budget with no further frame: close it with a
    /// PROTOCOL_ERROR GOAWAY (br-asupersync-mfqfst L4).
    ContinuationTimeout,
    /// A partially received request stream made no progress before its
    /// inactivity deadline. Reset only that stream; keep the connection open.
    StreamIdleTimeout(u32),
    /// A failed producer exceeded its bounded committed-frame drain grace.
    ProducedDrainTimeout(u32),
    /// A response could not send DATA within its peer-credit progress budget.
    FlowControlTimeout(u32),
}

fn poll_produced_body_event(
    conn: &Connection,
    produced_bodies: &mut BTreeMap<u32, ActiveProducedBody>,
    poll_after: &mut Option<u32>,
    task_cx: &mut std::task::Context<'_>,
) -> Poll<ProducedBodyEvent> {
    fn poll_one(
        conn: &Connection,
        stream_id: u32,
        state: &mut ActiveProducedBody,
        task_cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<ProducedBodyEvent>> {
        // HEADERS do not consume peer DATA credit. A zero window must never
        // prevent service setup, its initial metadata, or an early error from
        // making progress.
        if state.pending_initial_response.is_some() {
            return state
                .body
                .poll_initial_headers(task_cx)
                .map(|headers| Some(ProducedBodyEvent::InitialHeaders { stream_id, headers }));
        }
        if state.body_eof || state.pending_trailers.is_some() {
            return Poll::Pending;
        }
        if conn.has_pending_frames_for_stream(stream_id) {
            return Poll::Pending;
        }

        // A zero DATA window must not hide a completed tunnel's zero-byte
        // END_STREAM. Subscribe before checking credit: the channel clears its
        // ordinary receive waker after Ready, so a later explicit finish needs
        // its own bounded wakeup while this producer waits for peer input.
        let tunnel_finish = state
            .cancellation
            .poll_tunnel_finish_bytes(&state.body, task_cx);
        let remaining_is_terminal_only = tunnel_finish == Some(state.emitted_bytes)
            || matches!(
                state.producer_outcome,
                Some(Http2ProducerOutcome::Finished { total_bytes, .. })
                    if total_bytes == state.emitted_bytes
            );
        if conn.available_send_capacity(stream_id) == 0 && !remaining_is_terminal_only {
            return Poll::Pending;
        }

        // A producer whose context was cancelled can still have committed its
        // terminal trailers under a mask. Drain committed frames before the
        // cancellation, or the stream waits forever for trailers it discarded
        // (br-asupersync-bi2462.105). Once the producer has returned, read
        // only what it queued (br-asupersync-o3oqer).
        let polled = if state.receive == ProducedReceive::Queued {
            Poll::Ready(state.body.take_frame_after_producer_returned())
        } else {
            state.body.poll_committed_frame(task_cx)
        };
        match polled {
            Poll::Ready(Some(frame)) => {
                Poll::Ready(Some(ProducedBodyEvent::Frame { stream_id, frame }))
            }
            Poll::Ready(None) => Poll::Ready(Some(ProducedBodyEvent::Eof { stream_id })),
            Poll::Pending => Poll::Pending,
        }
    }

    if let Some(after) = *poll_after {
        for (&stream_id, state) in produced_bodies
            .range_mut((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
        {
            if let Poll::Ready(Some(event)) = poll_one(conn, stream_id, state, task_cx) {
                *poll_after = Some(stream_id);
                return Poll::Ready(event);
            }
        }
        for (&stream_id, state) in produced_bodies
            .range_mut((std::ops::Bound::Unbounded, std::ops::Bound::Included(after)))
        {
            if let Poll::Ready(Some(event)) = poll_one(conn, stream_id, state, task_cx) {
                *poll_after = Some(stream_id);
                return Poll::Ready(event);
            }
        }
    } else {
        for (&stream_id, state) in produced_bodies.iter_mut() {
            if let Poll::Ready(Some(event)) = poll_one(conn, stream_id, state, task_cx) {
                *poll_after = Some(stream_id);
                return Poll::Ready(event);
            }
        }
    }
    Poll::Pending
}

/// Flush every frame the connection has queued onto the transport.
///
/// Flow-control-blocked DATA stays queued inside the connection (its
/// `next_frame` re-queues it) and is retried after the next processed
/// frame (e.g. a WINDOW_UPDATE) pumps again.
#[derive(Debug)]
enum H2PumpWriteError {
    Transport(io::Error),
    Encode(H2Error),
    FlowControl(u32),
}

#[derive(Clone, Copy)]
enum H2WriteOperation {
    Ready,
    Flush,
    Close,
}

/// The transport's readiness, flush, and shutdown waits all share the common
/// byte-progress and minimum-rate policy (`crate::http::write_progress`). Only
/// bytes actually accepted by the underlying socket extend the progress
/// deadline; wakeups, queued frames, and peer traffic cannot keep a stalled or
/// trickling write alive.
async fn bounded_h2_write(
    framed: &mut Framed<H2Transport, ListenerFrameCodec>,
    signal: &ShutdownSignal,
    write_policy: crate::http::write_progress::WriteProgressPolicy,
    write_tracker: &mut crate::http::write_progress::WriteProgressTracker,
    operation: H2WriteOperation,
) -> io::Result<()> {
    let counter = framed.get_ref().bytes_written_counter();
    crate::http::write_progress::drive_write_progress(
        write_tracker,
        write_policy,
        counter.as_ref(),
        crate::http::write_progress::TimerRequirement::RequireTimerDriver(
            "HTTP/2 transport requires a timer driver",
        ),
        None,
        Some(signal),
        false,
        "HTTP/2 transport write",
        |cx| match operation {
            H2WriteOperation::Ready => framed.poll_ready(cx),
            H2WriteOperation::Flush => framed.poll_flush(cx),
            H2WriteOperation::Close => framed.poll_close(cx),
        },
    )
    .await
}

fn h2_pump_failure_diagnostic(error: &H2PumpWriteError) -> Option<WebBodyDiagnostic> {
    match error {
        H2PumpWriteError::Transport(_) => Some(WebBodyDiagnostic::ClientAbort),
        H2PumpWriteError::Encode(error) if error.stream_id.is_some() => {
            Some(WebBodyDiagnostic::ResponseProducerFailure)
        }
        H2PumpWriteError::Encode(_) | H2PumpWriteError::FlowControl(_) => None,
    }
}

async fn pump_writes(
    conn: &mut Connection,
    framed: &mut Framed<H2Transport, ListenerFrameCodec>,
    signal: &ShutdownSignal,
    write_policy: crate::http::write_progress::WriteProgressPolicy,
    mut progress: Option<&mut H2FlowControlProgress>,
    response_guards: &HashMap<u32, Arc<InFlightRequestGuard>>,
    produced_bodies: &BTreeMap<u32, ActiveProducedBody>,
) -> Result<(), H2PumpWriteError> {
    let mut write_tracker = crate::http::write_progress::WriteProgressTracker::new();
    loop {
        if let Some(progress) = &mut progress {
            let _ = progress.next_deadline(
                conn,
                response_guards,
                produced_bodies,
                Cx::current().expect("H2 transport context").now(),
            );
        }
        // Respect the codec's soft buffer boundary before removing another
        // frame from Connection. This keeps a blocked transport from turning
        // the connection's pending frame queue into an unbounded BytesMut.
        flow_control::write_with_deadline(
            framed,
            signal,
            write_policy,
            &mut write_tracker,
            H2WriteOperation::Ready,
            progress
                .as_deref()
                .and_then(H2FlowControlProgress::armed_deadline),
        )
        .await?;
        let Some(frame) = conn.next_frame() else {
            break;
        };
        let mut tracked_data = false;
        if let Frame::Data(data) = &frame
            && !data.data.is_empty()
        {
            tracked_data = progress
                .as_deref()
                .is_some_and(|progress| progress.tracks(data.stream_id));
            if let Some(progress) = &mut progress {
                progress.queued_data(data.stream_id);
            }
        }
        framed.start_send(frame).map_err(H2PumpWriteError::Encode)?;
        // A previously stalled stream's progress must be observed before a
        // later sibling write can park the pump. An interrupted write retains
        // all codec bytes; resetting its stream never truncates a wire frame.
        if tracked_data {
            if let Some(progress) = &mut progress {
                // next_frame consumed credit. A formerly writable stream may
                // now be blocked again before this flush reaches Pending.
                let _ = progress.next_deadline(
                    conn,
                    response_guards,
                    produced_bodies,
                    Cx::current().expect("H2 transport context").now(),
                );
            }
            flow_control::write_with_deadline(
                framed,
                signal,
                write_policy,
                &mut write_tracker,
                H2WriteOperation::Flush,
                progress
                    .as_deref()
                    .and_then(H2FlowControlProgress::armed_deadline),
            )
            .await?;
            if let Some(progress) = &mut progress {
                progress.flushed(Cx::current().expect("H2 transport context").now());
            }
        }
    }
    flow_control::write_with_deadline(
        framed,
        signal,
        write_policy,
        &mut write_tracker,
        H2WriteOperation::Flush,
        progress
            .as_deref()
            .and_then(H2FlowControlProgress::armed_deadline),
    )
    .await?;
    if let Some(progress) = &mut progress {
        progress.flushed(Cx::current().expect("H2 transport context").now());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn pump_writes_with_body_diagnostics(
    conn: &mut Connection,
    framed: &mut Framed<H2Transport, ListenerFrameCodec>,
    pending_requests: &HashMap<u32, (Vec<Header>, BufferedRequestBody)>,
    dispatched_streams: &HashSet<u32>,
    produced_bodies: &mut BTreeMap<u32, ActiveProducedBody>,
    response_guards: &HashMap<u32, Arc<InFlightRequestGuard>>,
    signal: &ShutdownSignal,
    write_policy: crate::http::write_progress::WriteProgressPolicy,
    progress: Option<&mut H2FlowControlProgress>,
) -> io::Result<Option<u32>> {
    match pump_writes(
        conn,
        framed,
        signal,
        write_policy,
        progress,
        response_guards,
        produced_bodies,
    )
    .await
    {
        Ok(()) => Ok(None),
        Err(H2PumpWriteError::FlowControl(stream_id)) => Ok(Some(stream_id)),
        Err(error @ H2PumpWriteError::Transport(_)) => {
            let mut affected_streams = HashSet::new();
            affected_streams.extend(pending_requests.keys().copied());
            affected_streams.extend(dispatched_streams.iter().copied());
            affected_streams.extend(produced_bodies.keys().copied());
            affected_streams.extend(response_guards.keys().copied());
            let diagnostic = h2_pump_failure_diagnostic(&error)
                .expect("transport write failure has a body diagnostic");
            for stream_id in affected_streams {
                record_h2_body_diagnostic(
                    stream_id,
                    diagnostic,
                    "peer transport failed while flushing HTTP/2 frames",
                );
            }
            cancel_all_produced_bodies(
                produced_bodies,
                "HTTP/2 peer transport failed while flushing frames",
            );
            let H2PumpWriteError::Transport(error) = error else {
                unreachable!();
            };
            Err(error)
        }
        Err(error @ H2PumpWriteError::Encode(_)) => {
            let diagnostic = h2_pump_failure_diagnostic(&error);
            let H2PumpWriteError::Encode(error) = error else {
                unreachable!();
            };
            if let (Some(diagnostic), Some(stream_id)) = (diagnostic, error.stream_id)
                && (produced_bodies.contains_key(&stream_id)
                    || response_guards.contains_key(&stream_id))
            {
                record_h2_body_diagnostic(
                    stream_id,
                    diagnostic,
                    "locally queued HTTP/2 body frame could not be encoded",
                );
                cancel_produced_body(
                    produced_bodies,
                    stream_id,
                    "HTTP/2 body frame encoding failed",
                );
            }
            Err(io::Error::other(error))
        }
    }
}

/// Drain the connection-internal response funnel even when the connection's own
/// `task_cx` has been cancelled (for example when `Http2Listener::run_produced_owned_in`
/// runs accepted connections inside a service region that begins closing).
///
/// Ordinary `resp_rx.recv(task_cx)` returns `Err(RecvError::Cancelled)` on the
/// first checkpoint without inspecting queued items or registering a waker,
/// which drops `FunnelItem::ProducedDone` on the floor and strands
/// `ActiveProducedBody` + `InFlightRequestGuard` until drain escalation.
async fn recv_funnel_item(
    resp_rx: &mut mpsc::Receiver<FunnelItem>,
    task_cx: &Cx,
) -> Result<FunnelItem, mpsc::RecvError> {
    match resp_rx.try_recv() {
        Ok(item) => return Ok(item),
        Err(mpsc::RecvError::Disconnected) => return Err(mpsc::RecvError::Disconnected),
        Err(mpsc::RecvError::Empty | mpsc::RecvError::Cancelled) => {}
    }
    let mut wake_guard = task_cx.masked_poll_guard();
    let mut recv = std::pin::pin!(resp_rx.recv(task_cx));
    std::future::poll_fn(|cx| {
        let (polled, suppressed) = task_cx.masked_poll(true, || recv.as_mut().poll(cx));
        wake_guard.set_suppressed(suppressed);
        polled
    })
    .await
}

/// Wait for the next driver event: incoming frame, completed handler
/// response, or a shutdown-phase transition.
async fn next_driver_event(
    framed: &mut Framed<H2Transport, ListenerFrameCodec>,
    resp_rx: &mut mpsc::Receiver<FunnelItem>,
    #[cfg(not(feature = "http2-streaming"))] conn: &Connection,
    #[cfg(feature = "http2-streaming")] conn: &mut Connection,
    #[cfg(feature = "http2-streaming")] incoming: &mut Option<StreamingRequests>,
    produced_bodies: &mut BTreeMap<u32, ActiveProducedBody>,
    produced_poll_after: &mut Option<u32>,
    read_turn: &mut bool,
    task_cx: &Cx,
    signal: &ShutdownSignal,
    watch_drain: bool,
    finalize_deadline: Option<Time>,
    idle_deadline: Option<Time>,
    keepalive_deadline: Option<Time>,
    continuation_deadline: Option<Time>,
    stream_idle_deadline: Option<(u32, Time)>,
    produced_failure_deadline: Option<(u32, Time)>,
    flow_control_deadline: Option<(u32, Time)>,
    request_owners: &mut H2RequestOwners,
) -> DriverEvent {
    if watch_drain && signal.is_shutting_down() {
        return DriverEvent::DrainRequested;
    }
    let mut recv_fut = std::pin::pin!(recv_funnel_item(resp_rx, task_cx));
    let mut force_fut = std::pin::pin!(signal.wait_for_phase(ShutdownPhase::ForceClosing));
    let mut drain_fut = std::pin::pin!(signal.wait_for_phase(ShutdownPhase::Draining));
    // Fixed absolute deadline: the stage-1 -> stage-2 GOAWAY window must not
    // restart on every driver wake-up. Re-creating a relative sleep here let
    // any active traffic (uploads, PINGs, WINDOW_UPDATEs) postpone finalize
    // indefinitely, starving graceful drain and keeping the boundary at
    // 2^31-1 so new streams kept being admitted all through the drain window.
    let mut tick_fut = std::pin::pin!(async move {
        match finalize_deadline {
            Some(deadline) => crate::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    });
    // br-asupersync-mfqfst L4: absolute idle deadline armed by the caller once
    // the connection went quiescent; like the finalize tick it is fixed (not
    // relative) so it cannot be postponed by spurious wake-ups, and it fires
    // even when no frame ever arrives (the frame-arrival-independent backstop).
    let mut idle_fut = std::pin::pin!(async move {
        match idle_deadline {
            Some(deadline) => crate::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    });
    let mut keepalive_fut = std::pin::pin!(async move {
        match keepalive_deadline {
            Some(deadline) => crate::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    });
    // br-asupersync-mfqfst L4: deadline for a stalled CONTINUATION sequence,
    // armed by the caller from the connection's remaining continuation budget.
    // Like the idle deadline it fires without any further frame arriving — the
    // existing check only ran on frame arrival, so a silent client could pin a
    // half-read header block open indefinitely (slowloris).
    let mut continuation_fut = std::pin::pin!(async move {
        match continuation_deadline {
            Some(deadline) => crate::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    });
    let stream_idle_at = stream_idle_deadline.map(|(_, deadline)| deadline);
    let mut stream_idle_fut = std::pin::pin!(async move {
        match stream_idle_at {
            Some(deadline) => crate::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    });
    let produced_failure_at = produced_failure_deadline.map(|(_, deadline)| deadline);
    let mut produced_failure_fut = std::pin::pin!(async move {
        match produced_failure_at {
            Some(deadline) => crate::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    });
    let mut flow_control_fut = std::pin::pin!(async move {
        match flow_control_deadline {
            Some((_, deadline)) => crate::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    });
    std::future::poll_fn(move |cx| {
        if signal.phase() as u8 >= ShutdownPhase::ForceClosing as u8
            || force_fut.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(DriverEvent::ForceClose);
        }
        if watch_drain && drain_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(DriverEvent::DrainRequested);
        }
        if finalize_deadline.is_some() && tick_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(DriverEvent::FinalizeTick);
        }
        if idle_deadline.is_some() && idle_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(DriverEvent::IdleTimeout);
        }
        if continuation_deadline.is_some() && continuation_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(DriverEvent::ContinuationTimeout);
        }
        if let Some((stream_id, _)) = stream_idle_deadline {
            if stream_idle_fut.as_mut().poll(cx).is_ready() {
                return Poll::Ready(DriverEvent::StreamIdleTimeout(stream_id));
            }
        }
        if let Some((stream_id, _)) = produced_failure_deadline {
            if produced_failure_fut.as_mut().poll(cx).is_ready() {
                return Poll::Ready(DriverEvent::ProducedDrainTimeout(stream_id));
            }
        }
        if let Some((stream_id, _)) = flow_control_deadline
            && flow_control_fut.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(DriverEvent::FlowControlTimeout(stream_id));
        }
        #[cfg(feature = "http2-streaming")]
        if incoming
            .as_mut()
            .is_some_and(|incoming| incoming.poll(conn, cx))
        {
            return Poll::Ready(DriverEvent::StreamingProgress);
        }
        // Cancel-correct channels make dropping a partially-polled recv
        // safe: no item is consumed unless the future completes.
        if let Poll::Ready(event) = request_owners.poll_event(recv_fut.as_mut(), cx) {
            return Poll::Ready(event);
        }
        // After a produced frame the reader goes first. A producer that
        // always has a frame ready would otherwise hold off the peer's
        // RST_STREAM, PING, SETTINGS, WINDOW_UPDATE and new requests until
        // it ran out of send credit (br-asupersync-dx72q4 F4).
        let reader_first = *read_turn;
        if reader_first && let Poll::Ready(item) = Pin::new(&mut *framed).poll_next(cx) {
            *read_turn = false;
            return Poll::Ready(DriverEvent::Frame(item));
        }
        if let Poll::Ready(item) =
            poll_produced_body_event(conn, produced_bodies, produced_poll_after, cx)
        {
            *read_turn = true;
            return Poll::Ready(DriverEvent::ProducedBody(item));
        }
        if !reader_first && let Poll::Ready(item) = Pin::new(&mut *framed).poll_next(cx) {
            return Poll::Ready(DriverEvent::Frame(item));
        }
        // Judged after the reader: a frame that has already arrived renews the
        // keepalive clock first, so a prompt PING ACK is never read too late.
        if keepalive_deadline.is_some() && keepalive_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(DriverEvent::KeepaliveDue);
        }
        Poll::Pending
    })
    .await
}

enum OwnedH2Response {
    Buffered(Http2Response),
    Produced(Http2ProducerOutcome),
    HandlerIdleTimeout,
}

/// Keep a handler and its deferred producer in the same admitted request
/// task. The frame driver may stream the body while this hop is running, but
/// its existing ProducedDone barrier cannot publish END_STREAM until close
/// has retired every descendant and finalizer (asupersync-m8xsjx).
#[allow(clippy::too_many_arguments)]
async fn dispatch_owned_h2_response<F, Fut>(
    cx: &Cx,
    signal: &ShutdownSignal,
    config: OwnedH2HopConfig,
    handler: Arc<F>,
    request: Request,
    stream_id: u32,
    resp_tx: &mpsc::Sender<FunnelItem>,
    guard: InFlightRequestGuard,
    suppress_response_body: bool,
) where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = H2DispatchResponse> + Send + 'static,
{
    let guard = Arc::new(guard);
    let body_guard = Arc::clone(&guard);
    let body_tx = resp_tx.clone();
    let produced_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let started_by_body = Arc::clone(&produced_started);
    let handler_finished_at = Arc::new(parking_lot::Mutex::new(None));
    let finished_by_body = Arc::clone(&handler_finished_at);
    let retained_body_guard = guard
        .request_body
        .as_ref()
        .filter(|charge| charge.bytes() != 0)
        .map(|_| Arc::clone(&guard));
    let completion = run_owned_h2_hop_observing_handler(
        cx,
        signal,
        config,
        Some(handler_finished_at),
        retained_body_guard,
        move || async move {
            let request_cx = Cx::current().expect("owned HTTP/2 request task context");
            let plan = match handler(request).await {
                H2DispatchResponse::Buffered(response) => {
                    return OwnedH2Response::Buffered(response);
                }
                H2DispatchResponse::Produced(plan) => plan,
            };
            let finished_at = request_cx.now();
            *finished_by_body.lock() = Some(finished_at);
            if config
                .idle_timeout
                .is_some_and(|timeout| finished_at > config.started_at + timeout)
            {
                return OwnedH2Response::HandlerIdleTimeout;
            }
            let validation = if suppress_response_body {
                validate_h2_produced_head_for_queue(&plan.response)
            } else {
                validate_h2_produced_response_for_queue(&plan.response)
            };
            if validation.is_err() {
                return OwnedH2Response::Buffered(invalid_h2_response_fallback());
            }
            if suppress_response_body {
                return OwnedH2Response::Buffered(plan.response.into_h2_response());
            }
            if request_cx.is_cancel_requested() {
                return OwnedH2Response::Produced(Http2ProducerOutcome::Cancelled);
            }
            let (response, body, sender, producer) = plan.into_parts(&request_cx);
            let Ok(permit) = body_tx.reserve(&request_cx).await else {
                return OwnedH2Response::Produced(Http2ProducerOutcome::Cancelled);
            };
            let (published, wake) = permit.try_send_deferred_wake(FunnelItem::ProducedStart {
                stream_id,
                response,
                body,
                cancellation: ProducedCancellationGuard::new(request_cx.clone()),
                guard: body_guard,
            });
            // Queue publication precedes arbitrary receiver/obligation wakes.
            // Record it before a callback can panic, so the owning coordinator
            // still reports ProducedDone for a body already visible on wire.
            started_by_body.store(published.is_ok(), Ordering::Release);
            wake.wake();
            if published.is_err() {
                return OwnedH2Response::Produced(Http2ProducerOutcome::Cancelled);
            }
            // Factory construction, future polls, and destruction all remain
            // inside the actual request task's protocol/panic boundary.
            let result = producer(request_cx.clone(), sender).await;
            OwnedH2Response::Produced(classify_h2_producer_hop(
                Some(ServerHopOutcome::Ok(result)),
                &request_cx,
            ))
        },
    )
    .await;
    if let Ok(completed) = &completion {
        if let Some(Err(error)) = &completed.task_outcome {
            cx.trace(&format!("h2_owned_handler_task_terminal: {error:?}"));
        }
    }
    if signal.phase() as u8 >= ShutdownPhase::ForceClosing as u8 {
        return;
    }
    let item = if produced_started.load(Ordering::Acquire) {
        let outcome = match completion {
            Ok(OwnedH2HopCompletion {
                hop: ServerHopOutcome::Ok(OwnedH2Response::Produced(outcome)),
                ..
            }) => outcome,
            Ok(OwnedH2HopCompletion {
                hop: ServerHopOutcome::DeadlineExceeded,
                ..
            }) => Http2ProducerOutcome::DeadlineExceeded,
            Ok(OwnedH2HopCompletion {
                hop: ServerHopOutcome::Cancelled,
                ..
            }) => Http2ProducerOutcome::Cancelled,
            Ok(OwnedH2HopCompletion {
                hop: ServerHopOutcome::ConnectionLost,
                ..
            }) => Http2ProducerOutcome::ConnectionLost,
            _ => Http2ProducerOutcome::Failed,
        };
        FunnelItem::ProducedDone { stream_id, outcome }
    } else {
        // No ProducedStart escaped, and the request task and subtree have
        // closed. Only this coordinator can still hold the admission guard.
        let guard = Arc::try_unwrap(guard)
            .unwrap_or_else(|_| unreachable!("closed request retained an unpublished guard"));
        match completion {
            Ok(
                OwnedH2HopCompletion {
                    idle_expired: true, ..
                }
                | OwnedH2HopCompletion {
                    hop: ServerHopOutcome::Ok(OwnedH2Response::HandlerIdleTimeout),
                    ..
                },
            ) => FunnelItem::StreamIdleTimeout { stream_id, guard },
            completion => {
                let response = match completion {
                    Ok(OwnedH2HopCompletion {
                        hop: ServerHopOutcome::Ok(OwnedH2Response::Buffered(response)),
                        ..
                    }) => response,
                    Ok(OwnedH2HopCompletion {
                        hop: ServerHopOutcome::DeadlineExceeded,
                        ..
                    }) => Response::new(
                        503,
                        "Service Unavailable",
                        HTTP_DEADLINE_EXHAUSTED_DIAGNOSTIC.as_bytes().to_vec(),
                    )
                    .into_h2_response(),
                    Ok(OwnedH2HopCompletion {
                        hop:
                            ServerHopOutcome::Cancelled
                            | ServerHopOutcome::ConnectionLost
                            | ServerHopOutcome::Ok(OwnedH2Response::Produced(_)),
                        ..
                    }) => return,
                    Ok(OwnedH2HopCompletion {
                        hop: ServerHopOutcome::Panicked(message),
                        ..
                    }) => {
                        cx.trace(&format!("h2_owned_handler_panicked: {message}"));
                        invalid_h2_response_fallback()
                    }
                    Err(error) => {
                        cx.trace(&format!(
                            "h2_owned_handler_admission_or_close_failed: {error}"
                        ));
                        invalid_h2_response_fallback()
                    }
                    _ => invalid_h2_response_fallback(),
                };
                FunnelItem::Response {
                    stream_id,
                    response,
                    guard,
                    suppress_response_body,
                }
            }
        }
    };
    // The request or coordinator Cx may already be cancelled. Cleanup
    // publication happens only after the retirement barrier above and must not
    // be dropped before releasing `ActiveProducedBody` / `InFlightRequestGuard`.
    if let Ok(permit) = reserve_funnel_cleanup(resp_tx, cx).await {
        if (signal.phase() as u8) < ShutdownPhase::ForceClosing as u8 {
            let _ = permit.try_send(item);
        }
    }
}

/// Reserve a funnel slot for terminal request-cleanup publication after a
/// request retirement barrier has completed.
///
/// The coordinator `Cx` may already be cancelled (for example by explicit
/// service-owner region closure or a streaming input refusal), in which case
/// ordinary `tx.reserve(cx)` would drop `FunnelItem::ProducedDone` /
/// `StreamingDone` and strand `ActiveProducedBody` + `InFlightRequestGuard`.
/// `try_reserve` succeeds immediately without checking cancellation when
/// capacity is open; under backpressure, polling `tx.reserve(cx)` under
/// `cx.masked_poll` waits until capacity opens or the connection funnel closes.
async fn reserve_funnel_cleanup<'a>(
    tx: &'a mpsc::Sender<FunnelItem>,
    cx: &'a Cx,
) -> Result<mpsc::SendPermit<'a, FunnelItem>, mpsc::SendError<()>> {
    match tx.try_reserve() {
        Ok(permit) => return Ok(permit),
        Err(mpsc::SendError::Disconnected(())) => {
            return Err(mpsc::SendError::Disconnected(()));
        }
        Err(mpsc::SendError::Full(()) | mpsc::SendError::Cancelled(())) => {}
    }
    let mut wake_guard = cx.masked_poll_guard();
    let mut reserve = std::pin::pin!(tx.reserve(cx));
    std::future::poll_fn(|task_cx| {
        let (polled, suppressed) = cx.masked_poll(true, || reserve.as_mut().poll(task_cx));
        wake_guard.set_suppressed(suppressed);
        polled
    })
    .await
}

/// Dispatch one complete request to the handler on its own task.
///
/// The spawned task races the handler against force-close (h1 parity) and
/// funnels the response back to the driver together with the in-flight
/// guard. Mapping failures reset the stream rather than killing the
/// connection.
#[allow(clippy::too_many_arguments)]
fn dispatch_h2_request<F, Fut>(
    conn: &mut Connection,
    stream_id: u32,
    headers: Vec<Header>,
    body: impl Into<BufferedRequestBody>,
    trailers: Vec<Header>,
    peer_addr: Option<SocketAddr>,
    handler: &Arc<F>,
    resp_tx: &mpsc::Sender<FunnelItem>,
    shutdown_signal: &ShutdownSignal,
    in_flight_requests: &Arc<AtomicUsize>,
    coordinator_cx: &Cx,
    host_policy: &HostPolicy,
    request_timeout: Option<Duration>,
    request_timeout_header_cap: Option<Duration>,
    request_drain_grace: Duration,
    stream_idle_timeout: Option<Duration>,
    owned_request: bool,
    global_request_limit: usize,
) -> Option<TaskHandle<()>>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = H2DispatchResponse> + Send + 'static,
{
    let BufferedRequestBody { data, charge } = body.into();
    let request = match request_from_h2_parts(headers, data, trailers, peer_addr) {
        Ok(request) => request,
        Err(_) => {
            conn.reset_stream(stream_id, ErrorCode::ProtocolError);
            return None;
        }
    };
    let suppress_response_body = request.method == Method::Head;
    let Some(mut guard) =
        InFlightRequestGuard::try_acquire(in_flight_requests, global_request_limit)
    else {
        conn.reset_stream(stream_id, ErrorCode::RefusedStream);
        return None;
    };
    // Owned dispatch clones this guard into the real body task and retains
    // it through subtree cleanup and response flushing. Do not keep the byte
    // token only in the coordinator: cancellation can outlive that future.
    guard.request_body = charge;
    let handler = Arc::clone(handler);
    let resp_tx = resp_tx.clone();
    let signal = shutdown_signal.clone();
    let host_policy = host_policy.clone();
    let scope = coordinator_cx.scope();
    let spawned = coordinator_cx.spawn_in(&scope, move |cx| async move {
        // br-asupersync-mfqfst M8: enforce the host allow-list BEFORE the
        // handler runs (h1 parity). h2 carries the effective authority in the
        // synthesized `host` header (see `request_from_h2_headers`); a request
        // whose well-formed host isn't allow-listed gets a per-stream 421
        // Misdirected Request (RFC 9113 §9.1.2), and a missing, duplicate or
        // unparseable host gets 400 Bad Request, instead of reaching the
        // handler, eliminating the host-injection attack surface for
        // absolute-URL emission / OAuth redirect_uri / cache-key computation.
        // Unlike h1 (one request per connection -> connection close), h2 is
        // multiplexed, so only the offending stream is answered; the
        // rest of the connection keeps serving.
        if let Err(rejection) =
            validate_host_header(&request.headers, request.version, &host_policy)
        {
            let reject = Response::new(
                rejection.status(),
                rejection.reason(),
                rejection.body().into_bytes(),
            )
            .with_header("content-type", "text/plain; charset=utf-8")
            .into_h2_response();
            if let Ok(permit) = resp_tx.reserve(&cx).await {
                permit.send(FunnelItem::Response {
                    stream_id,
                    response: reject,
                    guard,
                    suppress_response_body,
                });
            }
            return;
        }

        // br-asupersync-mfqfst M8: run the handler inside a server-hop request
        // region so the h2 dispatch path actually has the request budget +
        // deadline + cancel backstop the driver comment promised (h1 parity
        // via `ServerRequestRegion`). The request budget is the connection
        // budget tightened by the configured request timeout and the (opt-in,
        // cap-clamped) client `Request-Timeout` header (meet semantics — it
        // can only tighten, never extend). Owned serving keeps both the
        // handler and a deferred producer in the same admitted child task.
        // Legacy produced serving retains its existing handler lifetime.
        let request_now = cx
            .timer_driver()
            .map_or_else(crate::time::wall_now, |timer| timer.now());
        let base_budget = cx.budget();
        let header_timeout = parse_request_timeout_header(&request.headers);
        let (request_budget, budget_source) = derive_request_budget(
            base_budget,
            request_now,
            request_timeout,
            header_timeout,
            request_timeout_header_cap,
        );

        if owned_request {
            dispatch_owned_h2_response(
                &cx,
                &signal,
                OwnedH2HopConfig {
                    budget: request_budget,
                    started_at: request_now,
                    source: budget_source,
                    drain_grace: request_drain_grace,
                    idle_timeout: stream_idle_timeout,
                },
                handler,
                request,
                stream_id,
                &resp_tx,
                guard,
                suppress_response_body,
            )
            .await;
            return;
        }
        let producer_signal = signal.clone();
        let handler_connection_cx = cx.clone();
        let response = {
            // Erased, so that a crate which names a handler does not have the compiler look
            // for `Send` through the hop and the handler in one go. Returning `impl Future + Send`
            // is not enough: `cargo check` stops there, a build looks through it.
            let handler_future = crate::util::erase_send(async move {
                match ServerRequestRegion::mint("h2", request_budget, request_now) {
                    Some(region) => {
                        // Race the whole hop against ForceClosing so a slow handler
                        // cannot block shutdown (drop is the backstop, h1 parity).
                        let hop = race_force_close(
                            &signal,
                            region.run_with_protocol_drain(
                                budget_source,
                                Some(handler_connection_cx),
                                request_drain_grace,
                                handler(request),
                            ),
                        )
                        .await;
                        match hop {
                            None => None,
                            Some(ServerHopOutcome::Ok(response)) => Some(response),
                            Some(
                                ServerHopOutcome::Cancelled | ServerHopOutcome::ConnectionLost,
                            ) => None,
                            Some(ServerHopOutcome::Panicked(message)) => {
                                // Panic isolation (h1 parity): the connection driver
                                // survives and the stream completes with a 500 instead
                                // of staying active forever.
                                let _ = &message;
                                error!(message = %message, "h2 handler task panicked");
                                Some(H2DispatchResponse::Buffered(
                                    Response::new(500, "Internal Server Error", Vec::new())
                                        .into_h2_response(),
                                ))
                            }
                            Some(ServerHopOutcome::DeadlineExceeded) => {
                                Some(H2DispatchResponse::Buffered(
                                    Response::new(
                                        503,
                                        "Service Unavailable",
                                        HTTP_DEADLINE_EXHAUSTED_DIAGNOSTIC.as_bytes().to_vec(),
                                    )
                                    .into_h2_response(),
                                ))
                            }
                        }
                    }
                    None => {
                        // No runtime installed on this thread: preserve the legacy
                        // direct-call path (force-close race + panic isolation, no
                        // request region).
                        let handler_result = race_force_close(
                            &signal,
                            CatchUnwind {
                                inner: handler(request),
                            },
                        )
                        .await?;
                        match handler_result {
                            Ok(response) => Some(response),
                            Err(payload) => {
                                let message = crate::cx::scope::payload_to_string(&payload);
                                let _ = &message;
                                error!(
                                    message = %message,
                                    "h2 handler task panicked"
                                );
                                Some(H2DispatchResponse::Buffered(
                                    Response::new(500, "Internal Server Error", Vec::new())
                                        .into_h2_response(),
                                ))
                            }
                        }
                    }
                }
            });

            if let Some(timeout) = stream_idle_timeout {
                match crate::time::timeout_at(request_now + timeout, handler_future).await {
                    Ok(response) => response,
                    Err(_) => {
                        if let Ok(permit) = resp_tx.reserve(&cx).await {
                            permit.send(FunnelItem::StreamIdleTimeout { stream_id, guard });
                        }
                        return;
                    }
                }
            } else {
                handler_future.await
            }
        };
        let Some(response) = response else {
            drop(guard);
            return;
        };
        match response {
            H2DispatchResponse::Buffered(response) => {
                if let Ok(permit) = resp_tx.reserve(&cx).await {
                    permit.send(FunnelItem::Response {
                        stream_id,
                        response,
                        guard,
                        suppress_response_body,
                    });
                }
            }
            H2DispatchResponse::Produced(plan) => {
                let validation = if suppress_response_body {
                    validate_h2_produced_head_for_queue(&plan.response)
                } else {
                    validate_h2_produced_response_for_queue(&plan.response)
                };
                if validation.is_err() {
                    if let Ok(permit) = resp_tx.reserve(&cx).await {
                        permit.send(FunnelItem::Response {
                            stream_id,
                            response: invalid_h2_response_fallback(),
                            guard,
                            suppress_response_body,
                        });
                    }
                    return;
                }
                if suppress_response_body {
                    if let Ok(permit) = resp_tx.reserve(&cx).await {
                        permit.send(FunnelItem::Response {
                            stream_id,
                            response: plan.response.into_h2_response(),
                            guard,
                            suppress_response_body: true,
                        });
                    }
                    return;
                }

                let region = ServerRequestRegion::mint_from_connection(
                    "h2-produced",
                    request_budget,
                    request_now,
                    &cx,
                );
                let producer_cx = region.cx().clone();
                let (response, body, sender, producer_factory) = plan.into_parts(&producer_cx);
                let Ok(permit) = resp_tx.reserve(&cx).await else {
                    producer_cx.cancel_with(
                        crate::types::CancelKind::ParentCancelled,
                        Some("HTTP/2 response funnel closed before producer start"),
                    );
                    drop(guard);
                    return;
                };
                let guard = Arc::new(guard);
                let producer_guard = Arc::clone(&guard);
                permit.send(FunnelItem::ProducedStart {
                    stream_id,
                    response,
                    body,
                    cancellation: ProducedCancellationGuard::new(producer_cx.clone()),
                    guard,
                });

                let producer_cx_for_factory = producer_cx.clone();
                let producer =
                    async move { producer_factory(producer_cx_for_factory, sender).await };
                let run = region.run_with_protocol_drain(
                    budget_source,
                    Some(producer_cx.clone()),
                    request_drain_grace,
                    producer,
                );
                let run = forward_h2_producer_cancellation(&cx, &producer_cx, run);
                let outcome = classify_h2_producer_hop(
                    race_force_close(&producer_signal, run).await,
                    &producer_cx,
                );
                if let Ok(permit) = reserve_funnel_cleanup(&resp_tx, &cx).await {
                    permit.send(FunnelItem::ProducedDone { stream_id, outcome });
                }
                drop(producer_guard);
            }
        }
    });
    match spawned {
        Ok(task) => Some(task),
        Err(_) => {
            conn.reset_stream(stream_id, ErrorCode::InternalError);
            None
        }
    }
}

/// Serve one accepted HTTP/2 connection until close, drain completion, or
/// force-close (br-asupersync-eprpk6 increment 2).
///
/// Protocol shape: strip the 24-byte client preface (the sans-I/O
/// [`Connection`] does not consume it), queue the server SETTINGS, then run
/// an event loop multiplexing incoming frames, completed handler responses,
/// and shutdown transitions. Draining uses the D2.3 two-stage GOAWAY: a
/// stage-1 warning immediately, the definitive stage-2 boundary one drain
/// tick later, transport close at
/// [`Connection::graceful_shutdown_complete`].
/// Builds the inbound frame codec for a freshly-accepted connection, setting
/// the decoder's accept limit to this listener's advertised
/// `SETTINGS_MAX_FRAME_SIZE`. A fresh codec otherwise keeps the
/// protocol default (16 KiB), which would reject conformant peer frames sized
/// within a larger advertised limit. `max_frame_size` must be the LOCAL
/// advertised value, never the peer's (br-asupersync-i1r9cw).
/// After peer input on a live request, re-arm its idle deadline while the body
/// can still receive input, and drop it once the request has ended, failed or
/// been abandoned. The timeout bounds a stalled upload; it must not cut a
/// produced response that outlives its request (br-asupersync-yw6j42).
#[cfg(feature = "http2-streaming")]
fn refresh_live_request_idle(
    deadlines: &mut HashMap<u32, Time>,
    incoming: &StreamingRequests,
    stream_id: u32,
    timeout: Option<Duration>,
    time_getter: fn() -> Time,
) {
    match timeout {
        Some(timeout) if incoming.awaits_input(stream_id) => {
            deadlines.insert(stream_id, time_getter() + timeout);
        }
        _ => {
            deadlines.remove(&stream_id);
        }
    }
}

fn frame_codec_for(max_frame_size: u32) -> ListenerFrameCodec {
    let mut codec = ListenerFrameCodec::new();
    codec.set_max_frame_size(max_frame_size);
    codec
}

/// The read buffer holds one frame at the advertised SETTINGS_MAX_FRAME_SIZE
/// (its 9-byte header and a read of what follows), since Framed's default
/// 8 MiB cap would drop a peer for sending a frame the codec accepts.
fn listener_framed<T>(io: T, max_frame_size: u32) -> Framed<T, ListenerFrameCodec> {
    let max_buffer_len = usize::try_from(max_frame_size)
        .unwrap_or(usize::MAX)
        .saturating_add(9 + 64 * 1024)
        .max(crate::codec::framed_read::DEFAULT_MAX_BUFFER_LEN);
    Framed::new(io, frame_codec_for(max_frame_size)).with_max_buffer_len(max_buffer_len)
}

/// The transport for an accepted TCP connection: TLS when the listener has an
/// acceptor (handshake bounded and refused without h2 ALPN), else cleartext.
/// `None` when force-close interrupted the handshake.
async fn h2_tcp_transport(
    task_cx: &Cx,
    socket: H2Socket,
    #[cfg(feature = "tls")] tls_acceptor: Option<TlsAcceptor>,
    shutdown_signal: &ShutdownSignal,
    transport_timeouts: H2TransportTimeouts,
    peer_addr: Option<SocketAddr>,
    stats: &Http2ListenerStats,
) -> io::Result<Option<H2Transport>> {
    #[cfg(feature = "tls")]
    if let Some(acceptor) = tls_acceptor {
        // Handshakes remain in the connection-owned task, so a silent peer
        // cannot block accepting siblings. Dropping a timed-out or cancelled
        // handshake also drops its socket and releases its connection slot.
        let handshake = crate::time::timeout(
            task_cx.now(),
            transport_timeouts.tls_handshake,
            acceptor.accept(socket),
        );
        let tls = match race_force_close(shutdown_signal, handshake).await {
            Some(Ok(result)) => match result {
                Ok(stream) => stream,
                Err(err) => {
                    stats.record_tls_handshake_rejection();
                    debug!(
                        error = %err,
                        peer = ?peer_addr,
                        "HTTP/2 TLS handshake failed; dropping connection"
                    );
                    let _ = (&err, &peer_addr);
                    return Ok(None);
                }
            },
            Some(Err(_)) => {
                stats.record_tls_handshake_rejection();
                task_cx.trace("h2_transport_tls_handshake_deadline_expired");
                debug!(
                    peer = ?peer_addr,
                    "HTTP/2 TLS handshake deadline expired; dropping connection"
                );
                let _ = &peer_addr;
                return Ok(None);
            }
            None => return Ok(None),
        };
        // The acceptor may also serve HTTP/1.1 or allow absent ALPN. This
        // listener only speaks h2 and must reject those outcomes before the
        // preface, SETTINGS, or any request handler can reach the wire.
        if tls.alpn_protocol() != Some(b"h2".as_slice()) {
            stats.record_tls_handshake_rejection();
            debug!(
                peer = ?peer_addr,
                "HTTP/2 TLS requires h2 ALPN negotiation; rejecting connection"
            );
            let _ = &peer_addr;
            // Best-effort close_notify bounded by the handshake deadline
            let mut tls = tls;
            let _ = crate::time::timeout(
                task_cx.now(),
                transport_timeouts.tls_handshake,
                crate::io::AsyncWriteExt::shutdown(&mut tls),
            )
            .await;
            return Ok(None);
        }
        return Ok(Some(H2Transport::Tls(Box::new(tls))));
    }
    #[cfg(not(feature = "tls"))]
    let _ = (
        task_cx,
        shutdown_signal,
        transport_timeouts,
        peer_addr,
        stats,
    );
    Ok(Some(H2Transport::Plain(socket)))
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
async fn serve_h2_connection<F, Fut>(
    stream: H2Accepted,
    #[cfg(feature = "tls")] tls_acceptor: Option<TlsAcceptor>,
    peer_addr: Option<SocketAddr>,
    handler: Arc<F>,
    settings: Settings,
    initial_connection_window_size: u32,
    shutdown_signal: ShutdownSignal,
    in_flight_requests: Arc<AtomicUsize>,
    _runtime: RuntimeHandle,
    max_body_size: usize,
    host_policy: HostPolicy,
    request_timeout: Option<Duration>,
    request_timeout_header_cap: Option<Duration>,
    request_drain_grace: Duration,
    max_requests_per_connection: Option<u64>,
    idle_timeout: Option<Duration>,
    stream_idle_timeout: Option<Duration>,
    time_getter: fn() -> Time,
    owned_request: bool,
    transport_timeouts: H2TransportTimeouts,
    request_limits: H2RequestLimits,
    malformed_header_isolation: bool,
    #[cfg(feature = "http2-streaming")] streaming: Option<StreamingDispatch>,
    stats: Arc<Http2ListenerStats>,
) -> io::Result<()>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = H2DispatchResponse> + Send + 'static,
{
    let task_cx = Cx::current()
        .ok_or_else(|| io::Error::other("h2 connection task requires a runtime Cx"))?;
    let mut stream = match stream {
        H2Accepted::Tcp(stream) => {
            let socket = H2Socket::new(stream);
            let transport = h2_tcp_transport(
                &task_cx,
                socket,
                #[cfg(feature = "tls")]
                tls_acceptor,
                &shutdown_signal,
                transport_timeouts,
                peer_addr,
                &stats,
            )
            .await?;
            let Some(transport) = transport else {
                return Ok(());
            };
            transport
        }
        // `run` refuses TLS on a Unix-domain listener before accepting.
        #[cfg(unix)]
        H2Accepted::Unix(stream) => H2Transport::Unix(H2Socket::new(stream)),
        #[cfg(not(target_arch = "wasm32"))]
        H2Accepted::Handoff(stream) => H2Transport::Handoff(H2Socket::new(stream)),
    };
    let mut request_owners = H2RequestOwners::new(&task_cx).await?;
    #[cfg(feature = "http2-streaming")]
    let mut incoming = streaming
        .map(|dispatch| StreamingRequests::new(dispatch, Arc::clone(&stats.streaming_body_budget)));
    // Tunnels that had ended in both directions when the peer hung up.
    #[cfg(feature = "http2-streaming")]
    let mut ended_tunnels: BTreeMap<u32, ActiveProducedBody> = BTreeMap::new();
    let result = async {
        let mut preface = [0u8; CLIENT_PREFACE.len()];
        let preface_read = crate::time::timeout(
            task_cx.now(),
            transport_timeouts.preface,
            stream.read_exact(&mut preface),
        );
        match race_force_close(&shutdown_signal, preface_read).await {
            Some(Ok(result)) => result?,
            Some(Err(_)) => {
                task_cx.trace("h2_transport_preface_deadline_expired");
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP/2 client preface deadline expired",
                ));
            }
            None => return Ok(()),
        }
        if preface != *CLIENT_PREFACE {
            return Err(io::Error::other("invalid HTTP/2 client preface"));
        }

        // Drive the connection's timeout/rate-limit bookkeeping from the same clock
        // the listener uses, so a virtual-time driver makes h2 deadlines (idle,
        // CONTINUATION, RST-window) deterministic in the lab runtime instead of the
        // connection silently reading the wall clock (br-asupersync-faekxk).
        // Honor this listener's advertised SETTINGS_MAX_FRAME_SIZE as the inbound
        // accept limit. Without this the codec keeps the protocol default (16 KiB)
        // even when the local settings advertise a larger `max_frame_size`, so a
        // conformant peer frame sized within the advertised limit would be wrongly
        // rejected with FRAME_SIZE_ERROR. The accept limit is always the LOCAL
        // advertised value, never the peer's (br-asupersync-i1r9cw).
        let local_max_frame_size = settings.max_frame_size;
        let mut conn = Connection::server_with_time_getter(settings, time_getter);
        conn.set_malformed_header_isolation(malformed_header_isolation);
        #[cfg(feature = "http2-streaming")]
        let extended_connect_enabled = incoming
            .as_ref()
            .is_some_and(StreamingRequests::extended_connect_enabled);
        #[cfg(feature = "http2-streaming")]
        if extended_connect_enabled {
            conn.enable_extended_connect();
        }
        conn.queue_initial_settings();
        conn.set_initial_connection_recv_window(initial_connection_window_size)
            .map_err(io::Error::other)?;
        let mut framed = listener_framed(stream, local_max_frame_size);
        #[cfg(feature = "http2-streaming")]
        if extended_connect_enabled {
            framed.codec_mut().enable_extended_connect();
        }

        let (resp_tx, mut resp_rx) = mpsc::channel::<FunnelItem>(RESPONSE_FUNNEL_CAPACITY);
        // Per-stream request assembly: headers arrive first, DATA accumulates
        // until END_STREAM completes the request.
        let mut pending_requests: HashMap<u32, (Vec<Header>, BufferedRequestBody)> = HashMap::new();
        // Absolute inactivity deadlines for partially received request streams.
        // A deadline is replaced only by actual HEADERS/DATA progress, never by
        // unrelated connection wake-ups.
        let mut pending_stream_idle_deadlines: HashMap<u32, Time> = HashMap::new();
        // Fixed stage-2 GOAWAY deadline, armed once when stage-1 is outstanding.
        let mut finalize_at: Option<Time> = None;
        let mut response_guards: HashMap<u32, Arc<InFlightRequestGuard>> = HashMap::new();
        let mut produced_bodies: BTreeMap<u32, ActiveProducedBody> = BTreeMap::new();
        // Complete requests remain tracked while their handler is in flight so a
        // peer RST cannot disappear in the dispatch -> response-funnel gap.
        let mut dispatched_streams: HashSet<u32> = HashSet::new();
        let mut peer_reset_before_response: HashSet<u32> = HashSet::new();
        let mut produced_poll_after = None;
        let mut read_turn = false;
        let mut associated_pushes: HashMap<u32, Vec<u32>> = HashMap::new();
        // br-asupersync-mfqfst L4: count requests dispatched to the handler on
        // this connection so it can be recycled once the configured budget is
        // reached (see the recycle check at the end of the loop body).
        let mut requests_dispatched: u64 = 0;
        // br-asupersync-mfqfst L4: absolute idle deadline, armed once when the
        // connection becomes fully quiescent and cleared as soon as activity
        // resumes (kept fixed in between so it is not pushed forward by wake-ups).
        let mut idle_at: Option<Time> = None;
        let mut keepalive = transport_timeouts
            .keepalive
            .map(|config| H2KeepaliveState::new(config, h2_driver_now()));
        let mut flow_control_progress = H2FlowControlProgress::new(transport_timeouts.flow_control);

        loop {
            flow_control_progress.retain_live(&conn);
            let flow_timeout = pump_writes_with_body_diagnostics(
                &mut conn,
                &mut framed,
                &pending_requests,
                &dispatched_streams,
                &mut produced_bodies,
                &response_guards,
                &shutdown_signal,
                transport_timeouts.write_policy(),
                Some(&mut flow_control_progress),
            )
            .await?;
            if let Some(stream_id) = flow_timeout {
                reset_flow_control_stream(
                    stream_id,
                    &mut conn,
                    &task_cx,
                    &request_owners,
                    &mut produced_bodies,
                    &mut associated_pushes,
                    #[cfg(feature = "http2-streaming")]
                    &mut incoming,
                );
                // The interrupted pump has not certified a complete flush.
                // Retain every response guard until a subsequent pump does.
                continue;
            }
            release_flushed_response_guards(&conn, &mut response_guards);
            #[cfg(feature = "http2-streaming")]
            if let Some(incoming) = &mut incoming {
                let reset_queued =
                    incoming.after_flush(&mut conn, &response_guards, &produced_bodies);
                pending_stream_idle_deadlines
                    .retain(|stream_id, _| incoming.awaits_input(*stream_id));
                if reset_queued {
                    continue;
                }
            }

            // Do not close the transport while frames remain queued. Flow-control
            // -blocked DATA stays in the connection's pending_ops after
            // pump_writes (its next_frame re-queues it), and neither
            // graceful_shutdown_complete() nor goaway_received() consult it.
            // Closing here would truncate an in-flight response and mis-report
            // the loss as a clean drain. The connection stays open until a
            // WINDOW_UPDATE unblocks the data or the drain supervisor escalates
            // to force-close.
            let can_close = !conn.has_pending_frames()
                && produced_bodies.is_empty()
                && (conn.graceful_shutdown_complete()
                    || (conn.goaway_received()
                        && conn.active_stream_count() == 0
                        && pending_requests.is_empty()));
            #[cfg(feature = "http2-streaming")]
            let can_close = can_close && incoming.as_ref().is_none_or(StreamingRequests::is_empty);
            if can_close {
                let mut close_tracker = crate::http::write_progress::WriteProgressTracker::new();
                bounded_h2_write(
                    &mut framed,
                    &shutdown_signal,
                    transport_timeouts.write_policy(),
                    &mut close_tracker,
                    H2WriteOperation::Close,
                )
                .await?;
                return Ok(());
            }

            let watch_drain = !conn.goaway_sent();
            let now = Cx::current()
                .and_then(|cx| cx.timer_driver())
                .map_or_else(crate::time::wall_now, |timer| timer.now());
            let flow_control_at =
                flow_control_progress.next_deadline(&conn, &response_guards, &produced_bodies, now);
            // Arm the stage-2 finalize deadline once, when the stage-1 GOAWAY is
            // outstanding; keep it fixed across loop iterations so active traffic
            // cannot reset the window.
            if conn.graceful_shutdown_pending() {
                if finalize_at.is_none() {
                    finalize_at = Some(now + DRAIN_SUPERVISION_TICK);
                }
            } else {
                finalize_at = None;
            }
            // br-asupersync-mfqfst L4: arm the idle timeout while the connection is
            // fully quiescent — no active streams, nothing being assembled, no
            // queued frames, not mid-CONTINUATION, and no GOAWAY in flight (the
            // shutdown paths own closing once a GOAWAY is sent). A busy connection
            // never trips it; an idle keep-alive or a client that connects and
            // makes no progress is reclaimed after the configured budget.
            let connection_idle = !conn.goaway_sent()
                && conn.active_stream_count() == 0
                && pending_requests.is_empty()
                && produced_bodies.is_empty()
                && !conn.is_awaiting_continuation()
                && !conn.has_pending_frames();
            #[cfg(feature = "http2-streaming")]
            let connection_idle =
                connection_idle && incoming.as_ref().is_none_or(StreamingRequests::is_empty);
            if let Some(timeout) = idle_timeout.filter(|_| connection_idle) {
                if idle_at.is_none() {
                    idle_at = Some(now + timeout);
                }
            } else {
                idle_at = None;
            }
            // br-asupersync-mfqfst L4: while a header block is mid-CONTINUATION,
            // arm an absolute deadline from the connection's remaining budget so a
            // client that opens the block and goes silent is reclaimed instead of
            // hanging. Recomputed each iteration: as wall time advances the
            // remaining budget shrinks by the same amount, so `now + remaining`
            // stays a stable absolute deadline and collapses to `now` once spent.
            let continuation_at = conn
                .continuation_timeout_remaining()
                .map(|remaining| now + remaining);
            let stream_idle_at = pending_stream_idle_deadlines
                .iter()
                .min_by_key(|(stream_id, deadline)| (**deadline, **stream_id))
                .map(|(stream_id, deadline)| (*stream_id, *deadline));
            let produced_failure_at = produced_bodies
                .iter()
                .filter_map(|(stream_id, state)| {
                    state
                        .failure_drain_deadline
                        .map(|deadline| (*stream_id, deadline))
                })
                .min_by_key(|(stream_id, deadline)| (*deadline, *stream_id));
            let event = next_driver_event(
                &mut framed,
                &mut resp_rx,
                #[cfg(not(feature = "http2-streaming"))]
                &conn,
                #[cfg(feature = "http2-streaming")]
                &mut conn,
                #[cfg(feature = "http2-streaming")]
                &mut incoming,
                &mut produced_bodies,
                &mut produced_poll_after,
                &mut read_turn,
                &task_cx,
                &shutdown_signal,
                watch_drain,
                finalize_at,
                idle_at,
                keepalive.as_ref().map(H2KeepaliveState::deadline),
                continuation_at,
                stream_idle_at,
                produced_failure_at,
                flow_control_at,
                &mut request_owners,
            )
            .await;
            if let (Some(state), DriverEvent::Frame(Some(Ok(_)))) = (&mut keepalive, &event) {
                state.frame_read(h2_driver_now());
            }

            match event {
                DriverEvent::RequestRetired(stream_id, result) => {
                    request_owners.remove_completed(stream_id);
                    peer_reset_before_response.remove(&stream_id);
                    // The funnel is polled before terminal handles, so a
                    // successful response has already removed this marker.
                    // A cancelled coordinator that publishes no response must
                    // still retire the stream and its bookkeeping.
                    if dispatched_streams.remove(&stream_id) {
                        let code = if matches!(&result, Err(JoinError::Panicked(_))) {
                            ErrorCode::InternalError
                        } else {
                            ErrorCode::Cancel
                        };
                        conn.reset_stream(stream_id, code);
                    }
                    if let Err(error) = result {
                        task_cx.trace(&format!("h2_request_coordinator_terminal: {error:?}"));
                    }
                }
                #[cfg(feature = "http2-streaming")]
                DriverEvent::StreamingProgress => {
                    // Returned credit lets a peer send again: its stalled-upload
                    // clock restarts from now.
                    #[cfg(feature = "http2-streaming")]
                    if let Some(incoming) = &mut incoming {
                        for stream_id in incoming.take_credit_released() {
                            refresh_live_request_idle(
                                &mut pending_stream_idle_deadlines,
                                incoming,
                                stream_id,
                                stream_idle_timeout,
                                time_getter,
                            );
                        }
                    }
                }
                DriverEvent::ForceClose => {
                    // Escalation: drop the transport; spawned handler hops are
                    // raced against ForceClosing and request-region teardown is
                    // the cancellation backstop (h1 parity).
                    cancel_all_produced_bodies(
                        &mut produced_bodies,
                        "HTTP/2 connection force-closed",
                    );
                    return Ok(());
                }
                DriverEvent::DrainRequested => {
                    conn.begin_graceful_shutdown(crate::bytes::Bytes::from_static(
                        b"server draining",
                    ));
                }
                DriverEvent::FinalizeTick => {
                    conn.finalize_graceful_shutdown(crate::bytes::Bytes::new());
                }
                DriverEvent::IdleTimeout => {
                    // br-asupersync-mfqfst L4: the connection has been fully
                    // quiescent past the idle budget (it is only armed when no
                    // stream is active and nothing is queued), so a NO_ERROR
                    // GOAWAY + close strands no in-flight work. h1 parity with
                    // the keep-alive idle timeout.
                    conn.goaway(
                        ErrorCode::NoError,
                        crate::bytes::Bytes::from_static(b"idle timeout"),
                    );
                    let _ = pump_writes_with_body_diagnostics(
                        &mut conn,
                        &mut framed,
                        &pending_requests,
                        &dispatched_streams,
                        &mut produced_bodies,
                        &response_guards,
                        &shutdown_signal,
                        transport_timeouts.write_policy(),
                        None,
                    )
                    .await?;
                    let mut close_tracker =
                        crate::http::write_progress::WriteProgressTracker::new();
                    let _ = bounded_h2_write(
                        &mut framed,
                        &shutdown_signal,
                        transport_timeouts.write_policy(),
                        &mut close_tracker,
                        H2WriteOperation::Close,
                    )
                    .await;
                    cancel_all_produced_bodies(
                        &mut produced_bodies,
                        "HTTP/2 connection idle timeout",
                    );
                    return Ok(());
                }
                DriverEvent::KeepaliveDue => {
                    let Some(state) = &mut keepalive else {
                        continue;
                    };
                    if state.ping_sent_at.is_some() {
                        // No frame at all since the PING: the client is gone.
                        // Drop the transport, as gRPC servers do; a GOAWAY
                        // would only wait on a peer that does not read.
                        task_cx.trace("h2_keepalive_timeout");
                        cancel_all_produced_bodies(
                            &mut produced_bodies,
                            "HTTP/2 keepalive PING not answered",
                        );
                        return Ok(());
                    }
                    state.pings_sent += 1;
                    let mut ping_tracker = crate::http::write_progress::WriteProgressTracker::new();
                    bounded_h2_write(
                        &mut framed,
                        &shutdown_signal,
                        transport_timeouts.write_policy(),
                        &mut ping_tracker,
                        H2WriteOperation::Ready,
                    )
                    .await?;
                    framed
                        .start_send(Frame::Ping(PingFrame::new(state.pings_sent.to_be_bytes())))
                        .map_err(io::Error::other)?;
                    // The timeout runs from the write: the next pump flushes it.
                    state.ping_sent_at = Some(h2_driver_now());
                }
                DriverEvent::ContinuationTimeout => {
                    // br-asupersync-mfqfst L4: a header block was left incomplete
                    // past the CONTINUATION budget with no further frame. RFC 9113
                    // §6.10 treats a broken CONTINUATION sequence as a connection
                    // PROTOCOL_ERROR, so GOAWAY + close (matching the on-arrival
                    // check in Connection::check_continuation_timeout).
                    conn.goaway(
                        ErrorCode::ProtocolError,
                        crate::bytes::Bytes::from_static(b"CONTINUATION timeout"),
                    );
                    let _ = pump_writes_with_body_diagnostics(
                        &mut conn,
                        &mut framed,
                        &pending_requests,
                        &dispatched_streams,
                        &mut produced_bodies,
                        &response_guards,
                        &shutdown_signal,
                        transport_timeouts.write_policy(),
                        None,
                    )
                    .await?;
                    let mut close_tracker =
                        crate::http::write_progress::WriteProgressTracker::new();
                    let _ = bounded_h2_write(
                        &mut framed,
                        &shutdown_signal,
                        transport_timeouts.write_policy(),
                        &mut close_tracker,
                        H2WriteOperation::Close,
                    )
                    .await;
                    cancel_all_produced_bodies(&mut produced_bodies, "HTTP/2 CONTINUATION timeout");
                    return Ok(());
                }
                DriverEvent::StreamIdleTimeout(stream_id) => {
                    // The timeout bounds a stalled upload. A peer whose stream
                    // credit is spent cannot send: a handler that has not read
                    // its body holds the upload, so the clock waits for credit.
                    #[cfg(feature = "http2-streaming")]
                    if let Some(incoming) = &incoming
                        && incoming.awaits_input(stream_id)
                        && conn
                            .stream(stream_id)
                            .is_some_and(|stream| stream.recv_window() <= 0)
                    {
                        refresh_live_request_idle(
                            &mut pending_stream_idle_deadlines,
                            incoming,
                            stream_id,
                            stream_idle_timeout,
                            time_getter,
                        );
                        continue;
                    }
                    #[cfg(feature = "http2-streaming")]
                    if let Some(incoming) = &mut incoming {
                        incoming.fail(
                            stream_id,
                            crate::http::h1::stream::IncomingBodyError::Cancelled {
                                kind: CancelKind::Timeout,
                            },
                        );
                    }
                    record_h2_body_diagnostic_code(
                        stream_id,
                        WebBodyDiagnostic::Timeout.code(),
                        "pending request body exceeded its stream idle timeout",
                    );
                    pending_stream_idle_deadlines.remove(&stream_id);
                    pending_requests.remove(&stream_id);
                    conn.reset_stream(stream_id, ErrorCode::Cancel);
                    cancel_produced_body(
                        &mut produced_bodies,
                        stream_id,
                        "HTTP/2 produced response stream idle timeout",
                    );
                    reset_associated_pushes(&mut conn, &mut associated_pushes, stream_id);
                }
                DriverEvent::ProducedDrainTimeout(stream_id) => {
                    match produced_bodies
                        .get(&stream_id)
                        .and_then(|state| state.producer_outcome)
                    {
                        Some(Http2ProducerOutcome::Failed) => record_h2_body_diagnostic(
                            stream_id,
                            WebBodyDiagnostic::ResponseProducerFailure,
                            "failed producer exceeded its bounded drain grace",
                        ),
                        Some(Http2ProducerOutcome::DeadlineExceeded) => {
                            record_h2_body_diagnostic_code(
                                stream_id,
                                "ASUP-E501",
                                "deadline-exhausted producer exceeded its bounded drain grace",
                            );
                        }
                        Some(Http2ProducerOutcome::ConnectionLost) => record_h2_body_diagnostic(
                            stream_id,
                            WebBodyDiagnostic::ClientAbort,
                            "connection-lost producer exceeded its bounded drain grace",
                        ),
                        Some(
                            Http2ProducerOutcome::Cancelled | Http2ProducerOutcome::Finished { .. },
                        )
                        | None => {}
                    }
                    conn.reset_stream(stream_id, ErrorCode::Cancel);
                    cancel_produced_body(
                        &mut produced_bodies,
                        stream_id,
                        "HTTP/2 produced response exceeded failure drain grace",
                    );
                }
                DriverEvent::FlowControlTimeout(stream_id) => {
                    reset_flow_control_stream(
                        stream_id,
                        &mut conn,
                        &task_cx,
                        &request_owners,
                        &mut produced_bodies,
                        &mut associated_pushes,
                        #[cfg(feature = "http2-streaming")]
                        &mut incoming,
                    );
                }
                DriverEvent::Frame(None) => {
                    // Peer closed the transport. A tunnel that had already
                    // ended in both directions loses nothing by that: its
                    // request may still return and clean up.
                    #[cfg(feature = "http2-streaming")]
                    if let Some(incoming) = &incoming {
                        let ended: Vec<u32> = produced_bodies
                            .iter()
                            .filter(|(stream_id, state)| {
                                state.cancellation.half_closed
                                    && incoming.input_ended(**stream_id)
                                    && !conn.has_pending_frames_for_stream(**stream_id)
                            })
                            .map(|(stream_id, _)| *stream_id)
                            .collect();
                        for stream_id in ended {
                            if let Some(state) = produced_bodies.remove(&stream_id) {
                                ended_tunnels.insert(stream_id, state);
                            }
                        }
                    }
                    for stream_id in pending_requests.keys().copied() {
                        record_h2_body_diagnostic(
                            stream_id,
                            WebBodyDiagnostic::ClientAbort,
                            "peer closed the HTTP/2 connection with a pending request body",
                        );
                    }
                    for stream_id in dispatched_streams.iter().copied() {
                        record_h2_body_diagnostic(
                            stream_id,
                            WebBodyDiagnostic::ClientAbort,
                            "peer closed the HTTP/2 connection while the handler was in flight",
                        );
                    }
                    for stream_id in produced_bodies.keys().copied() {
                        record_h2_body_diagnostic(
                            stream_id,
                            WebBodyDiagnostic::ClientAbort,
                            "peer closed the HTTP/2 connection",
                        );
                    }
                    cancel_all_produced_bodies(
                        &mut produced_bodies,
                        "HTTP/2 peer closed the connection",
                    );
                    return Ok(());
                }
                DriverEvent::Frame(Some(Err(decode_error))) => {
                    conn.goaway(decode_error.code, crate::bytes::Bytes::new());
                    let _ = pump_writes_with_body_diagnostics(
                        &mut conn,
                        &mut framed,
                        &pending_requests,
                        &dispatched_streams,
                        &mut produced_bodies,
                        &response_guards,
                        &shutdown_signal,
                        transport_timeouts.write_policy(),
                        None,
                    )
                    .await?;
                    let mut close_tracker =
                        crate::http::write_progress::WriteProgressTracker::new();
                    let _ = bounded_h2_write(
                        &mut framed,
                        &shutdown_signal,
                        transport_timeouts.write_policy(),
                        &mut close_tracker,
                        H2WriteOperation::Close,
                    )
                    .await;
                    cancel_all_produced_bodies(&mut produced_bodies, "HTTP/2 frame decode failed");
                    return Err(io::Error::other(decode_error));
                }
                DriverEvent::Frame(Some(Ok(frame))) => match conn.process_decoded_frame(frame) {
                    Err(protocol_error) => {
                        // Stream-scoped errors (RFC 9113 §5.4.2) reset only the
                        // offending stream; tearing down the whole multiplexed
                        // connection would kill every other in-flight request
                        // (e.g. a single malformed header block, a stream-level
                        // flow-control error, or the routine race of client DATA
                        // arriving after the server reset a stream).
                        if let Some(stream_id) = protocol_error.stream_id {
                            #[cfg(feature = "http2-streaming")]
                            if let Some(incoming) = &mut incoming {
                                incoming.fail(
                                    stream_id,
                                    crate::http::h1::stream::IncomingBodyError::BadHeader,
                                );
                            }
                            conn.reset_stream(stream_id, protocol_error.code);
                            request_owners.cancel(
                                stream_id,
                                h2_request_cancel_reason(&task_cx, CancelKind::ParentCancelled),
                            );
                            pending_requests.remove(&stream_id);
                            pending_stream_idle_deadlines.remove(&stream_id);
                            cancel_produced_body(
                                &mut produced_bodies,
                                stream_id,
                                "HTTP/2 stream protocol error",
                            );
                            reset_associated_pushes(&mut conn, &mut associated_pushes, stream_id);
                        } else {
                            conn.goaway(protocol_error.code, crate::bytes::Bytes::new());
                            let _ = pump_writes_with_body_diagnostics(
                                &mut conn,
                                &mut framed,
                                &pending_requests,
                                &dispatched_streams,
                                &mut produced_bodies,
                                &response_guards,
                                &shutdown_signal,
                                transport_timeouts.write_policy(),
                                None,
                            )
                            .await?;
                            let mut close_tracker =
                                crate::http::write_progress::WriteProgressTracker::new();
                            let _ = bounded_h2_write(
                                &mut framed,
                                &shutdown_signal,
                                transport_timeouts.write_policy(),
                                &mut close_tracker,
                                H2WriteOperation::Close,
                            )
                            .await;
                            cancel_all_produced_bodies(
                                &mut produced_bodies,
                                "HTTP/2 connection protocol error",
                            );
                            return Err(io::Error::other(protocol_error));
                        }
                    }
                    Ok(Some(ReceivedFrame::Headers {
                        stream_id,
                        headers,
                        end_stream,
                    })) => {
                        #[cfg(feature = "http2-streaming")]
                        if let Some(incoming) = &mut incoming {
                            if incoming.contains(stream_id) {
                                incoming.trailers(stream_id, headers, end_stream, &mut conn);
                                refresh_live_request_idle(
                                    &mut pending_stream_idle_deadlines,
                                    incoming,
                                    stream_id,
                                    stream_idle_timeout,
                                    time_getter,
                                );
                            } else if incoming.admit(
                                &mut conn,
                                stream_id,
                                headers,
                                end_stream,
                                peer_addr,
                                &resp_tx,
                                &shutdown_signal,
                                &in_flight_requests,
                                &_runtime,
                                owned_request.then_some(request_owners.cx()),
                                &mut response_guards,
                                request_limits,
                            ) {
                                dispatched_streams.insert(stream_id);
                                requests_dispatched = requests_dispatched.saturating_add(1);
                                refresh_live_request_idle(
                                    &mut pending_stream_idle_deadlines,
                                    incoming,
                                    stream_id,
                                    stream_idle_timeout,
                                    time_getter,
                                );
                            }
                            if !conn.goaway_sent()
                                && max_requests_per_connection
                                    .is_some_and(|max| requests_dispatched >= max)
                            {
                                conn.begin_graceful_shutdown(crate::bytes::Bytes::from_static(
                                    b"max requests per connection reached",
                                ));
                            }
                            continue;
                        }
                        if let Some((req_headers, req_body)) = pending_requests.remove(&stream_id) {
                            pending_stream_idle_deadlines.remove(&stream_id);
                            // A second HEADERS block on a stream already
                            // assembling a body is request trailers (RFC 9113
                            // §8.1; the connection enforces trailers carry
                            // END_STREAM). The buffered request is now complete;
                            // dispatch it with the trailer block kept separate on
                            // the shared Request type for protocol adapters.
                            if request_owners.len() >= request_limits.connection {
                                conn.reset_stream(stream_id, ErrorCode::RefusedStream);
                            } else if let Some(task) = dispatch_h2_request(
                                &mut conn,
                                stream_id,
                                req_headers,
                                req_body,
                                headers,
                                peer_addr,
                                &handler,
                                &resp_tx,
                                &shutdown_signal,
                                &in_flight_requests,
                                request_owners.cx(),
                                &host_policy,
                                request_timeout,
                                request_timeout_header_cap,
                                request_drain_grace,
                                stream_idle_timeout,
                                owned_request,
                                request_limits.global,
                            ) {
                                request_owners.insert(stream_id, task);
                                dispatched_streams.insert(stream_id);
                                requests_dispatched = requests_dispatched.saturating_add(1);
                            }
                        } else if end_stream {
                            if request_owners.len() >= request_limits.connection {
                                conn.reset_stream(stream_id, ErrorCode::RefusedStream);
                            } else if let Some(task) = dispatch_h2_request(
                                &mut conn,
                                stream_id,
                                headers,
                                BufferedRequestBody::new(Arc::clone(&stats.body_budget)),
                                Vec::new(),
                                peer_addr,
                                &handler,
                                &resp_tx,
                                &shutdown_signal,
                                &in_flight_requests,
                                request_owners.cx(),
                                &host_policy,
                                request_timeout,
                                request_timeout_header_cap,
                                request_drain_grace,
                                stream_idle_timeout,
                                owned_request,
                                request_limits.global,
                            ) {
                                request_owners.insert(stream_id, task);
                                dispatched_streams.insert(stream_id);
                                requests_dispatched = requests_dispatched.saturating_add(1);
                            }
                        } else {
                            pending_requests.insert(
                                stream_id,
                                (
                                    headers,
                                    BufferedRequestBody::new(Arc::clone(&stats.body_budget)),
                                ),
                            );
                            // Stream reclamation is opt-in. The connection idle
                            // budget applies only once all streams are quiescent;
                            // it must not override an explicitly disabled stream timer.
                            if let Some(timeout) = stream_idle_timeout {
                                pending_stream_idle_deadlines
                                    .insert(stream_id, (time_getter)() + timeout);
                            }
                        }
                    }
                    Ok(Some(ReceivedFrame::Data {
                        stream_id,
                        data,
                        end_stream,
                    })) => {
                        #[cfg(feature = "http2-streaming")]
                        if let Some(incoming) = &mut incoming {
                            incoming.data(stream_id, data, end_stream, &mut conn);
                            refresh_live_request_idle(
                                &mut pending_stream_idle_deadlines,
                                incoming,
                                stream_id,
                                stream_idle_timeout,
                                time_getter,
                            );
                            continue;
                        }
                        // Bytes buffered for every partially received request on
                        // this connection, computed before the stream's own entry
                        // is borrowed below.
                        let pending_body_total: usize =
                            pending_requests.values().map(|(_, body)| body.len()).sum();
                        if let Some((_, body)) = pending_requests.get_mut(&stream_id) {
                            // Progress re-arms the configured per-stream deadline.
                            if let Some(timeout) = stream_idle_timeout {
                                pending_stream_idle_deadlines
                                    .insert(stream_id, (time_getter)() + timeout);
                            }
                            if body.len().saturating_add(data.len()) > max_body_size
                                || pending_body_total.saturating_add(data.len())
                                    > connection_pending_body_cap(max_body_size)
                                || !body.try_extend_from_slice(&data)
                            {
                                // Bound request buffering per stream AND per
                                // connection: HTTP/2 flow control auto-replenishes
                                // windows, so without the per-stream cap one
                                // stream could buffer unbounded bytes, and without
                                // the connection cap one peer could park
                                // max_concurrent_streams bodies just under the
                                // stream cap (256 x 16 MiB by default) for as
                                // long as it keeps the connection open. The shared
                                // listener charge additionally spans connections
                                // and executing handlers. Acquire it before Vec
                                // growth; refuse only this stream and release its
                                // partial body's charge on any admission failure.
                                conn.reset_stream(stream_id, ErrorCode::EnhanceYourCalm);
                                pending_requests.remove(&stream_id);
                                pending_stream_idle_deadlines.remove(&stream_id);
                            } else if end_stream {
                                let (headers, body) = pending_requests
                                    .remove(&stream_id)
                                    .expect("pending request present");
                                pending_stream_idle_deadlines.remove(&stream_id);
                                if request_owners.len() >= request_limits.connection {
                                    conn.reset_stream(stream_id, ErrorCode::RefusedStream);
                                } else if let Some(task) = dispatch_h2_request(
                                    &mut conn,
                                    stream_id,
                                    headers,
                                    body,
                                    Vec::new(),
                                    peer_addr,
                                    &handler,
                                    &resp_tx,
                                    &shutdown_signal,
                                    &in_flight_requests,
                                    request_owners.cx(),
                                    &host_policy,
                                    request_timeout,
                                    request_timeout_header_cap,
                                    request_drain_grace,
                                    stream_idle_timeout,
                                    owned_request,
                                    request_limits.global,
                                ) {
                                    request_owners.insert(stream_id, task);
                                    dispatched_streams.insert(stream_id);
                                    requests_dispatched = requests_dispatched.saturating_add(1);
                                }
                            }
                        }
                    }
                    Ok(Some(ReceivedFrame::Reset { stream_id, .. })) => {
                        request_owners.cancel(
                            stream_id,
                            h2_request_cancel_reason(&task_cx, CancelKind::ParentCancelled),
                        );
                        #[cfg(feature = "http2-streaming")]
                        if let Some(incoming) = &mut incoming {
                            incoming.fail(
                                stream_id,
                                crate::http::h1::stream::IncomingBodyError::ClientAborted,
                            );
                        }
                        let dispatched = mark_h2_peer_reset_before_response(
                            &mut dispatched_streams,
                            &mut peer_reset_before_response,
                            stream_id,
                        );
                        if pending_requests.contains_key(&stream_id)
                            || dispatched
                            || produced_bodies.contains_key(&stream_id)
                        {
                            record_h2_body_diagnostic(
                                stream_id,
                                WebBodyDiagnostic::ClientAbort,
                                "peer reset the request/response body stream",
                            );
                        }
                        pending_requests.remove(&stream_id);
                        pending_stream_idle_deadlines.remove(&stream_id);
                        cancel_produced_body(
                            &mut produced_bodies,
                            stream_id,
                            "HTTP/2 peer reset the produced response stream",
                        );
                        reset_associated_pushes(&mut conn, &mut associated_pushes, stream_id);
                    }
                    Ok(_) => {}
                },
                DriverEvent::ProducedBody(event) => match event {
                    ProducedBodyEvent::InitialHeaders { stream_id, headers } => {
                        let Some(state) = produced_bodies.get_mut(&stream_id) else {
                            continue;
                        };
                        let Some(mut response) = state.pending_initial_response.take() else {
                            continue;
                        };
                        let reset_code = state.cancellation.reset_code();
                        let queued = headers
                            .map_err(|_| {
                                H2Error::connection(
                                    ErrorCode::InternalError,
                                    "produced response initial headers were not published",
                                )
                            })
                            .and_then(|headers| {
                                for (name, value) in headers.iter() {
                                    let value = value.to_str().map_err(|_| {
                                        H2Error::connection(
                                            ErrorCode::InternalError,
                                            "invalid produced response initial header value",
                                        )
                                    })?;
                                    response
                                        .headers
                                        .push((name.as_str().to_owned(), value.to_owned()));
                                }
                                state.cancellation.validate_response(&response)?;
                                conn.send_headers(
                                    stream_id,
                                    h2_headers_from_response(&response)?,
                                    false,
                                )
                            });
                        if queued.is_err() {
                            record_h2_body_diagnostic(
                                stream_id,
                                WebBodyDiagnostic::ResponseProducerFailure,
                                "produced response initial headers could not be queued",
                            );
                            conn.reset_stream(stream_id, reset_code);
                            cancel_produced_body(
                                &mut produced_bodies,
                                stream_id,
                                "HTTP/2 produced response initial headers failed",
                            );
                        }
                    }
                    ProducedBodyEvent::Frame {
                        stream_id,
                        frame: Ok(BodyFrame::Data(data)),
                    } => {
                        let data = data.into_inner();
                        let data_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
                        let Some(state) = produced_bodies.get_mut(&stream_id) else {
                            continue;
                        };
                        let reset_code = state.cancellation.reset_code();
                        let Some(emitted_bytes) = state.emitted_bytes.checked_add(data_len) else {
                            record_h2_body_diagnostic(
                                stream_id,
                                WebBodyDiagnostic::ResponseProducerFailure,
                                "produced response byte accounting overflowed",
                            );
                            conn.reset_stream(stream_id, reset_code);
                            cancel_produced_body(
                                &mut produced_bodies,
                                stream_id,
                                "HTTP/2 produced response byte count overflowed",
                            );
                            continue;
                        };
                        if state
                            .cancellation
                            .connect_limit
                            .is_some_and(|limit| emitted_bytes > limit)
                        {
                            conn.reset_stream(stream_id, reset_code);
                            cancel_produced_body(
                                &mut produced_bodies,
                                stream_id,
                                "HTTP/2 CONNECT output exceeded its lifetime DATA limit",
                            );
                            continue;
                        }
                        state.emitted_bytes = emitted_bytes;
                        if conn.send_data(stream_id, data, false).is_err() {
                            record_h2_body_diagnostic(
                                stream_id,
                                WebBodyDiagnostic::ResponseProducerFailure,
                                "produced DATA could not be queued",
                            );
                            conn.reset_stream(stream_id, reset_code);
                            cancel_produced_body(
                                &mut produced_bodies,
                                stream_id,
                                "HTTP/2 produced DATA could not be queued",
                            );
                        } else {
                            finalize_produced_body_if_ready(
                                &mut conn,
                                stream_id,
                                &mut produced_bodies,
                                &mut response_guards,
                            );
                        }
                    }
                    ProducedBodyEvent::Frame {
                        stream_id,
                        frame: Ok(BodyFrame::Trailers(trailers)),
                    } => {
                        let Some(state) = produced_bodies.get_mut(&stream_id) else {
                            continue;
                        };
                        let reset_code = state.cancellation.reset_code();
                        if state.cancellation.connect_limit.is_some()
                            || state.pending_trailers.replace(trailers).is_some()
                            || state.body_eof
                        {
                            record_h2_body_diagnostic(
                                stream_id,
                                WebBodyDiagnostic::ResponseProducerFailure,
                                "produced response emitted duplicate terminal frames",
                            );
                            conn.reset_stream(stream_id, reset_code);
                            cancel_produced_body(
                                &mut produced_bodies,
                                stream_id,
                                "HTTP/2 produced response emitted duplicate terminal frames",
                            );
                        } else {
                            finalize_produced_body_if_ready(
                                &mut conn,
                                stream_id,
                                &mut produced_bodies,
                                &mut response_guards,
                            );
                        }
                    }
                    ProducedBodyEvent::Frame {
                        stream_id,
                        frame: Err(HttpError::BodyCancelled),
                    } => {
                        // The authoritative producer task owns cancellation-cause
                        // classification. Keep the stream pending until its
                        // ProducedDone outcome arrives instead of overwriting a
                        // deadline or peer-reset acknowledgement with E510.
                        if let Some(state) = produced_bodies.get_mut(&stream_id) {
                            state.body_eof = true;
                            state.receive = ProducedReceive::Cancelled;
                        }
                        finalize_produced_body_if_ready(
                            &mut conn,
                            stream_id,
                            &mut produced_bodies,
                            &mut response_guards,
                        );
                    }
                    ProducedBodyEvent::Frame {
                        stream_id,
                        frame: Err(_),
                    } => {
                        record_h2_body_diagnostic(
                            stream_id,
                            WebBodyDiagnostic::ResponseProducerFailure,
                            "produced response body yielded an error frame",
                        );
                        if let Some(state) = produced_bodies.get_mut(&stream_id) {
                            state.producer_outcome = Some(Http2ProducerOutcome::Failed);
                            state.body_eof = true;
                        }
                        finalize_produced_body_if_ready(
                            &mut conn,
                            stream_id,
                            &mut produced_bodies,
                            &mut response_guards,
                        );
                    }
                    ProducedBodyEvent::Eof { stream_id } => {
                        if let Some(state) = produced_bodies.get_mut(&stream_id) {
                            state.body_eof = true;
                        }
                        finalize_produced_body_if_ready(
                            &mut conn,
                            stream_id,
                            &mut produced_bodies,
                            &mut response_guards,
                        );
                    }
                },
                DriverEvent::Response(item) => match item {
                    #[cfg(feature = "http2-streaming")]
                    FunnelItem::StreamingDone {
                        stream_id,
                        response,
                        guard,
                        suppress_response_body,
                    } => {
                        dispatched_streams.remove(&stream_id);
                        pending_stream_idle_deadlines.remove(&stream_id);
                        let peer_reset = peer_reset_before_response.remove(&stream_id);
                        let accepted = std::future::poll_fn(|poll_cx| {
                            Poll::Ready(incoming.as_mut().is_some_and(|incoming| {
                                incoming.complete(stream_id, &mut conn, poll_cx)
                            }))
                        })
                        .await;
                        if accepted && !peer_reset {
                            if let Some(response) = response {
                                let outcomes = queue_h2_response_with_shared_guard(
                                    &mut conn,
                                    stream_id,
                                    response,
                                    guard,
                                    suppress_response_body,
                                    &mut response_guards,
                                );
                                record_promised_pushes(&mut associated_pushes, &outcomes);
                            } else {
                                conn.reset_stream(stream_id, ErrorCode::Cancel);
                            }
                        }
                    }
                    FunnelItem::Response {
                        stream_id,
                        response,
                        guard,
                        suppress_response_body,
                    } => {
                        dispatched_streams.remove(&stream_id);
                        if peer_reset_before_response.remove(&stream_id) {
                            drop(guard);
                            continue;
                        }
                        let outcomes = queue_h2_response(
                            &mut conn,
                            stream_id,
                            response,
                            guard,
                            suppress_response_body,
                            &mut response_guards,
                        );
                        record_promised_pushes(&mut associated_pushes, &outcomes);
                    }
                    FunnelItem::ProducedStart {
                        stream_id,
                        response,
                        body,
                        mut cancellation,
                        guard,
                    } => {
                        dispatched_streams.remove(&stream_id);
                        if peer_reset_before_response.remove(&stream_id) {
                            cancellation.cancel("HTTP/2 peer reset before produced response start");
                            drop(guard);
                            continue;
                        }
                        let writable = conn.stream(stream_id).is_some_and(|stream| {
                            stream.error_code().is_none() && stream.state().can_send()
                        });
                        if !writable
                            || produced_bodies.contains_key(&stream_id)
                            || cancellation.validate_response(&response).is_err()
                        {
                            record_h2_body_diagnostic(
                                stream_id,
                                WebBodyDiagnostic::ResponseProducerFailure,
                                "produced response could not start on a writable stream",
                            );
                            cancellation.cancel("HTTP/2 produced response could not start");
                            conn.reset_stream(stream_id, cancellation.reset_code());
                            drop(guard);
                            continue;
                        }
                        let pending_initial_response = if body.has_deferred_initial_headers() {
                            Some(response)
                        } else {
                            let headers = h2_headers_from_response(&response)
                                .expect("validated produced response head must encode");
                            if conn.send_headers(stream_id, headers, false).is_err() {
                                record_h2_body_diagnostic(
                                    stream_id,
                                    WebBodyDiagnostic::ResponseProducerFailure,
                                    "produced response headers could not be queued",
                                );
                                cancellation
                                    .cancel("HTTP/2 produced response headers could not be queued");
                                conn.reset_stream(stream_id, cancellation.reset_code());
                                drop(guard);
                                continue;
                            }
                            None
                        };
                        let previous = produced_bodies.insert(
                            stream_id,
                            ActiveProducedBody {
                                body,
                                pending_initial_response,
                                cancellation,
                                guard: Some(guard),
                                producer_outcome: None,
                                emitted_bytes: 0,
                                body_eof: false,
                                pending_trailers: None,
                                failure_drain_deadline: None,
                                receive: ProducedReceive::Live,
                            },
                        );
                        debug_assert!(previous.is_none());
                    }
                    FunnelItem::ProducedDone { stream_id, outcome } => {
                        #[cfg(feature = "http2-streaming")]
                        if let Some(incoming) = &mut incoming
                            && incoming.contains(stream_id)
                        {
                            // The live-body coordinator publishes this only
                            // after its admitted child, descendants, and
                            // finalizers have actually closed. Retain ingress
                            // reservation until that terminal publication.
                            dispatched_streams.remove(&stream_id);
                            pending_stream_idle_deadlines.remove(&stream_id);
                            let peer_reset = peer_reset_before_response.remove(&stream_id);
                            let accepted = std::future::poll_fn(|poll_cx| {
                                Poll::Ready(incoming.complete(stream_id, &mut conn, poll_cx))
                            })
                            .await;
                            if !accepted || peer_reset {
                                cancel_produced_body(
                                    &mut produced_bodies,
                                    stream_id,
                                    "HTTP/2 live request retired before produced completion",
                                );
                            }
                        }
                        if let Some(state) = produced_bodies.get_mut(&stream_id) {
                            if let Some((code, cause)) = h2_producer_outcome_diagnostic(outcome) {
                                record_h2_body_diagnostic_code(stream_id, code, cause);
                            }
                            if state.producer_outcome.replace(outcome).is_some() {
                                record_h2_body_diagnostic(
                                    stream_id,
                                    WebBodyDiagnostic::ResponseProducerFailure,
                                    "response producer completed more than once",
                                );
                                conn.reset_stream(stream_id, state.cancellation.reset_code());
                                cancel_produced_body(
                                    &mut produced_bodies,
                                    stream_id,
                                    "HTTP/2 produced response completed more than once",
                                );
                                continue;
                            }
                            if !matches!(outcome, Http2ProducerOutcome::Finished { .. }) {
                                state.failure_drain_deadline =
                                    Some((time_getter)() + request_drain_grace);
                            }
                        }
                        finalize_produced_body_if_ready(
                            &mut conn,
                            stream_id,
                            &mut produced_bodies,
                            &mut response_guards,
                        );
                    }
                    FunnelItem::StreamIdleTimeout { stream_id, guard } => {
                        dispatched_streams.remove(&stream_id);
                        peer_reset_before_response.remove(&stream_id);
                        record_h2_body_diagnostic_code(
                            stream_id,
                            "ASUP-E501",
                            "request handler exceeded its configured execution timeout",
                        );
                        pending_stream_idle_deadlines.remove(&stream_id);
                        pending_requests.remove(&stream_id);
                        conn.reset_stream(stream_id, ErrorCode::Cancel);
                        cancel_produced_body(
                            &mut produced_bodies,
                            stream_id,
                            "HTTP/2 produced response stream idle timeout",
                        );
                        reset_associated_pushes(&mut conn, &mut associated_pushes, stream_id);
                        drop(guard);
                    }
                },
            }

            // br-asupersync-mfqfst L4: recycle the connection once it has served
            // its configured request budget (h1 parity with
            // `Http1Config::max_requests_per_connection`). A graceful shutdown
            // stops admitting new streams while letting the in-flight streams —
            // including the one that hit the limit — run to completion; the
            // existing two-stage GOAWAY + drain machinery then closes the
            // transport. No-op once any GOAWAY is already on the wire (e.g. a
            // server-initiated drain), so it never double-arms the shutdown.
            if !conn.goaway_sent()
                && max_requests_per_connection.is_some_and(|max| requests_dispatched >= max)
            {
                conn.begin_graceful_shutdown(crate::bytes::Bytes::from_static(
                    b"max requests per connection reached",
                ));
            }
        }
    }
    .await;
    // The frame driver owns both response-funnel endpoints. They are dropped
    // with the completed async block before close joins request coordinators,
    // waking even a coordinator blocked on a previously full response funnel.
    let closing_reason = h2_request_cancel_reason(
        &task_cx,
        if shutdown_signal.phase() as u8 >= ShutdownPhase::ForceClosing as u8 {
            CancelKind::Shutdown
        } else {
            CancelKind::ParentCancelled
        },
    );
    // Closing the frame-driver block above dropped both funnel endpoints.
    // Cancel every coordinator before awaiting streaming or buffered cleanup.
    request_owners.cancel_all(closing_reason.clone());
    #[cfg(feature = "http2-streaming")]
    if let Some(incoming) = &mut incoming {
        let error = if shutdown_signal.phase() as u8 >= ShutdownPhase::ForceClosing as u8 {
            crate::http::h1::stream::IncomingBodyError::Cancelled {
                kind: CancelKind::Shutdown,
            }
        } else {
            crate::http::h1::stream::IncomingBodyError::ClientAborted
        };
        if !ended_tunnels.is_empty() {
            let ended: Vec<u32> = ended_tunnels.keys().copied().collect();
            let retiring = crate::time::timeout(
                task_cx.now(),
                request_drain_grace,
                incoming.retire_ended(&ended, &error),
            );
            let retired = matches!(
                race_force_close(&shutdown_signal, retiring).await,
                Some(Ok(()))
            );
            for state in ended_tunnels.values_mut() {
                if retired {
                    state.cancellation.disarm();
                } else {
                    state.cancel("HTTP/2 tunnel request outlived its connection");
                }
            }
        }
        incoming.close(error).await;
    }
    let closed = request_owners.close(closing_reason).await;
    result.and(closed)
}

/// How many full-size request bodies one connection may hold in partial
/// receipt at once, as a multiple of [`Http2ListenerConfig::max_body_size`].
/// Bounds the per-connection buffer (`max_concurrent_streams` x
/// `max_body_size`, 4 GiB with the defaults) that flow control alone does not,
/// because the connection auto-replenishes its windows.
const CONNECTION_PENDING_BODY_MULTIPLIER: usize = 4;

/// Total request-body bytes one connection may buffer across all partially
/// received streams; a DATA frame that would exceed it refuses its stream with
/// `ENHANCE_YOUR_CALM`, exactly as the per-stream cap does.
fn connection_pending_body_cap(max_body_size: usize) -> usize {
    max_body_size.saturating_mul(CONNECTION_PENDING_BODY_MULTIPLIER)
}

/// Configuration for the HTTP/2 listener (br-asupersync-eprpk6).
#[derive(Debug, Clone)]
pub struct Http2ListenerConfig {
    /// HTTP/2 connection settings advertised by the server.
    pub settings: Settings,
    /// Connection-level receive window advertised with an initial stream-0
    /// WINDOW_UPDATE. HTTP/2 has no SETTINGS field for this window.
    pub initial_connection_window_size: u32,
    /// Maximum concurrent connections. `None` means unlimited.
    pub max_connections: Option<usize>,
    /// Soft drain budget: when it elapses with requests in flight, the
    /// drain supervisor escalates stragglers through force-close.
    pub drain_timeout: Duration,
    /// Hard drain deadline (clamped up to at least `drain_timeout`).
    pub hard_drain_timeout: Duration,
    /// Keep the listening socket bound (not accepting) until drain
    /// completes (h1 parity, D2.4 AC5 semantics).
    pub lb_compat_keep_socket: bool,
    /// Maximum buffered request body per stream before the stream is refused
    /// (h1 parity with `Http1Config::max_body_size`). Bounds receiver memory
    /// because HTTP/2 flow control auto-replenishes windows. One connection
    /// may additionally hold at most four times this many request-body bytes
    /// in partial receipt across all its streams; a DATA frame beyond that
    /// refuses its stream the same way.
    pub max_body_size: usize,
    /// br-asupersync-mfqfst M8: host allow-list policy (h1 parity with
    /// `Http1Config::allowed_hosts`). SECURITY: defends against Host header
    /// injection. The effective h2 authority (`:authority`) is checked through
    /// the synthesized `host` header. Secure by default (`RejectUnknown`);
    /// set `AllowList`/`AllowAll` explicitly. Rejected requests get a
    /// per-stream 421 Misdirected Request, or 400 Bad Request for a missing,
    /// duplicate or unparseable host (the connection keeps serving).
    pub allowed_hosts: HostPolicy,
    /// br-asupersync-mfqfst M8: server-default per-request timeout (h1 parity
    /// with `Http1Config::request_timeout`). When set, every request budget is
    /// tightened by this duration at the dispatch hop (meet semantics — it can
    /// only tighten, never extend). `None` means no server-imposed deadline.
    pub request_timeout: Option<Duration>,
    /// br-asupersync-mfqfst M8: opt-in cap for the client-supplied
    /// `Request-Timeout` header (h1 parity). `None` ignores the header
    /// entirely; when set, a parseable header tightens the budget by
    /// `min(header, cap)` — a client can never extend the budget past the cap.
    pub request_timeout_header_cap: Option<Duration>,
    /// br-asupersync-mfqfst M8: bounded drain grace after a request-budget
    /// deadline or a connection cancel — the handler gets this long to observe
    /// the cancel and finish cleanly before the drop backstop (h1 parity).
    pub request_drain_grace: Duration,
    /// br-asupersync-mfqfst L4: maximum number of requests served on a single
    /// connection before the server recycles it with a graceful GOAWAY (h1
    /// parity with `Http1Config::max_requests_per_connection`). `None` means
    /// unlimited. Bounds per-connection resource accumulation and lets a load
    /// balancer rebalance long-lived multiplexed connections. When the limit
    /// is reached the server begins a graceful shutdown: new streams are
    /// refused (after the two-stage GOAWAY ratchets down) while the in-flight
    /// streams — including the one that hit the limit — run to completion.
    pub max_requests_per_connection: Option<u64>,
    /// br-asupersync-mfqfst L4: idle timeout for a fully-quiescent connection
    /// (h1 parity with `Http1Config::idle_timeout`). When the connection holds
    /// no active streams, no requests being assembled, no queued frames, and
    /// is not mid-CONTINUATION for this long, the server closes it with a
    /// NO_ERROR GOAWAY. This reclaims idle keep-alive connections and is a
    /// frame-arrival-independent backstop against a client that opens a
    /// connection and then makes no progress (slowloris). `None` disables it.
    pub idle_timeout: Option<Duration>,
    /// Maximum inactivity interval for an individual request stream.
    ///
    /// The deadline is reset whenever request HEADERS or DATA arrives. With
    /// buffered request bodies (the default) it also bounds handler execution
    /// after END_STREAM, because the body is buffered before dispatch. With
    /// `http2-streaming` bodies it bounds only a stalled upload:
    /// - it is reset when the handler's reads release flow-control credit;
    /// - it waits while the stream's window is spent because the handler has
    ///   not read the body;
    /// - it is cleared once the body has ended, so it does not bound the
    ///   handler after END_STREAM.
    ///
    /// Expiry resets only the affected stream with CANCEL and drops the
    /// associated handler future; the multiplexed connection remains
    /// available to other streams. `None` disables it.
    pub stream_idle_timeout: Option<Duration>,
    /// Time source for shutdown bookkeeping and drain supervision.
    pub time_getter: fn() -> Time,
}

fn default_h2_listener_time_getter() -> Time {
    Cx::current()
        .and_then(|current| current.timer_driver())
        .map_or_else(crate::time::wall_now, |driver| driver.now())
}

impl Default for Http2ListenerConfig {
    fn default() -> Self {
        Self {
            settings: Settings::server(),
            initial_connection_window_size: 65_535,
            max_connections: Some(10_000),
            drain_timeout: Duration::from_secs(30),
            hard_drain_timeout: Duration::from_secs(60),
            lb_compat_keep_socket: false,
            max_body_size: DEFAULT_H2_MAX_BODY_SIZE,
            allowed_hosts: HostPolicy::default(), // Secure by default: RejectUnknown
            request_timeout: None,
            request_timeout_header_cap: None,
            request_drain_grace: Duration::from_millis(500),
            max_requests_per_connection: Some(1000),
            idle_timeout: Some(Duration::from_secs(60)),
            stream_idle_timeout: None,
            time_getter: default_h2_listener_time_getter,
        }
    }
}

impl Http2ListenerConfig {
    /// Set the advertised HTTP/2 settings.
    #[must_use]
    pub fn settings(mut self, settings: Settings) -> Self {
        self.settings = settings;
        self
    }

    /// Set the connection-level receive window advertised at handshake.
    ///
    /// Values outside `65_535..=2^31-1` are rejected by the connection driver
    /// when a peer is accepted; the setter preserves the requested value so a
    /// configuration error cannot be silently clamped.
    #[must_use]
    pub fn initial_connection_window_size(mut self, size: u32) -> Self {
        self.initial_connection_window_size = size;
        self
    }

    /// Set the maximum number of concurrent connections.
    #[must_use]
    pub fn max_connections(mut self, max: Option<usize>) -> Self {
        self.max_connections = max;
        self
    }

    /// Set the soft drain budget for graceful shutdown.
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

    /// Keep the listening socket bound (not accepting) until drain
    /// completes.
    #[must_use]
    pub fn lb_compat_keep_socket(mut self, keep: bool) -> Self {
        self.lb_compat_keep_socket = keep;
        self
    }

    /// Set the maximum buffered request body per stream.
    #[must_use]
    pub fn max_body_size(mut self, size: usize) -> Self {
        self.max_body_size = size;
        self
    }

    /// Set the host allow-list policy (br-asupersync-mfqfst M8). Use
    /// [`HostPolicy::allow_list`], [`HostPolicy::reject_unknown`], or
    /// [`HostPolicy::allow_all`] (insecure legacy mode).
    #[must_use]
    pub fn host_policy(mut self, policy: HostPolicy) -> Self {
        self.allowed_hosts = policy;
        self
    }

    /// Set the server-default per-request timeout (br-asupersync-mfqfst M8).
    #[must_use]
    pub fn request_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Set the opt-in cap for the client `Request-Timeout` header
    /// (br-asupersync-mfqfst M8).
    #[must_use]
    pub fn request_timeout_header_cap(mut self, cap: Option<Duration>) -> Self {
        self.request_timeout_header_cap = cap;
        self
    }

    /// Set the bounded drain grace after a request-budget deadline or
    /// connection cancel (br-asupersync-mfqfst M8).
    #[must_use]
    pub fn request_drain_grace(mut self, grace: Duration) -> Self {
        self.request_drain_grace = grace;
        self
    }

    /// Set the maximum number of requests served per connection before the
    /// server recycles it with a graceful GOAWAY (br-asupersync-mfqfst L4).
    /// `None` is unlimited (h1 parity with
    /// `Http1Config::max_requests_per_connection`).
    #[must_use]
    pub fn max_requests_per_connection(mut self, max: Option<u64>) -> Self {
        self.max_requests_per_connection = max;
        self
    }

    /// Set the idle timeout for a fully-quiescent connection
    /// (br-asupersync-mfqfst L4). `None` disables it (h1 parity with
    /// `Http1Config::idle_timeout`).
    #[must_use]
    pub fn idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Set the per-request-stream inactivity timeout. `None` disables it.
    #[must_use]
    pub fn stream_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.stream_idle_timeout = timeout;
        self
    }

    /// Set the time source for listener bookkeeping.
    #[must_use]
    pub fn time_getter(mut self, time_getter: fn() -> Time) -> Self {
        self.time_getter = time_getter;
        self
    }
}

fn h2_shutdown_signal_for_time_getter(time_getter: fn() -> Time) -> ShutdownSignal {
    if std::ptr::fn_addr_eq(time_getter, default_h2_listener_time_getter as fn() -> Time) {
        ShutdownSignal::new()
    } else {
        ShutdownSignal::with_time_getter(time_getter)
    }
}

/// HTTP/2 server listener: accepts connections and serves each through the
/// frame-pump driver with request-aware graceful drain
/// (br-asupersync-eprpk6 increment 3; mirrors [`Http1Listener`] semantics).
///
/// Accepted TCP connections have `TCP_NODELAY` set, so small frames leave at once.
///
/// [`Http1Listener`]: crate::http::h1::listener::Http1Listener
pub struct Http2Listener<F> {
    listener: H2AcceptSource,
    #[cfg(feature = "tls")]
    tls_acceptor: Option<TlsAcceptor>,
    handler: Arc<F>,
    config: Http2ListenerConfig,
    shutdown_signal: ShutdownSignal,
    connection_manager: ConnectionManager,
    stats: Arc<Http2ListenerStats>,
    in_flight_requests: Arc<AtomicUsize>,
    transport_timeouts: H2TransportTimeouts,
    request_limits: H2RequestLimits,
    malformed_header_isolation: bool,
    #[cfg(feature = "http2-streaming")]
    streaming_config: Option<Http2StreamingListenerConfig>,
}

impl<F, Fut, R> Http2Listener<F>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoHttp2Response + Send + 'static,
{
    /// Bind to the given address with default configuration.
    pub async fn bind<A: ToSocketAddrs + Send + 'static>(addr: A, handler: F) -> io::Result<Self> {
        Self::bind_with_config(addr, handler, Http2ListenerConfig::default()).await
    }

    /// Bind with custom configuration.
    pub async fn bind_with_config<A: ToSocketAddrs + Send + 'static>(
        addr: A,
        handler: F,
        config: Http2ListenerConfig,
    ) -> io::Result<Self> {
        let tcp_listener = TcpListener::bind(addr).await?;
        Ok(Self::from_parts(
            H2AcceptSource::Tcp(tcp_listener),
            handler,
            config,
        ))
    }

    /// Create from an existing [`TcpListener`] with custom configuration.
    #[must_use]
    pub fn from_listener(
        tcp_listener: TcpListener,
        handler: F,
        config: Http2ListenerConfig,
    ) -> Self {
        Self::from_parts(H2AcceptSource::Tcp(tcp_listener), handler, config)
    }

    /// Run the accept loop until shutdown, then drain with request-aware
    /// supervision and return the shutdown statistics (including the
    /// graceful-drain report).
    /// Cancellation of the task polling this future also starts that drain.
    /// A fatal accept or connection-spawn error drains existing connections
    /// through the same path before returning the original error.
    pub async fn run(self, runtime: &RuntimeHandle) -> io::Result<ShutdownStats> {
        self.run_mapped(
            runtime,
            true,
            #[cfg(feature = "http2-streaming")]
            None,
            |handler, request| async move {
                H2DispatchResponse::Buffered(handler(request).await.into_h2_response())
            },
        )
        .await
    }

    /// Like [`Self::run`], but each connection task is spawned with `cx`, so
    /// it (and every request task it starts) belongs to `cx`'s region instead
    /// of the runtime's root region.
    ///
    /// Run it inside a region that owns the service (for example a
    /// [`ChildRegion`]). Cancelling or closing that region ends the accept
    /// loop and drains every connection with it, with no `RuntimeHandle`. A
    /// graceful drain through the connection manager behaves exactly as with
    /// [`Self::run`] (br-asupersync-aoqf9j, the HTTP/2 counterpart of
    /// `Http1Listener::run_in`).
    ///
    /// # Errors
    ///
    /// Besides the accept errors of [`Self::run`], fails when no runtime is
    /// installed on the calling thread.
    pub async fn run_in(self, cx: &Cx) -> io::Result<ShutdownStats> {
        let Some(runtime) = crate::runtime::Runtime::current_handle() else {
            return Err(io::Error::other(
                "Http2Listener::run_in must run inside a runtime task",
            ));
        };
        let spawner = cx.clone();
        self.run_mapped_with(
            Some(cx.clone()),
            runtime,
            move |connection| {
                spawner
                    .spawn(move |_connection_cx| connection)
                    .map(H2ConnectionTask::Owned)
            },
            true,
            #[cfg(feature = "http2-streaming")]
            None,
            |handler, request| async move {
                H2DispatchResponse::Buffered(handler(request).await.into_h2_response())
            },
        )
        .await
    }
}

impl<F> Http2Listener<F> {
    /// Bind a native HTTP/2 listener that dispatches live bodies at HEADERS.
    #[cfg(feature = "http2-streaming")]
    pub async fn bind_streaming<A, Fut, R>(addr: A, handler: F) -> io::Result<Self>
    where
        A: ToSocketAddrs + Send + 'static,
        F: Fn(crate::http::h1::stream::StreamingServerRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoHttp2Response + Send + 'static,
    {
        Self::bind_streaming_with_config(addr, handler, Http2StreamingListenerConfig::default())
            .await
    }

    /// Bind with bounded live request-body queues and admission policy.
    #[cfg(feature = "http2-streaming")]
    pub async fn bind_streaming_with_config<A, Fut, R>(
        addr: A,
        handler: F,
        config: Http2StreamingListenerConfig,
    ) -> io::Result<Self>
    where
        A: ToSocketAddrs + Send + 'static,
        F: Fn(crate::http::h1::stream::StreamingServerRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoHttp2Response + Send + 'static,
    {
        config.validate()?;
        let tcp_listener = TcpListener::bind(addr).await?;
        Ok(Self::from_listener_streaming(tcp_listener, handler, config))
    }

    /// Create a live-body listener from an existing TCP listener. Configuration
    /// is checked when [`Self::run_streaming`] begins.
    #[must_use]
    #[cfg(feature = "http2-streaming")]
    pub fn from_listener_streaming<Fut, R>(
        tcp_listener: TcpListener,
        handler: F,
        config: Http2StreamingListenerConfig,
    ) -> Self
    where
        F: Fn(crate::http::h1::stream::StreamingServerRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoHttp2Response + Send + 'static,
    {
        let mut listener = Self::from_parts(
            H2AcceptSource::Tcp(tcp_listener),
            handler,
            config.listener.clone(),
        );
        listener.streaming_config = Some(config);
        listener
    }

    /// Run the opt-in live request-body path with buffered responses. Handler
    /// bodies retain their admitted request `Cx`; HTTP/2 receive credit follows
    /// body consumption rather than socket reads.
    #[cfg(feature = "http2-streaming")]
    pub async fn run_streaming<Fut, R>(self, runtime: &RuntimeHandle) -> io::Result<ShutdownStats>
    where
        F: Fn(crate::http::h1::stream::StreamingServerRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoHttp2Response + Send + 'static,
    {
        let config = self.streaming_config.clone().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "run_streaming requires a streaming listener constructor",
            )
        })?;
        config.validate()?;
        let handler = Arc::clone(&self.handler);
        let dispatch = StreamingDispatch {
            config,
            handler: Arc::new(move |request| {
                let handler = Arc::clone(&handler);
                Box::pin(async move {
                    H2DispatchResponse::Buffered(handler(request).await.into_h2_response())
                })
            }),
        };
        self.run_mapped(runtime, true, Some(dispatch), |_, _| async {
            // The streaming driver consumes every request HEADERS event.
            H2DispatchResponse::Buffered(invalid_h2_response_fallback())
        })
        .await
    }

    /// Bind a native HTTP/2 listener with live request bodies and deferred
    /// response producers. Request DATA and response DATA may progress
    /// concurrently, with independent bounded queues and HTTP/2 flow control.
    #[cfg(feature = "http2-streaming")]
    pub async fn bind_streaming_produced_with_config<A, Fut>(
        addr: A,
        handler: F,
        config: Http2StreamingListenerConfig,
    ) -> io::Result<Self>
    where
        A: ToSocketAddrs + Send + 'static,
        F: Fn(crate::http::h1::stream::StreamingServerRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Http2ProducedResponse> + Send + 'static,
    {
        config.validate()?;
        let tcp_listener = TcpListener::bind(addr).await?;
        Ok(Self::from_listener_streaming_produced(
            tcp_listener,
            handler,
            config,
        ))
    }

    /// Create a live-input, produced-response listener from an existing TCP
    /// listener. Configuration is checked by [`Self::run_streaming_produced`].
    #[must_use]
    #[cfg(feature = "http2-streaming")]
    pub fn from_listener_streaming_produced<Fut>(
        tcp_listener: TcpListener,
        handler: F,
        config: Http2StreamingListenerConfig,
    ) -> Self
    where
        F: Fn(crate::http::h1::stream::StreamingServerRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Http2ProducedResponse> + Send + 'static,
    {
        let mut listener = Self::from_parts(
            H2AcceptSource::Tcp(tcp_listener),
            handler,
            config.listener.clone(),
        );
        listener.streaming_config = Some(config);
        listener
    }

    /// Run live request ingress and produced response egress in the same
    /// admitted request child region. The producer may retain and consume the
    /// incoming body after the handler returns. Cancellation, peer reset, and
    /// output rejection cancel that owner. Successful response completion waits
    /// for the producer and all of its descendants and finalizers to retire.
    /// An explicitly enabled, successful CONNECT may publish a verified
    /// output half-close before that barrier; its input, producer, and in-flight
    /// admission remain owned until the request region completes.
    #[cfg(feature = "http2-streaming")]
    pub async fn run_streaming_produced<Fut>(
        self,
        runtime: &RuntimeHandle,
    ) -> io::Result<ShutdownStats>
    where
        F: Fn(crate::http::h1::stream::StreamingServerRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Http2ProducedResponse> + Send + 'static,
    {
        let config = self.streaming_config.clone().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "run_streaming_produced requires a streaming listener constructor",
            )
        })?;
        config.validate()?;
        let handler = Arc::clone(&self.handler);
        let dispatch = StreamingDispatch {
            config,
            handler: Arc::new(move |request| {
                let handler = Arc::clone(&handler);
                Box::pin(async move { handler(request).await.into_driver_response() })
            }),
        };
        self.run_mapped(runtime, true, Some(dispatch), |_, _| async {
            H2DispatchResponse::Buffered(invalid_h2_response_fallback())
        })
        .await
    }

    /// Like [`Self::run_streaming_produced`], with connection and request
    /// tasks owned by `cx`'s region. Cancelling or closing that region stops
    /// admission and drains the live bodies and response producers.
    ///
    /// # Errors
    ///
    /// Returns the configuration and accept errors of
    /// [`Self::run_streaming_produced`], or an error when called outside a
    /// runtime task.
    #[cfg(feature = "http2-streaming")]
    pub async fn run_streaming_produced_in<Fut>(self, cx: &Cx) -> io::Result<ShutdownStats>
    where
        F: Fn(crate::http::h1::stream::StreamingServerRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Http2ProducedResponse> + Send + 'static,
    {
        let Some(runtime) = crate::runtime::Runtime::current_handle() else {
            return Err(io::Error::other(
                "Http2Listener::run_streaming_produced_in must run inside a runtime task",
            ));
        };
        let config = self.streaming_config.clone().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "run_streaming_produced_in requires a streaming listener constructor",
            )
        })?;
        config.validate()?;
        let handler = Arc::clone(&self.handler);
        let dispatch = StreamingDispatch {
            config,
            handler: Arc::new(move |request| {
                let handler = Arc::clone(&handler);
                Box::pin(async move { handler(request).await.into_driver_response() })
            }),
        };
        let spawner = cx.clone();
        self.run_mapped_with(
            Some(cx.clone()),
            runtime,
            move |connection| {
                spawner
                    .spawn(move |_connection_cx| connection)
                    .map(H2ConnectionTask::Owned)
            },
            true,
            Some(dispatch),
            |_, _| async { H2DispatchResponse::Buffered(invalid_h2_response_fallback()) },
        )
        .await
    }

    /// Bind a listener whose handler may return a deferred produced body.
    pub async fn bind_produced<A, Fut>(addr: A, handler: F) -> io::Result<Self>
    where
        A: ToSocketAddrs + Send + 'static,
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Http2ProducedResponse> + Send + 'static,
    {
        Self::bind_produced_with_config(addr, handler, Http2ListenerConfig::default()).await
    }

    /// Bind a produced-response listener with custom configuration.
    pub async fn bind_produced_with_config<A, Fut>(
        addr: A,
        handler: F,
        config: Http2ListenerConfig,
    ) -> io::Result<Self>
    where
        A: ToSocketAddrs + Send + 'static,
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Http2ProducedResponse> + Send + 'static,
    {
        let tcp_listener = TcpListener::bind(addr).await?;
        Ok(Self::from_parts(
            H2AcceptSource::Tcp(tcp_listener),
            handler,
            config,
        ))
    }

    /// Create a produced-response listener from an existing TCP listener.
    #[must_use]
    pub fn from_listener_produced<Fut>(
        tcp_listener: TcpListener,
        handler: F,
        config: Http2ListenerConfig,
    ) -> Self
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Http2ProducedResponse> + Send + 'static,
    {
        Self::from_parts(H2AcceptSource::Tcp(tcp_listener), handler, config)
    }

    /// Serve on a Unix-domain socket listener instead of TCP, for any handler
    /// kind: drive it with [`Self::run`], [`Self::run_produced`] or the
    /// streaming runs, as for the matching TCP constructor.
    ///
    /// Clients connect with HTTP/2 prior knowledge, as on a cleartext TCP
    /// listener. Requests carry no `peer_addr` and no peer credentials, and
    /// every peer shares one entry in the connection manager's per-address
    /// accounting. TLS is not applied: a listener given `with_tls` refuses to
    /// run. Access control is the socket file's permissions, so bind a
    /// filesystem path: a listener from `UnixListener::bind_abstract` (Linux)
    /// has no file, and any process in its network namespace can connect.
    #[cfg(unix)]
    #[must_use]
    pub fn from_unix_listener(
        listener: UnixListener,
        handler: F,
        config: Http2ListenerConfig,
    ) -> Self {
        Self::from_parts(H2AcceptSource::Unix(listener), handler, config)
    }

    /// The live request-body form of [`Self::from_unix_listener`], for
    /// [`Self::run_streaming`] and [`Self::run_streaming_produced`].
    #[cfg(all(unix, feature = "http2-streaming"))]
    #[must_use]
    pub fn from_unix_listener_streaming(
        listener: UnixListener,
        handler: F,
        config: Http2StreamingListenerConfig,
    ) -> Self {
        let mut listener = Self::from_parts(
            H2AcceptSource::Unix(listener),
            handler,
            config.listener.clone(),
        );
        listener.streaming_config = Some(config);
        listener
    }

    /// A listener that serves the connections `HttpAutoListener` hands over.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn from_handoff(
        queue: Arc<HandoffQueue>,
        handler: F,
        config: Http2ListenerConfig,
    ) -> Self {
        Self::from_parts(H2AcceptSource::Handoff(queue), handler, config)
    }

    /// Serve handed-off connections with live request bodies and produced
    /// responses, retaining the explicit streaming queue and admission limits.
    #[cfg(all(not(target_arch = "wasm32"), feature = "http2-streaming"))]
    pub(crate) fn from_handoff_streaming_produced(
        queue: Arc<HandoffQueue>,
        handler: F,
        config: Http2StreamingListenerConfig,
    ) -> Self {
        let mut listener = Self::from_parts(
            H2AcceptSource::Handoff(queue),
            handler,
            config.listener.clone(),
        );
        listener.streaming_config = Some(config);
        listener
    }

    fn from_parts(listener: H2AcceptSource, handler: F, config: Http2ListenerConfig) -> Self {
        let shutdown_signal = h2_shutdown_signal_for_time_getter(config.time_getter);
        let connection_manager = ConnectionManager::with_time_getter(
            config.max_connections,
            shutdown_signal.clone(),
            config.time_getter,
        );
        let stats = Arc::new(Http2ListenerStats::new(config.time_getter));
        Self {
            listener,
            #[cfg(feature = "tls")]
            tls_acceptor: None,
            handler: Arc::new(handler),
            config,
            shutdown_signal,
            connection_manager,
            stats,
            in_flight_requests: Arc::new(AtomicUsize::new(0)),
            transport_timeouts: H2TransportTimeouts::default(),
            request_limits: H2RequestLimits::default(),
            malformed_header_isolation: false,
            #[cfg(feature = "http2-streaming")]
            streaming_config: None,
        }
    }

    /// Reject malformed HTTP field syntax on its stream while preserving
    /// other requests on the connection.
    ///
    /// Disabled by default. Enabled listeners finish decoding each field block
    /// before resetting the offending stream with PROTOCOL_ERROR, keeping the
    /// shared HPACK table synchronized. Malformed HPACK, unsupported raw name
    /// or pseudo-header octets, and resource-limit violations still close the
    /// connection. The existing peer-reset rate limit also covers these resets.
    ///
    /// Applies to buffered, produced-response, and streaming listeners over
    /// every supported transport.
    #[must_use]
    pub fn with_malformed_header_isolation(mut self, enabled: bool) -> Self {
        self.malformed_header_isolation = enabled;
        self
    }

    /// Returns a clone of the shutdown signal for external phase observation.
    #[must_use]
    pub fn shutdown_signal(&self) -> ShutdownSignal {
        self.shutdown_signal.clone()
    }

    /// Serve HTTP/2 over TLS using the supplied certificate and authentication
    /// policy. The acceptor must advertise `h2`; connections that negotiate
    /// another protocol or omit ALPN are rejected before HTTP processing.
    ///
    /// TLS applies to buffered, produced-response, and streaming listeners.
    /// Handshakes consume connection capacity and obey force-close as well as
    /// the listener's handshake deadline. Without this builder, connections
    /// continue to use the cleartext HTTP/2 prior-knowledge preface.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn with_tls(mut self, acceptor: TlsAcceptor) -> Self {
        self.tls_acceptor = Some(acceptor);
        self
    }

    /// Bounds a TLS handshake independently of the HTTP/2 preface deadline.
    /// The default is ten seconds; partial handshake progress does not extend
    /// it. An earlier timeout configured on the acceptor also remains active.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn tls_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.transport_timeouts.tls_handshake = timeout;
        self
    }

    /// Bounds receipt of the complete 24-byte client preface. The default is
    /// ten seconds; partial input never extends the absolute deadline.
    #[must_use]
    pub fn preface_timeout(mut self, timeout: Duration) -> Self {
        self.transport_timeouts.preface = timeout;
        self
    }

    /// Bounds a transport write, flush, or shutdown that makes no progress.
    /// The default is ten seconds. Only bytes accepted by the socket reset
    /// this deadline; force-close interrupts every pending transport wait.
    /// A default minimum-rate bound of 240 B/s after one progress window is
    /// also enforced unless overridden via [`Self::write_min_rate`].
    #[must_use]
    pub fn write_progress_timeout(mut self, timeout: Duration) -> Self {
        self.transport_timeouts.write_progress = timeout;
        self
    }

    /// Configures the minimum sustained write rate enforced while transport
    /// writes are pending (default 240 B/s after one `write_progress_timeout`
    /// grace period). Pass `None` to disable the rate bound.
    #[must_use]
    pub fn write_min_rate(
        mut self,
        min_bytes_per_sec: Option<u64>,
        grace_period: Duration,
    ) -> Self {
        self.transport_timeouts.write_progress_overrides = self
            .transport_timeouts
            .write_progress_overrides
            .with_min_rate(min_bytes_per_sec, grace_period);
        self
    }

    /// Configures an optional total active-write bound for a single transport
    /// flush cycle. Time spent waiting for producers or idle between responses
    /// is never charged.
    #[must_use]
    pub fn write_total_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.transport_timeouts.write_progress_overrides = self
            .transport_timeouts
            .write_progress_overrides
            .with_total_timeout(timeout);
        self
    }

    /// Bounds a response stalled by exhausted stream or connection DATA credit.
    /// The default is ten seconds. Only flushed DATA for the affected stream
    /// renews its deadline; PINGs, SETTINGS, and sibling traffic do not. Expiry
    /// cancels that stream and its producer while retaining owned cleanup.
    #[must_use]
    pub fn flow_control_progress_timeout(mut self, timeout: Duration) -> Self {
        self.transport_timeouts.flow_control = timeout;
        self
    }

    /// Sends a PING after `interval` without any frame from the client, and
    /// closes the connection when no frame arrives within `timeout` of that
    /// PING. Any frame counts, not only the PING's ACK. This is gRPC's server
    /// keepalive; it applies to busy and idle connections alike. Off by
    /// default. Zero durations are raised to one millisecond.
    #[must_use]
    pub fn keepalive(mut self, interval: Duration, timeout: Duration) -> Self {
        let floor = Duration::from_millis(1);
        self.transport_timeouts.keepalive = Some(H2Keepalive {
            interval: interval.max(floor),
            timeout: timeout.max(floor),
        });
        self
    }

    /// Limits listener-wide requests, including cancellation cleanup and
    /// responses waiting to flush. Excess requests receive REFUSED_STREAM.
    /// The default is 4,096; the limit is shared by all connections and modes.
    #[must_use]
    pub fn max_in_flight_requests(mut self, max: NonZeroUsize) -> Self {
        self.request_limits.global = max.get();
        self
    }

    /// Limits live request coordinators on each connection. Resetting a stream
    /// does not free its slot until its coordinator actually joins. The default
    /// is 256; streaming requests also retain their byte-reservation limit.
    #[must_use]
    pub fn max_connection_in_flight_requests(mut self, max: NonZeroUsize) -> Self {
        self.request_limits.connection = max.get();
        self
    }

    /// Limits original buffered request-body payload bytes across all
    /// connections served by this listener. No aggregate limit is set by default.
    ///
    /// DATA must reserve credit before it grows a request's body buffer. When
    /// credit is unavailable, only that stream is reset with `ENHANCE_YOUR_CALM`;
    /// its partial body is discarded and its previous credit becomes reusable.
    /// Existing per-stream and per-connection limits still apply independently.
    ///
    /// Completed bodies stay charged through handler/producer execution and
    /// response retirement, including peer reset and disconnect. Owned serving
    /// also retains credit through actual request-subtree cleanup. This
    /// conservative lifetime can outlast the body `Vec`. Inspect the charge
    /// with [`Http2ListenerStats::buffered_request_body_bytes`].
    ///
    /// This is a payload admission limit, not a total memory bound: headers,
    /// decoder buffers, spare `Vec` capacity, response bodies, and application
    /// copies or bodies retained outside the request are excluded. Live request
    /// bodies selected by the `http2-streaming` serving APIs use their own queue
    /// limits and are not charged here. Buffered requests with produced responses
    /// are covered.
    #[must_use]
    pub fn max_buffered_request_bytes(self, max: NonZeroUsize) -> Self {
        self.stats.body_budget.set_limit(max);
        self
    }

    /// Limits live request-body capacity across all streaming connections.
    ///
    /// Each validated HEADERS admission reserves the configured body queue,
    /// the larger of the protocol's initial 65,535-byte receive credit and the
    /// configured initial stream window, and a 16 KiB trailer/chunk allowance.
    /// Empty requests reserve the same capacity. Exhaustion resets only the
    /// new stream with `REFUSED_STREAM`, before its handler, body channel or
    /// request region is admitted. The default has no aggregate streaming cap.
    ///
    /// Credit remains reserved through handlers, producers, actual descendant
    /// and finalizer cleanup, and response retirement, including reset,
    /// disconnect and coordinator abandonment. Existing per-connection byte
    /// and global request-count limits continue to apply independently.
    ///
    /// This covers `http2-streaming` serving modes on TCP, TLS, Unix and handed-
    /// off transports. It is separate from buffered request-body accounting.
    /// Headers, decoder buffers, spare capacity, response bytes, and application-
    /// retained frames or copies are excluded; this is not a process-memory cap.
    #[cfg(feature = "http2-streaming")]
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
                "HTTP/2 streaming budget must be attached before statistics are shared",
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
                "HTTP/2 body budget must be attached before statistics are shared",
            )
        })?;
        stats.body_budget = budget;
        Ok(self)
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

    /// Returns the accept-path and drain diagnostic counters for this listener.
    #[must_use]
    pub fn stats_handle(&self) -> Arc<Http2ListenerStats> {
        Arc::clone(&self.stats)
    }

    /// Returns the listener-wide in-flight request counter.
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

    /// Run the accept loop with an output type that may defer a bounded body
    /// producer. Ordinary buffered responses remain on the existing path.
    pub async fn run_produced<Fut>(self, runtime: &RuntimeHandle) -> io::Result<ShutdownStats>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Http2ProducedResponse> + Send + 'static,
    {
        self.run_mapped(
            runtime,
            false,
            #[cfg(feature = "http2-streaming")]
            None,
            |handler, request| async move { handler(request).await.into_driver_response() },
        )
        .await
    }

    /// Run deferred response producers in actual request child regions.
    ///
    /// The handler and producer factories run in the same admitted task with
    /// the same ambient [`Cx`]. Work spawned by the handler remains available
    /// to its producer. HEADERS and bounded DATA stream while that task runs;
    /// a successful END_STREAM or trailing HEADERS waits for every request
    /// descendant and finalizer to retire.
    ///
    /// Peer reset, disconnect, request timeout, and forced shutdown cancel
    /// the request subtree. Its admission slot remains held through actual
    /// cleanup. Non-cooperative descendants can delay quiescence; elapsed
    /// drain grace alone never certifies that their region has closed.
    /// `stream_idle_timeout` bounds the handler before it returns a response;
    /// the request budget continues to bound the deferred producer.
    ///
    /// This opt-in uses the same bounded queues, flow control, HEAD handling,
    /// and connection driver as [`Self::run_produced`], which retains its
    /// existing request-context behavior. Buffered responses also wait for
    /// request retirement before they are published.
    pub async fn run_produced_owned<Fut>(self, runtime: &RuntimeHandle) -> io::Result<ShutdownStats>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Http2ProducedResponse> + Send + 'static,
    {
        self.run_mapped(
            runtime,
            true,
            #[cfg(feature = "http2-streaming")]
            None,
            |handler, request| async move { handler(request).await.into_driver_response() },
        )
        .await
    }

    /// Run deferred response producers with connections owned by `cx`.
    ///
    /// This is the capability-owned counterpart of
    /// [`Self::run_produced_owned`]. Each accepted connection is spawned in
    /// `cx`'s region, and each request has its own child region for the handler,
    /// producer, descendants and finalizers. Successful terminal frames remain
    /// withheld until the request subtree has retired.
    ///
    /// Cancellation of either `cx` or the task polling this call ends
    /// admission and drains the accepted connections. Closing the service
    /// region therefore owns its streaming responses as well as its listener;
    /// a non-cooperative descendant can delay that region's quiescence.
    /// TLS, flow control, bounded body queues and shutdown statistics use the
    /// same connection driver as [`Self::run_produced_owned`].
    ///
    /// # Errors
    ///
    /// Returns the configuration, accept and connection-admission errors of
    /// [`Self::run_produced_owned`], or an error outside a runtime task.
    pub async fn run_produced_owned_in<Fut>(self, cx: &Cx) -> io::Result<ShutdownStats>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Http2ProducedResponse> + Send + 'static,
    {
        let Some(runtime) = crate::runtime::Runtime::current_handle() else {
            return Err(io::Error::other(
                "Http2Listener::run_produced_owned_in must run inside a runtime task",
            ));
        };
        let spawner = cx.clone();
        self.run_mapped_with(
            Some(cx.clone()),
            runtime,
            move |connection| {
                spawner
                    .spawn(move |_connection_cx| connection)
                    .map(H2ConnectionTask::Owned)
            },
            true,
            #[cfg(feature = "http2-streaming")]
            None,
            |handler, request| async move { handler(request).await.into_driver_response() },
        )
        .await
    }

    async fn run_mapped<M, MFut>(
        self,
        runtime: &RuntimeHandle,
        owned_request: bool,
        #[cfg(feature = "http2-streaming")] streaming: Option<StreamingDispatch>,
        map_response: M,
    ) -> io::Result<ShutdownStats>
    where
        F: Send + Sync + 'static,
        M: Fn(Arc<F>, Request) -> MFut + Clone + Send + Sync + 'static,
        MFut: Future<Output = H2DispatchResponse> + Send + 'static,
    {
        self.run_mapped_with(
            None,
            runtime.clone(),
            move |connection| runtime.try_spawn(connection).map(H2ConnectionTask::Root),
            owned_request,
            #[cfg(feature = "http2-streaming")]
            streaming,
            map_response,
        )
        .await
    }

    /// The accept loop and drain behind every `run*` method. `owner` is the
    /// context whose region owns the connection tasks when `spawn_connection`
    /// puts them there; the drain joins them through it, and its cancellation
    /// (for example its region closing) ends accepting like a shutdown signal.
    /// `runtime` reaches each connection for the streaming ingress.
    #[allow(clippy::too_many_lines)]
    async fn run_mapped_with<S, M, MFut>(
        self,
        owner: Option<Cx>,
        runtime: RuntimeHandle,
        spawn_connection: S,
        owned_request: bool,
        #[cfg(feature = "http2-streaming")] streaming: Option<StreamingDispatch>,
        map_response: M,
    ) -> io::Result<ShutdownStats>
    where
        F: Send + Sync + 'static,
        S: Fn(Pin<Box<dyn Future<Output = ()> + Send>>) -> Result<H2ConnectionTask, SpawnError>
            + Send,
        M: Fn(Arc<F>, Request) -> MFut + Clone + Send + Sync + 'static,
        MFut: Future<Output = H2DispatchResponse> + Send + 'static,
    {
        // The explicit connection owner and the polling task are independent
        // cancellation authorities. Observe both before parking on accept.
        let mut owner_cancel = ListenerCancellation::new(owner.clone());
        let mut coordinator_cancel = ListenerCancellation::new(Cx::current());
        // TLS is applied to TCP connections only; refuse rather than serve a
        // Unix-domain socket in cleartext that was configured for TLS.
        #[cfg(feature = "tls")]
        if self.tls_acceptor.is_some() && !self.listener.is_tcp() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Http2Listener::with_tls is not supported on a Unix-domain listener",
            ));
        }
        // An acceptor that cannot negotiate h2 would complete a full handshake
        // with every client and then reject it: refuse it at startup instead.
        #[cfg(feature = "tls")]
        if let Some(acceptor) = &self.tls_acceptor
            && !acceptor
                .config()
                .alpn_protocols
                .iter()
                .any(|protocol| protocol.as_slice() == b"h2")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Http2Listener::with_tls needs an acceptor that advertises the h2 ALPN protocol",
            ));
        }
        let mut tasks: Vec<H2ConnectionTask> = Vec::new();
        // Independent push counter so finished connection tasks are reaped
        // periodically instead of accumulating for the listener's lifetime
        // (h1 parity — prevents unbounded memory growth under churn).
        let mut accept_count: u64 = 0;
        // Streak of consecutive transient accept errors for backoff.
        let mut transient_accept_streak: u32 = 0;
        let mut shutdown_rx = self.shutdown_signal.subscribe();

        enum AcceptOrShutdown {
            Accept(io::Result<(H2Accepted, Option<SocketAddr>)>),
            Shutdown,
        }

        // An accept or spawn failure ends admission, but cannot release the
        // listener's ownership of already accepted connection work. Preserve
        // the original error until the authoritative drain and joins finish.
        let accept_result = loop {
            let owner_cancelled = owner_cancel.is_requested();
            let coordinator_cancelled = coordinator_cancel.is_requested();
            if self.shutdown_signal.is_shutting_down() || owner_cancelled || coordinator_cancelled {
                break Ok(());
            }

            let result = {
                let accept_fut = self.listener.accept();
                let shutdown_fut = shutdown_rx.wait();
                let mut accept_fut = core::pin::pin!(accept_fut);
                let mut shutdown_fut = core::pin::pin!(shutdown_fut);
                std::future::poll_fn(|cx| {
                    let owner_cancelled = owner_cancel.poll_cancelled(cx);
                    let coordinator_cancelled = coordinator_cancel.poll_cancelled(cx);
                    if self.shutdown_signal.is_shutting_down()
                        || owner_cancelled
                        || coordinator_cancelled
                    {
                        return Poll::Ready(AcceptOrShutdown::Shutdown);
                    }
                    if shutdown_fut.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(AcceptOrShutdown::Shutdown);
                    }
                    if let Poll::Ready(r) = accept_fut.as_mut().poll(cx) {
                        return Poll::Ready(AcceptOrShutdown::Accept(r));
                    }
                    Poll::Pending
                })
                .await
            };

            let (stream, addr) = match result {
                AcceptOrShutdown::Shutdown => break Ok(()),
                AcceptOrShutdown::Accept(Ok(conn)) => {
                    self.stats.record_accepted();
                    transient_accept_streak = 0;
                    conn
                }
                AcceptOrShutdown::Accept(Err(ref e)) if is_transient_accept_error(e) => {
                    // Back off on a streak of transient errors so a persistent
                    // accept failure (e.g. EMFILE) does not busy-spin the
                    // accept loop (h1 parity).
                    self.stats.record_transient_accept_error();
                    transient_accept_streak = transient_accept_streak.saturating_add(1);
                    let now = (self.config.time_getter)();
                    crate::time::sleep(
                        now,
                        transient_accept_backoff_delay(transient_accept_streak),
                    )
                    .await;
                    continue;
                }
                AcceptOrShutdown::Accept(Err(e)) => break Err(e),
            };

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

            let raw_handler = Arc::clone(&self.handler);
            let map_response = map_response.clone();
            let handler = Arc::new(move |request| map_response(Arc::clone(&raw_handler), request));
            let settings = self.config.settings.clone();
            let initial_connection_window_size = self.config.initial_connection_window_size;
            let shutdown_signal = self.shutdown_signal.clone();
            let in_flight_requests = Arc::clone(&self.in_flight_requests);
            let runtime_for_conn = runtime.clone();
            let max_body_size = self.config.max_body_size;
            let host_policy = self.config.allowed_hosts.clone();
            let request_timeout = self.config.request_timeout;
            let request_timeout_header_cap = self.config.request_timeout_header_cap;
            let request_drain_grace = self.config.request_drain_grace;
            let max_requests_per_connection = self.config.max_requests_per_connection;
            let idle_timeout = self.config.idle_timeout;
            let stream_idle_timeout = self.config.stream_idle_timeout;
            let conn_time_getter = self.config.time_getter;
            let transport_timeouts = self.transport_timeouts;
            let request_limits = self.request_limits;
            let malformed_header_isolation = self.malformed_header_isolation;
            #[cfg(feature = "tls")]
            let tls_acceptor = self.tls_acceptor.clone();
            #[cfg(feature = "http2-streaming")]
            let streaming = streaming.clone();
            // Check the connection's Send boundary once before the runtime's
            // nested task wrappers instantiate it for each handler type.
            let stats_for_conn = Arc::clone(&self.stats);
            let connection: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
                let peer_addr = addr;
                if let Err(err) = serve_h2_connection(
                    stream,
                    #[cfg(feature = "tls")]
                    tls_acceptor,
                    peer_addr,
                    handler,
                    settings,
                    initial_connection_window_size,
                    shutdown_signal,
                    in_flight_requests,
                    runtime_for_conn,
                    max_body_size,
                    host_policy,
                    request_timeout,
                    request_timeout_header_cap,
                    request_drain_grace,
                    max_requests_per_connection,
                    idle_timeout,
                    stream_idle_timeout,
                    conn_time_getter,
                    owned_request,
                    transport_timeouts,
                    request_limits,
                    malformed_header_isolation,
                    #[cfg(feature = "http2-streaming")]
                    streaming,
                    stats_for_conn,
                )
                .await
                {
                    // Bind unconditionally: tracing_compat::error! compiles
                    // to nothing without the tracing feature.
                    let _ = &err;
                    error!(error = %err, "h2 connection task failed");
                }
                drop(guard);
            });
            let spawn_result = spawn_connection(connection);
            match spawn_result {
                Ok(handle) => {
                    tasks.push(handle);
                    accept_count = accept_count.wrapping_add(1);
                    if accept_count.is_multiple_of(64) {
                        tasks.retain(|h| !h.is_finished());
                    }
                }
                Err(err) => {
                    self.stats.record_spawn_failure();
                    if should_retry_after_spawn_failure(&err) {
                        // Connection-scoped capacity blip: drop this
                        // connection (its guard is released when the dropped
                        // future is collected) and keep accepting (h1 parity).
                        continue;
                    }
                    break Err(io::Error::other(format!(
                        "failed to spawn h2 connection task: {err}"
                    )));
                }
            }
        };

        owner_cancel.stop_observing();
        coordinator_cancel.stop_observing();

        // Drain phase: socket lifetime is explicit (h1 D2.4 AC5 parity).
        let parked_socket = self.config.lb_compat_keep_socket.then_some(self.listener);

        if self.shutdown_signal.phase() == ShutdownPhase::Running {
            let _ = self
                .connection_manager
                .begin_drain(self.config.drain_timeout);
        }

        // Request-aware drain supervision, CONCURRENT with the connection
        // manager's own drain so connection-level accounting is untouched
        // (sequential composition breaks force_closed accounting — see the
        // h1 listener, D2.2b).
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

        let is_force_closing = self.shutdown_signal.phase() == ShutdownPhase::ForceClosing;

        for task in tasks {
            match task {
                H2ConnectionTask::Root(handle) => {
                    if let Err(payload) = (CatchUnwind { inner: handle }).await {
                        // Bind unconditionally: tracing_compat::error! compiles
                        // to nothing without the tracing feature.
                        let _ = &payload;
                        error!(
                            message = %crate::cx::scope::payload_to_string(&payload),
                            "h2 connection task panicked"
                        );
                    }
                }
                H2ConnectionTask::Owned(mut handle) => {
                    let owner = owner
                        .as_ref()
                        .expect("an owned h2 connection task has an owner context");
                    if let Err(JoinError::Panicked(payload)) = handle.join(owner).await {
                        let _ = &payload;
                        error!(message = %payload, "h2 connection task panicked");
                    }
                }
            }
        }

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

        drop(parked_socket);
        // Retain the terminal statistics when cancellation arrived during
        // the existing connection drain, after the accept observers retired.
        let _ = owner_cancel.is_requested();
        let _ = coordinator_cancel.is_requested();
        accept_result.map(|()| stats)
    }
}

/// Panic isolation for connection-task joins (HTTP/1.1 listener parity):
/// a panicked or force-cancelled task must not take down the listener's
/// drain/stats path.
/// A spawned connection task: a root-region task from [`Http2Listener::run`]
/// and its variants, or a task of the owner's region from
/// [`Http2Listener::run_in`].
enum H2ConnectionTask {
    Root(JoinHandle<()>),
    Owned(TaskHandle<()>),
}

impl H2ConnectionTask {
    fn is_finished(&self) -> bool {
        match self {
            Self::Root(handle) => handle.is_finished(),
            Self::Owned(handle) => handle.is_finished(),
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

#[cfg(test)]
#[path = "listener_inline_tests.rs"]
mod tests;
