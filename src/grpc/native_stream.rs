//! Demand-driven native HTTP/2 client for unary-input/server-streaming RPCs.
//!
//! This additive API owns one **already connected, dedicated** transport. It
//! reuses the HTTP/2 connection and gRPC message codecs; it does not spawn a
//! reader, fabricate loopback responses, or change `GrpcClient`'s legacy APIs.
//! The transport may be `TcpStream` or a caller-authenticated TLS stream. The
//! caller must verify TLS identity and negotiate `h2` before passing TLS here;
//! setting `scheme = "https"` is not authentication. For this constructor,
//! connection establishment precedes the call. [`NativeStreamEndpoint`] instead
//! dials a resolved address under a setup deadline that ends once the request
//! is written and the server's HTTP/2 SETTINGS arrive. Response headers are
//! read later, under the call deadline only.
//!
//! Polling [`NativeServerStream::message`] supplies receive demand. Dropping
//! that borrowing future preserves partial request writes, frame decoding and
//! message bytes in the stream. Dropping the **stream** closes its dedicated
//! transport; there is no detached work or implicit asynchronous drain. The
//! same is true for [`NativeServerStream::cancel`]. Neither promises RST_STREAM
//! delivery or remote-task quiescence. Use the server's owned drain facilities
//! when remote cleanup must be observed.
//!
//! A slow consumer causes no background reads or WINDOW_UPDATE emission. H2
//! still replenishes credit while a demanded message is being assembled, so
//! messages larger than a window can complete. This is bounded demand-driven
//! prefetch, not a new consumption-credit mode or a multiplexed channel.
//!
//! # Example
//!
//! ```no_run
//! use asupersync::{Cx, bytes::Bytes, net::TcpStream};
//! use asupersync::grpc::{Request, Status, codec::IdentityCodec};
//! use asupersync::grpc::native_stream::{NativeServerStream, NativeStreamConfig};
//!
//! async fn watch(cx: &Cx, io: TcpStream, bearer: &str) -> Result<(), Status> {
//!     let mut request = Request::new(Bytes::from_static(b"\x0a\x03svc"));
//!     if !request.metadata_mut().insert("authorization", format!("Bearer {bearer}")) {
//!         return Err(Status::invalid_argument("invalid authentication metadata"));
//!     }
//!     let mut stream = NativeServerStream::new(
//!         cx, io, "localhost", "/grpc.health.v1.Health/Watch",
//!         request, IdentityCodec, NativeStreamConfig::default(),
//!     )?;
//!     while let Some(protobuf_status) = stream.message().await? {
//!         // Decode or forward the protobuf payload; this example observes it.
//!         assert!(protobuf_status.len() <= 2);
//!     }
//!     Ok(())
//! }
//! ```

use crate::bytes::{Bytes, BytesMut};
use crate::codec::Decoder as _;
use crate::cx::{CancelWakerToken, Cx};
use crate::grpc::client::CompressionEncoding;
use crate::grpc::codec::{Codec, FramedCodec};
use crate::grpc::server::{format_grpc_timeout, parse_grpc_timeout};
use crate::grpc::status::{Code, GrpcError, Status, TransportErrorKind};
use crate::grpc::streaming::{Metadata, MetadataValue, Request, Streaming};
use crate::http::h2::connection::{CLIENT_PREFACE, ReceivedFrame};
use crate::http::h2::frame::PingFrame;
use crate::http::h2::{Connection, ConnectionState, Frame, FrameCodec, Header, Settings};
use crate::io::{AsyncRead, AsyncWrite, ReadBuf};
use crate::time::{Sleep, TimerDriverHandle};
use crate::types::{CancelKind, Time};
use base64::Engine as _;
use std::fmt;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

mod response;
pub(crate) use response::ResponseHead;
pub(crate) use response::{
    charge_response_field, http_fallback, insert_binary_metadata, valid_content_type,
};
mod connect;
pub(crate) use connect::DialedStream;
pub use connect::NativeStreamEndpoint;
mod duplex;
pub use duplex::{NativeDuplexEvent, NativeDuplexStream};

const FRAME_BYTES: usize = 16 * 1024;
const POLL_STEPS: usize = 32;
// Reading while writes are parked is necessary for full-duplex progress, but
// each peer control frame may enqueue a reply. Do not let a non-reading peer
// turn a demanded response into an unbounded SETTINGS/PING acknowledgement queue.
const MAX_UNFLUSHED_READ_FRAMES: usize = 32;

// Channel-backed calls carry their configured receive windows without adding
// required fields to the publicly constructible NativeStreamConfig.
#[derive(Clone, Copy, Default)]
pub(crate) struct NativeStreamWindows {
    pub(crate) connection: Option<u32>,
    pub(crate) stream: Option<u32>,
}

impl NativeStreamWindows {
    fn validate(self) -> Result<(), Status> {
        // The automatic stream WINDOW_UPDATE fires once the window drops below
        // a quarter of its initial size. That threshold is 0 for a window of 3
        // bytes or less, so such a window is never refilled and the call could
        // never receive a message.
        if self
            .connection
            .is_some_and(|size| !(65_535..=0x7fff_ffff).contains(&size))
            || self
                .stream
                .is_some_and(|size| !(4..=0x7fff_ffff).contains(&size))
        {
            return Err(Status::invalid_argument(
                "invalid native gRPC receive windows",
            ));
        }
        Ok(())
    }
}

/// Independent bounds and wire policy for one native response stream.
#[derive(Debug, Clone)]
pub struct NativeStreamConfig {
    /// Maximum serialized outbound message, before and after compression.
    pub max_send_message_size: usize,
    /// Maximum inbound message, on the wire and after decompression.
    pub max_recv_message_size: usize,
    /// Per-header-block name/value bytes plus 32 bytes per field (H2 accounting).
    /// Incoming comma-joined binary metadata also charges this limit for each
    /// retained entry, including the repeated name and per-entry overhead.
    /// Also applied to the complete outbound request header block.
    pub max_metadata_bytes: usize,
    /// Whole-call timeout, tightened by request metadata and the explicit Cx.
    /// `None` allows a long-lived watch unless another deadline applies.
    pub timeout: Option<Duration>,
    /// HTTP pseudo-header scheme; only `http` and `https` are accepted.
    /// The supplied transport, not this label, establishes TLS security.
    pub scheme: &'static str,
    /// Outbound message compression. Unavailable gzip is rejected before I/O.
    pub send_compression: CompressionEncoding,
    /// Advertise and accept gzip responses; requires the `compression` feature.
    pub accept_gzip: bool,
}

impl Default for NativeStreamConfig {
    fn default() -> Self {
        Self {
            max_send_message_size: crate::grpc::DEFAULT_MAX_MESSAGE_SIZE,
            max_recv_message_size: crate::grpc::DEFAULT_MAX_MESSAGE_SIZE,
            max_metadata_bytes: 16 * 1024,
            timeout: None,
            scheme: "http",
            send_compression: CompressionEncoding::Identity,
            accept_gzip: false,
        }
    }
}

impl NativeStreamConfig {
    fn validate(&self) -> Result<usize, Status> {
        if !matches!(self.scheme, "http" | "https")
            || self.max_metadata_bytes < 128
            || u32::try_from(self.max_metadata_bytes).is_err()
            || u32::try_from(self.max_send_message_size).is_err()
            || u32::try_from(self.max_recv_message_size).is_err()
        {
            return Err(Status::invalid_argument(
                "invalid native gRPC stream limits or scheme",
            ));
        }
        if self.max_send_message_size.checked_add(5).is_none() {
            return Err(Status::invalid_argument(
                "native send limit overflows address space",
            ));
        }
        self.max_recv_message_size
            .checked_add(5 + FRAME_BYTES)
            .ok_or_else(|| Status::invalid_argument("native receive limit overflows address space"))
    }

    fn frame_hooks(
        &self,
    ) -> Result<
        (
            Option<crate::grpc::codec::FrameCompressor>,
            Option<crate::grpc::codec::FrameDecompressor>,
        ),
        Status,
    > {
        let compressor = match self.send_compression {
            CompressionEncoding::Identity => None,
            CompressionEncoding::Gzip => Some(
                CompressionEncoding::Gzip
                    .frame_compressor()
                    .ok_or_else(|| Status::unimplemented("gzip compression is not compiled in"))?,
            ),
        };
        let decompressor = if self.accept_gzip {
            Some(
                CompressionEncoding::Gzip
                    .frame_decompressor()
                    .ok_or_else(|| {
                        Status::unimplemented("gzip decompression is not compiled in")
                    })?,
            )
        } else {
            None
        };
        Ok((compressor, decompressor))
    }
}

/// HTTP/2 liveness probes for an actively polled native RPC owner.
///
/// A probe starts after `interval` without an incoming frame. Exactly one PING
/// is outstanding; its absolute `timeout` includes local write stalls and the
/// matching ACK. Other traffic cannot extend that deadline. An unanswered
/// probe closes the dedicated connection and returns `UNAVAILABLE`.
/// [`with_progress_aware_timeout`](Self::with_progress_aware_timeout) opts into
/// starting that allowance at outbound admission and checking already-readable
/// acknowledgements before declaring a resumed owner timed out.
///
/// No background task is created. Pending `message`, initial `headers`, and
/// `next_event` waits drive probes; an unpolled owner sends nothing. Calling
/// `headers` after initial metadata is available does not drive I/O. Coordinate
/// the interval with the server's keepalive policy to avoid `too_many_pings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeStreamKeepalive {
    interval: Duration,
    timeout: Duration,
    progress_aware: bool,
}

impl NativeStreamKeepalive {
    /// Configure positive idle and acknowledgement intervals.
    pub fn new(interval: Duration, timeout: Duration) -> Result<Self, Status> {
        if interval.is_zero() || timeout.is_zero() {
            return Err(Status::invalid_argument(
                "native gRPC keepalive intervals must be positive",
            ));
        }
        Ok(Self {
            interval,
            timeout,
            progress_aware: false,
        })
    }

    /// Let a demand-driven owner resume after its consumer paused.
    ///
    /// The timeout starts when the PING enters the owner's outbound frame
    /// cursor, rather than when a buffered-message poll queues it. This is
    /// admission, not proof of delivery: partial writes and flush stalls after
    /// admission consume the same timeout. A queued probe behind earlier
    /// blocked writes has no acknowledgement deadline yet; configure a call
    /// deadline to bound that earlier work.
    ///
    /// At expiry, one bounded, nonblocking read pass may find the matching ACK
    /// or terminal response that arrived while the owner was unpolled. The
    /// pass processes at most 32 frames and respects the receive-body bound.
    /// A matching ACK is accepted even though its arrival time cannot be
    /// recovered from the transport. Other traffic never extends the expired
    /// deadline. A silent peer, parked write, exhausted read budget or full
    /// body without the ACK/terminal response still fails with `UNAVAILABLE`.
    ///
    /// No task or background I/O is created. [`new`](Self::new) retains the
    /// original strict timeout policy until this method is called.
    #[must_use]
    pub const fn with_progress_aware_timeout(mut self) -> Self {
        self.progress_aware = true;
        self
    }

    /// Whether outbound admission and bounded ready-input recovery govern timeouts.
    #[must_use]
    pub const fn is_progress_aware(self) -> bool {
        self.progress_aware
    }

    /// Idle duration before the next probe is admitted.
    #[must_use]
    pub fn interval(self) -> Duration {
        self.interval
    }

    /// Absolute allowance from probe admission through its matching ACK.
    ///
    /// The strict policy admits when queuing the probe; the progress-aware
    /// policy admits when the PING enters the outbound frame cursor.
    #[must_use]
    pub fn timeout(self) -> Duration {
        self.timeout
    }
}

/// Learned interval for connections created by one opted-in channel family.
/// The active owner's Keepalive policy remains a separate immutable snapshot.
#[derive(Debug)]
pub(crate) struct KeepaliveBackoff {
    interval: Mutex<Duration>,
}

impl KeepaliveBackoff {
    pub(crate) fn new(interval: Duration) -> Self {
        Self {
            interval: Mutex::new(interval),
        }
    }

    pub(crate) fn interval(&self) -> Duration {
        *self
            .interval
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn back_off(&self) -> (Duration, Duration) {
        let mut interval = self
            .interval
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = *interval;
        *interval = previous.saturating_mul(2);
        (previous, *interval)
    }
}

#[derive(Clone, Copy)]
enum ProbeState {
    Idle,
    Queued([u8; 8]),
    AwaitingAck([u8; 8]),
}

pub(super) struct Keepalive {
    config: NativeStreamKeepalive,
    clock: TimerDriverHandle,
    at: Time,
    timer: Pin<Box<Sleep>>,
    sequence: u64,
    state: ProbeState,
}

impl Keepalive {
    pub(super) fn new(config: NativeStreamKeepalive, clock: TimerDriverHandle) -> Self {
        let at = clock.now() + config.interval;
        let timer = Box::pin(Sleep::with_timer_driver(at, clock.clone()));
        Self {
            config,
            clock,
            at,
            timer,
            sequence: 0,
            state: ProbeState::Idle,
        }
    }

    fn arm(&mut self, duration: Duration) {
        self.at = self.clock.now() + duration;
        // Never poll a completed Sleep again, including when an ACK and the
        // next idle interval are observed in the same outer future poll.
        self.timer = Box::pin(Sleep::with_timer_driver(self.at, self.clock.clone()));
    }

    pub(super) fn poll(&mut self, task: &mut Context<'_>) -> Result<(), Status> {
        if self.config.progress_aware && matches!(self.state, ProbeState::Queued(_)) {
            // An owner returning buffered messages need not touch its transport.
            // Its completed idle timer is retired when take_probe admits I/O.
            return Ok(());
        }
        if self.clock.now() < self.at && self.timer.as_mut().poll_deadline(task).is_pending() {
            return Ok(());
        }
        match self.state {
            ProbeState::Idle => {
                self.sequence = self.sequence.checked_add(1).ok_or_else(|| {
                    Status::unavailable("native gRPC keepalive probe identifiers exhausted")
                })?;
                self.state = ProbeState::Queued(self.sequence.to_be_bytes());
                if !self.config.progress_aware {
                    self.arm(self.config.timeout);
                    // Register the new ACK deadline before a transport write/read
                    // can park this outer poll. Rearming alone registers no waker.
                    let _ = self.timer.as_mut().poll_deadline(task);
                }
                Ok(())
            }
            ProbeState::Queued(_) | ProbeState::AwaitingAck(_) => Err(Status::unavailable(
                "native gRPC keepalive acknowledgement timed out",
            )),
        }
    }

    pub(super) fn take_probe(&mut self, task: &mut Context<'_>) -> Option<Frame> {
        if let ProbeState::Queued(data) = self.state {
            self.state = ProbeState::AwaitingAck(data);
            if self.config.progress_aware {
                self.arm(self.config.timeout);
                // gate ran before this timer existed. Register here so a
                // never-waking partial write/flush still has a deadline wake.
                let _ = self.timer.as_mut().poll_deadline(task);
            }
            Some(Frame::Ping(PingFrame::new(data)))
        } else {
            None
        }
    }

    pub(super) fn observe(&mut self, frame: &Frame) -> Result<(), Status> {
        // Progress-aware expiry belongs to gate's bounded ready-input pass.
        // A transport poll may cross the deadline after gate checked it; do
        // not discard its matching ACK or terminal frame before that pass.
        if !self.config.progress_aware
            && !matches!(self.state, ProbeState::Idle)
            && self.clock.now() >= self.at
        {
            return Err(Status::unavailable(
                "native gRPC keepalive acknowledgement timed out",
            ));
        }
        match self.state {
            ProbeState::Idle => self.arm(self.config.interval),
            ProbeState::AwaitingAck(expected) if matches!(frame, Frame::Ping(ping) if ping.ack && ping.opaque_data == expected) =>
            {
                self.state = ProbeState::Idle;
                self.arm(self.config.interval);
            }
            ProbeState::Queued(_) | ProbeState::AwaitingAck(_) => {}
        }
        Ok(())
    }

    pub(super) fn can_recover_ack(&self) -> bool {
        self.config.progress_aware && matches!(self.state, ProbeState::AwaitingAck(_))
    }

    pub(super) fn is_idle(&self) -> bool {
        matches!(self.state, ProbeState::Idle)
    }
}

// A connected call may have already spent part of its budget dialing. Keep
// the original absolute value AND its clock; never reconstruct it as now + TTL.
#[derive(Clone)]
pub(crate) struct CallDeadline {
    clock: Option<TimerDriverHandle>,
    at: Option<Time>,
}

impl CallDeadline {
    pub(crate) fn capture(
        cx: &Cx,
        metadata: &Metadata,
        configured: Option<Duration>,
    ) -> Result<Self, Status> {
        let clock = cx.timer_driver();
        let timeout = request_timeout(metadata, configured)?;
        if (timeout.is_some() || cx.budget().deadline.is_some()) && clock.is_none() {
            return Err(Status::failed_precondition(
                "native gRPC deadline requires an explicit timer",
            ));
        }
        let now = clock.as_ref().map(TimerDriverHandle::now);
        let at = earlier(
            cx.budget().deadline,
            timeout.zip(now).map(|(timeout, now)| now + timeout),
        );
        let deadline = Self { clock, at };
        deadline.check()?;
        Ok(deadline)
    }

    pub(crate) fn check(&self) -> Result<(), Status> {
        if self
            .at
            .zip(self.clock.as_ref())
            .is_some_and(|(at, clock)| clock.now() >= at)
        {
            return Err(Status::deadline_exceeded(
                "native gRPC deadline expired before dispatch",
            ));
        }
        Ok(())
    }

    /// Interceptors may tighten a previously captured call deadline, but
    /// cannot restart its allowance or remove the caller's original bound.
    pub(crate) fn tighten(&mut self, metadata: &Metadata) -> Result<(), Status> {
        if let Some(timeout) = request_timeout(metadata, None)? {
            let clock = self.clock.as_ref().ok_or_else(|| {
                Status::failed_precondition("native gRPC deadline requires an explicit timer")
            })?;
            self.at = earlier(self.at, Some(clock.now() + timeout));
        }
        self.check()
    }

    /// Refresh the outgoing relative timeout from this retained clock and
    /// absolute deadline after synchronous work or admission has elapsed.
    pub(crate) fn apply_remaining(&self, metadata: &mut Metadata) -> Result<(), Status> {
        if let Some((at, clock)) = self.at.zip(self.clock.as_ref()) {
            let now = clock.now();
            if now >= at {
                return Err(Status::deadline_exceeded(
                    "native gRPC deadline expired before dispatch",
                ));
            }
            let remaining = Duration::from_nanos(at.duration_since(now));
            let _ = metadata.insert_or_replace("grpc-timeout", format_grpc_timeout(remaining));
        }
        Ok(())
    }

    /// Retain this absolute deadline and clock after returning an owned stream.
    #[cfg(feature = "http2-streaming")]
    pub(crate) fn timer(&self) -> Option<Sleep> {
        self.at
            .zip(self.clock.as_ref())
            .map(|(at, clock)| Sleep::with_timer_driver(at, clock.clone()))
    }

    /// Keep the same timer authority around an admitted unary exchange. The
    /// borrowing call future owns its transport and permits, so expiration
    /// drops those before this helper returns to its caller.
    pub(crate) async fn run<T>(
        &self,
        future: impl std::future::Future<Output = Result<T, Status>>,
    ) -> Result<T, Status> {
        let Some((at, clock)) = self.at.zip(self.clock.as_ref()) else {
            return future.await;
        };
        let mut future = std::pin::pin!(future);
        let mut timer = std::pin::pin!(Sleep::with_timer_driver(at, clock.clone()));
        poll_fn(|task| {
            if timer.as_mut().poll_deadline(task).is_ready() {
                Poll::Ready(Err(Status::deadline_exceeded(
                    "native gRPC call deadline expired",
                )))
            } else {
                future.as_mut().poll(task)
            }
        })
        .await
    }
}

/// One typed, cancellation-aware response stream over an owned native transport.
///
/// Initial metadata and terminal trailers are separate. Complete messages are
/// delivered in order, then either `Ok(None)` or one terminal error, also when
/// `headers()` returned that error first; after an explicit [`Self::cancel`]
/// the stream ends with `Ok(None)`. Later `message()` calls return `Ok(None)`;
/// inspect [`Self::status`] to retain the exact final error. EOF without
/// terminal gRPC status is never success.
/// Deadlines are observed when this object is polled. They do not start a
/// background task that closes the transport while the object is unpolled.
///
/// Retained DATA is bounded by the receive-message limit plus its five-byte
/// prefix and one H2 frame; undecoded transport bytes are bounded by two H2
/// frames. The outbound request and one encoded H2 frame have their own send
/// limit. H2 header/HPACK state and the configured metadata limit are additional.
/// Values already returned to the application and codec-owned allocations are
/// outside those byte counts. No bound on memory internal to an arbitrary
/// user-supplied codec or transport is implied.
///
/// A parked write or flush does not prevent response reads: an early refusal
/// or a flow-control update can arrive before the whole request is accepted.
/// At most 32 peer frames are processed without flushing queued output. At
/// that limit, read demand parks behind the writer instead of growing control
/// replies without bound. This accounting survives interrupted borrowing waits.
///
/// The object is movable because it never exposes a structurally pinned field;
/// the I/O trait implementation requires the transport to be `Unpin`.
pub struct NativeServerStream<IO, C> {
    io: Option<IO>,
    connection: Option<Connection>,
    frames: FrameCodec,
    codec: FramedCodec<C>,
    cx: Cx,
    cancel_waker: Option<CancelWakerToken>,
    clock: Option<TimerDriverHandle>,
    deadline: Option<Time>,
    timer: Option<Pin<Box<Sleep>>>,
    inbound: BytesMut,
    outbound: BytesMut,
    outbound_flushed: bool,
    // Set once a write fails because the peer closed the connection; the
    // stream then only reads (see write_failed).
    write_failure: Option<Status>,
    // A terminal read error belongs after the bytes returned by that read.
    // The transport retires immediately, but buffered messages/trailers survive.
    read_failure: Option<Status>,
    body: BytesMut,
    response: ResponseHead,
    body_limit: usize,
    stream_id: u32,
    final_status: Option<Status>,
    // Whether a message()/next_event() wait has returned the end yet.
    terminal_reported: bool,
    ready_messages: usize,
    unflushed_read_frames: usize,
    keepalive: Option<Keepalive>,
    // Consumed at most once by this dedicated connection's rejection signal.
    keepalive_backoff: Option<Arc<KeepaliveBackoff>>,
    outbound_allows_probe: bool,
}

impl<IO: Unpin, C> Unpin for NativeServerStream<IO, C> {}

impl<IO, C> fmt::Debug for NativeServerStream<IO, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeServerStream")
            .field("stream_id", &self.stream_id)
            .field("buffered_data_bytes", &self.body.len())
            .field("headers_received", &self.response.initial.is_some())
            .field("finished", &self.final_status.is_some())
            .finish_non_exhaustive()
    }
}

impl<IO, C> NativeServerStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: Codec,
{
    /// Construct a call without reading or writing the supplied transport.
    ///
    /// The transport must be fresh: this writes the client connection preface
    /// and owns its only request stream. The request is encoded synchronously
    /// and is never retransmitted after an interrupted borrowing wait. Header
    /// metadata cannot override transport framing or compression fields.
    ///
    /// Request `grpc-timeout`, `config.timeout`, and the explicit Cx deadline
    /// are combined by minimum. Malformed/duplicate request timeouts refuse
    /// before I/O. A deadline requires a timer attached to this Cx; an unrelated
    /// ambient timer cannot supply authority or change its time domain.
    ///
    /// # Errors
    /// Refuses invalid configuration, cancellation, exhausted deadlines,
    /// unsupported compression, invalid metadata, or request encoding failure.
    /// A refusal drops the supplied transport; it does not return it for reuse.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cx: &Cx,
        io: IO,
        authority: &str,
        path: &str,
        request: Request<C::Encode>,
        codec: C,
        config: NativeStreamConfig,
    ) -> Result<Self, Status> {
        Self::new_admitted(cx, io, authority, path, request, codec, config, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn new_admitted(
        cx: &Cx,
        io: IO,
        authority: &str,
        path: &str,
        request: Request<C::Encode>,
        codec: C,
        config: NativeStreamConfig,
        admitted: Option<CallDeadline>,
    ) -> Result<Self, Status> {
        Self::new_request(
            cx,
            io,
            authority,
            path,
            request.map(Some),
            codec,
            config,
            admitted,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_request(
        cx: &Cx,
        io: IO,
        authority: &str,
        path: &str,
        request: Request<Option<C::Encode>>,
        codec: C,
        config: NativeStreamConfig,
        admitted: Option<CallDeadline>,
        end_stream: bool,
    ) -> Result<Self, Status> {
        Self::new_request_with_windows(
            cx,
            io,
            authority,
            path,
            request,
            codec,
            config,
            admitted,
            end_stream,
            NativeStreamWindows::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_request_with_windows(
        cx: &Cx,
        io: IO,
        authority: &str,
        path: &str,
        request: Request<Option<C::Encode>>,
        codec: C,
        config: NativeStreamConfig,
        admitted: Option<CallDeadline>,
        end_stream: bool,
        windows: NativeStreamWindows,
    ) -> Result<Self, Status> {
        // Codec setup/encoding is user code too. Never let a different ambient
        // task silently supply its capabilities during synchronous construction.
        let _ambient = Cx::set_current(Some(cx.clone()));
        check_cancellation(cx)?;
        windows.validate()?;
        let body_limit = config.validate()?;
        let (compressor, decompressor) = config.frame_hooks()?;
        let admitted = match admitted {
            Some(admitted) => admitted,
            None => CallDeadline::capture(cx, request.metadata(), config.timeout)?,
        };
        admitted.check()?;
        let now = admitted.clock.as_ref().map(TimerDriverHandle::now);
        let mut headers = request_headers(
            authority,
            path,
            request.metadata(),
            &config,
            admitted.at.zip(now),
        )?;
        let mut codec = FramedCodec::with_message_size_limits(
            codec,
            config.max_send_message_size,
            config.max_recv_message_size,
        )
        .with_frame_hooks(compressor, decompressor);
        let mut request_body = BytesMut::new();
        if let Some(message) = request.into_inner() {
            codec
                .encode_message(&message, &mut request_body)
                .map_err(GrpcError::into_status)?;
        }
        check_cancellation(cx)?;
        // Both connection setup and synchronous codec work consume the same
        // absolute allowance. Refresh the wire TTL before any request I/O.
        admitted.check()?;
        let CallDeadline {
            clock,
            at: deadline,
        } = admitted;
        if let Some((at, clock)) = deadline.zip(clock.as_ref()) {
            let header = headers
                .iter_mut()
                .find(|header| header.name == "grpc-timeout")
                .expect("an admitted deadline always emits grpc-timeout");
            header.value =
                format_grpc_timeout(Duration::from_nanos(at.duration_since(clock.now())));
            let used = headers.iter().try_fold(0usize, |sum, header| {
                sum.checked_add(header.name.len())?
                    .checked_add(header.value.len())?
                    .checked_add(32)
            });
            if used.is_none_or(|used| used > config.max_metadata_bytes) {
                return Err(Status::resource_exhausted(
                    "outbound gRPC metadata exceeds its byte limit",
                ));
            }
        }
        let mut settings = Settings {
            max_header_list_size: u32::try_from(config.max_metadata_bytes).map_err(|_| {
                Status::invalid_argument("metadata limit exceeds H2 representation")
            })?,
            ..Settings::client()
        };
        if let Some(size) = windows.stream {
            settings.initial_window_size = size;
        }
        let mut connection = Connection::client(settings);
        connection.queue_initial_settings();
        if let Some(size) = windows.connection {
            connection
                .set_initial_connection_recv_window(size)
                .map_err(|error| {
                    Status::invalid_argument(format!(
                        "invalid native gRPC connection window: {error}"
                    ))
                })?;
        }
        let stream_id = connection.open_stream(headers, false).map_err(|error| {
            Status::invalid_argument(format!("open native gRPC request: {error}"))
        })?;
        if !request_body.is_empty() || end_stream {
            connection
                .send_data(stream_id, request_body.freeze(), end_stream)
                .map_err(|error| Status::internal(format!("queue native gRPC request: {error}")))?;
        }
        let timer = deadline
            .zip(clock.as_ref())
            .map(|(at, clock)| Box::pin(Sleep::with_timer_driver(at, clock.clone())));
        Ok(Self {
            io: Some(io),
            connection: Some(connection),
            frames: FrameCodec::new(),
            codec,
            cx: cx.clone(),
            cancel_waker: None,
            clock,
            deadline,
            timer,
            inbound: BytesMut::new(),
            outbound: BytesMut::from(CLIENT_PREFACE),
            outbound_flushed: false,
            write_failure: None,
            read_failure: None,
            body: BytesMut::new(),
            response: ResponseHead::new(config.max_metadata_bytes, config.accept_gzip),
            body_limit,
            stream_id,
            final_status: None,
            ready_messages: 0,
            terminal_reported: false,
            unflushed_read_frames: 0,
            keepalive: None,
            keepalive_backoff: None,
            outbound_allows_probe: false,
        })
    }

    pub(crate) fn with_keepalive_backoff(mut self, backoff: Option<Arc<KeepaliveBackoff>>) -> Self {
        self.keepalive_backoff = backoff;
        self
    }

    /// Enable demand-driven HTTP/2 keepalive on this dedicated connection.
    ///
    /// The explicit constructor context must provide a timer. This can be set
    /// once before terminal completion; replacing an outstanding probe would
    /// discard its liveness deadline and is refused. Setup timeouts remain
    /// independent. No work progresses while this owner is unpolled.
    pub fn with_keepalive(mut self, config: NativeStreamKeepalive) -> Result<Self, Status> {
        if self.keepalive.is_some() || self.final_status.is_some() || self.read_failure.is_some() {
            return Err(Status::failed_precondition(
                "native gRPC keepalive requires a live owner without a probe policy",
            ));
        }
        check_cancellation(&self.cx)?;
        let clock = self.cx.timer_driver().ok_or_else(|| {
            Status::failed_precondition("native gRPC keepalive requires an explicit timer")
        })?;
        self.keepalive = Some(Keepalive::new(config, clock));
        Ok(self)
    }

    /// Wait for initial response headers, without consuming a message.
    /// Dropping this borrowing wait preserves all transport progress.
    pub async fn headers(&mut self) -> Result<&Metadata, Status> {
        poll_fn(|task| self.poll_headers(task)).await?;
        self.response
            .initial
            .as_ref()
            .ok_or_else(|| Status::internal("native gRPC response lacks initial metadata"))
    }

    /// Drive the connection until the server's HTTP/2 SETTINGS have arrived
    /// and every currently sendable request frame, including our SETTINGS
    /// acknowledgement, has been written. Frames read on the way are kept for
    /// `headers()` and `message()`.
    ///
    /// Connection setup ends here rather than at the response headers:
    /// grpc-go and grpc-java servers send those with the first message, so a
    /// Watch whose first event is slow must not be bounded by setup.
    pub(super) async fn establish(&mut self) -> Result<(), Status> {
        poll_fn(|task| self.poll_established(task)).await
    }

    /// Read one typed message, or the call's terminal result.
    /// A dropped borrowing wait can be resumed; no background work continues.
    pub async fn message(&mut self) -> Result<Option<C::Decode>, Status> {
        poll_fn(|task| self.poll_message(task)).await.transpose()
    }

    /// Initial metadata once received; distinct from terminal trailers.
    #[must_use]
    pub fn initial_metadata(&self) -> Option<&Metadata> {
        self.response.initial.as_ref()
    }

    /// Terminal trailer metadata once received, including for non-OK calls.
    #[must_use]
    pub fn trailers(&self) -> Option<&Metadata> {
        self.response.trailers.as_ref()
    }

    /// Exact terminal result after the stream has finished or been cancelled.
    /// `Some(OK)` is only recorded after the required terminal status is read.
    #[must_use]
    pub fn status(&self) -> Option<&Status> {
        self.final_status.as_ref()
    }

    /// Current retained application DATA bytes, not allocator capacity or HPACK.
    #[must_use]
    pub fn buffered_data_bytes(&self) -> usize {
        self.body.len()
    }

    /// Close the dedicated transport immediately. No asynchronous write occurs.
    /// A final result already observed is preserved; otherwise records CANCELLED.
    pub fn cancel(&mut self) {
        if self.final_status.is_none() {
            self.finish(Status::cancelled(
                "native gRPC stream cancelled by its owner",
            ));
        }
        // The owner ended it: later waits end with Ok(None).
        self.terminal_reported = true;
    }

    /// Once the call ended: `Some(Some(status))` the first time a
    /// `message()`/`next_event()` wait finds a non-OK end it has not returned
    /// (`headers()`, `queue_message()` or `close_requests()` reported it
    /// first), so a drain loop never ends in `Ok(None)` after a failure; then
    /// `Some(None)`. `None` while the call is live.
    fn take_unreported_end(&mut self) -> Option<Option<Status>> {
        let status = self.final_status.as_ref()?;
        let unreported = !self.terminal_reported && status.code() != Code::Ok;
        self.terminal_reported = true;
        Some(unreported.then(|| status.clone()))
    }

    /// Check cancellation and the deadline for an owner that holds the call
    /// without driving it (a legacy request sink parked at its response
    /// window), registering `task` for both. Unlike `gate` this admits no
    /// keepalive probe and reads nothing. An error, or an already ended call,
    /// returns the call's final status.
    pub(crate) fn gate_without_io(&mut self, task: &mut Context<'_>) -> Result<(), Status> {
        if let Some(status) = &self.final_status {
            return Err(status.clone());
        }
        let _ambient = Cx::set_current(Some(self.cx.clone()));
        self.gate_deadline(task).map_err(|error| self.finish(error))
    }

    fn gate_deadline(&mut self, task: &mut Context<'_>) -> Result<(), Status> {
        check_cancellation(&self.cx)?;
        self.cancel_waker = Some(
            self.cx
                .refresh_cancel_waker(self.cancel_waker, task.waker()),
        );
        check_cancellation(&self.cx)?;
        // poll_deadline: a racing cancellation is not an elapsed deadline.
        if self
            .deadline
            .zip(self.clock.as_ref())
            .is_some_and(|(at, clock)| clock.now() >= at)
            || self
                .timer
                .as_mut()
                .is_some_and(|timer| timer.as_mut().poll_deadline(task).is_ready())
        {
            return Err(Status::deadline_exceeded(
                "native gRPC stream deadline exceeded",
            ));
        }
        Ok(())
    }

    fn gate(&mut self, task: &mut Context<'_>) -> Result<(), Status> {
        self.gate_deadline(task)?;
        let expired = self
            .keepalive
            .as_mut()
            .and_then(|keepalive| keepalive.poll(task).err());
        if let Some(error) = expired {
            // The peer may already have ended the response, its trailers unread
            // while the owner consumed buffered messages. A finished call needs
            // no liveness verdict, and UNAVAILABLE would invite a retry of a
            // completed call. Read what has already arrived (without blocking,
            // and only while the body can take another frame). Progress-aware
            // probes also admit a matching ACK within this one bounded pass;
            // unrelated frames cannot restart an expired probe's allowance.
            let recover_ack = self.keepalive.as_ref().is_some_and(|keepalive| {
                keepalive.config.progress_aware
                    && matches!(keepalive.state, ProbeState::AwaitingAck(_))
            });
            if !recover_ack {
                self.keepalive = None;
            }
            for _ in 0..POLL_STEPS {
                if self.response.ended
                    || self.body.len().saturating_add(FRAME_BYTES) > self.body_limit
                {
                    break;
                }
                match self.poll_received(task) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(read)) => return Err(read),
                    Poll::Pending => break,
                }
                if self.read_failure.is_some() {
                    // A failed read can still supply DATA and terminal trailers.
                    // Let the ordinary message loop drain them before deciding
                    // the call's outcome; it also enforces the body bound.
                    return Ok(());
                }
                if recover_ack {
                    self.gate_deadline(task)?;
                    let keepalive = self.keepalive.as_ref().expect("recovering probe");
                    if matches!(keepalive.state, ProbeState::Idle) {
                        return Ok(());
                    }
                }
            }
            if !self.response.ended {
                return Err(error);
            }
            self.keepalive = None;
        }
        Ok(())
    }

    fn poll_headers(&mut self, task: &mut Context<'_>) -> Poll<Result<(), Status>> {
        let _ambient = Cx::set_current(Some(self.cx.clone()));
        if let Some(status) = &self.final_status {
            return Poll::Ready(if status.code() == Code::Ok {
                Ok(())
            } else {
                Err(status.clone())
            });
        }
        for _ in 0..POLL_STEPS {
            if let Err(error) = self.gate(task) {
                return Poll::Ready(Err(self.finish(error)));
            }
            if self.response.initial.is_some() {
                return Poll::Ready(Ok(()));
            }
            match self.poll_received(task) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(self.finish(error))),
                Poll::Pending => return Poll::Pending,
            }
        }
        task.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_established(&mut self, task: &mut Context<'_>) -> Poll<Result<(), Status>> {
        let _ambient = Cx::set_current(Some(self.cx.clone()));
        if let Some(status) = &self.final_status {
            return Poll::Ready(if status.code() == Code::Ok {
                Ok(())
            } else {
                Err(status.clone())
            });
        }
        for _ in 0..POLL_STEPS {
            if let Err(error) = self.gate(task) {
                return Poll::Ready(Err(self.finish(error)));
            }
            // The server has answered, so it received the request headers.
            // Setup is over: message() decodes the response, which bounds its
            // retention, and keeps flushing the rest of the request. Reading
            // further here would keep appending undecoded DATA to the body.
            if self.response.initial.is_some() || self.response.ended {
                return Poll::Ready(Ok(()));
            }
            if self.read_failure.is_none()
                && self
                    .connection
                    .as_ref()
                    .is_some_and(|connection| connection.state() != ConnectionState::Handshaking)
            {
                // The peer's SETTINGS are in. Flow-blocked request DATA does
                // not hold setup: it moves once the server grants credit.
                match self.poll_outbound(task) {
                    Poll::Ready(Ok(())) => {
                        self.unflushed_read_frames = 0;
                        return Poll::Ready(Ok(()));
                    }
                    // The peer closed the connection: read what it sent.
                    Poll::Ready(Err(_)) if self.write_failure.is_some() => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(self.finish(error))),
                    // Keep reading while the write is parked (see poll_received).
                    Poll::Pending => {}
                }
            }
            match self.poll_received(task) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(self.finish(error))),
                Poll::Pending => return Poll::Pending,
            }
        }
        task.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_message(&mut self, task: &mut Context<'_>) -> Poll<Option<Result<C::Decode, Status>>> {
        if let Some(end) = self.take_unreported_end() {
            return Poll::Ready(end.map(Err));
        }
        let polled = self.poll_live_message(task);
        self.terminal_reported |= matches!(polled, Poll::Ready(None | Some(Err(_))));
        polled
    }

    fn poll_live_message(
        &mut self,
        task: &mut Context<'_>,
    ) -> Poll<Option<Result<C::Decode, Status>>> {
        let _ambient = Cx::set_current(Some(self.cx.clone()));
        if self.final_status.is_some() {
            return Poll::Ready(None);
        }
        if self.ready_messages == POLL_STEPS {
            self.ready_messages = 0;
            task.waker().wake_by_ref();
            return Poll::Pending;
        }
        for _ in 0..POLL_STEPS {
            if let Err(error) = self.gate(task) {
                return Poll::Ready(Some(Err(self.finish(error))));
            }
            if self.response.initial.is_some() {
                match self.codec.decode_message_with_negotiated_encoding(
                    &mut self.body,
                    self.response.encoding.as_deref(),
                ) {
                    Ok(Some(value)) => {
                        // User codecs can do synchronous work. Do not publish
                        // a late value after that work exhausts the deadline.
                        if let Err(error) = self.gate(task) {
                            return Poll::Ready(Some(Err(self.finish(error))));
                        }
                        self.ready_messages += 1;
                        return Poll::Ready(Some(Ok(value)));
                    }
                    Ok(None) => {}
                    Err(error) => return Poll::Ready(Some(Err(self.finish(error.into_status())))),
                }
            }
            if self.response.ended {
                let status = if self.body.is_empty() {
                    self.response
                        .terminal
                        .take()
                        .unwrap_or_else(|| Status::internal("missing gRPC terminal status"))
                } else {
                    Status::internal("truncated gRPC message before stream termination")
                };
                let ok = status.code() == Code::Ok;
                let status = self.finish(status);
                return Poll::Ready(if ok { None } else { Some(Err(status)) });
            }
            match self.poll_received(task) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Some(Err(self.finish(error)))),
                Poll::Pending => return Poll::Pending,
            }
        }
        task.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_received(&mut self, task: &mut Context<'_>) -> Poll<Result<(), Status>> {
        // Keep attempting writes first, but never require a socket/TLS write
        // to finish before looking for the peer's response. Both peers may be
        // waiting for the other direction to drain. The write cursor remains
        // in `outbound`, including across a dropped headers()/message() wait.
        if self.write_failure.is_none() && self.read_failure.is_none() {
            match self.poll_outbound(task) {
                Poll::Ready(Ok(())) => self.unflushed_read_frames = 0,
                // The peer closed the connection: read what it sent first.
                Poll::Ready(Err(_)) if self.write_failure.is_some() => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending if self.unflushed_read_frames >= MAX_UNFLUSHED_READ_FRAMES => {
                    // poll_outbound registered the write/flush waker (or requested
                    // a cooperative continuation). Do not self-wake a parked writer.
                    return Poll::Pending;
                }
                Poll::Pending => {}
            }
        }
        for _ in 0..POLL_STEPS {
            self.gate_deadline(task)?;
            match self.frames.decode(&mut self.inbound) {
                Ok(Some(frame)) => {
                    self.unflushed_read_frames += 1;
                    if let Some(keepalive) = &mut self.keepalive {
                        if let Err(error) = keepalive.observe(&frame) {
                            return Poll::Ready(Err(error));
                        }
                    }
                    let received = self
                        .connection
                        .as_mut()
                        .expect("live connection")
                        .process_frame(frame)
                        .map_err(|error| {
                            Status::internal(format!("invalid HTTP/2 response: {error}"))
                        });
                    return Poll::Ready(received.and_then(|frame| self.observe(frame)));
                }
                Ok(None) => {}
                Err(error) => {
                    return Poll::Ready(Err(Status::internal(format!(
                        "decode HTTP/2 response: {error}"
                    ))));
                }
            }
            if let Some(error) = &self.read_failure {
                return Poll::Ready(Err(error.clone()));
            }
            let mut bytes = [0_u8; FRAME_BYTES];
            let offered = bytes.len();
            let start = bytes.as_ptr();
            let mut read = ReadBuf::new(&mut bytes);
            let result =
                Pin::new(self.io.as_mut().expect("live transport")).poll_read(task, &mut read);
            // A transport callback can cancel the owner or exhaust its deadline.
            // Do not publish a value or retry an Interrupted read afterward.
            self.gate_deadline(task)?;
            if !crate::io::transfer_session::filled_in_place(read.filled(), start, offered) {
                return Poll::Ready(Err(Status::internal(
                    "transport replaced the HTTP/2 response read buffer",
                )));
            }
            let received = read.filled();
            if self.inbound.len().saturating_add(received.len()) > 2 * FRAME_BYTES {
                return Poll::Ready(Err(Status::resource_exhausted(
                    "native HTTP/2 input buffer bound exceeded",
                )));
            }
            // ReadBuf records consumed bytes independently of readiness/error.
            // Preserve the prefix before interpreting the transport result.
            self.inbound.extend_from_slice(received);
            match result {
                Poll::Ready(Ok(())) if received.is_empty() => {
                    self.read_failed(Status::unavailable(
                        "HTTP/2 EOF before terminal gRPC status",
                    ));
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Poll::Ready(Err(error)) => {
                    let status = self.transport_status(error);
                    self.read_failed(status);
                    // Yield to the caller's decoder before exposing the error.
                    // Read-ahead may already have accumulated complete messages.
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending if received.is_empty() => return Poll::Pending,
                Poll::Pending | Poll::Ready(Ok(())) => {}
            }
        }
        task.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_outbound(&mut self, task: &mut Context<'_>) -> Poll<Result<(), Status>> {
        self.outbound_flushed = false;
        if let Some(failure) = &self.read_failure {
            return Poll::Ready(Err(failure.clone()));
        }
        if let Some(failure) = &self.write_failure {
            return Poll::Ready(Err(failure.clone()));
        }
        for _ in 0..POLL_STEPS {
            if self.outbound.is_empty() {
                // The preface must be followed by SETTINGS. A PING also must
                // not split a HEADERS/CONTINUATION block. The previous encoded
                // frame has completely left our byte cursor before this point.
                let probe = if self.outbound_allows_probe {
                    self.keepalive
                        .as_mut()
                        .and_then(|keepalive| keepalive.take_probe(task))
                } else {
                    None
                };
                match probe.or_else(|| {
                    self.connection
                        .as_mut()
                        .expect("live connection")
                        .next_frame()
                }) {
                    Some(frame) => {
                        match &frame {
                            Frame::Settings(settings) if !settings.ack => {
                                self.outbound_allows_probe = true
                            }
                            Frame::Headers(headers) => {
                                self.outbound_allows_probe = headers.end_headers
                            }
                            Frame::Continuation(continuation) => {
                                self.outbound_allows_probe = continuation.end_headers
                            }
                            _ => {}
                        }
                        if let Err(error) = frame.encode(&mut self.outbound) {
                            return Poll::Ready(Err(Status::internal(format!(
                                "encode HTTP/2 request: {error}"
                            ))));
                        }
                    }
                    None => {
                        return match Pin::new(self.io.as_mut().expect("live transport"))
                            .poll_flush(task)
                        {
                            Poll::Ready(Ok(())) => {
                                self.outbound_flushed = true;
                                Poll::Ready(Ok(()))
                            }
                            Poll::Ready(Err(error)) => Poll::Ready(Err(self.write_failed(error))),
                            Poll::Pending => Poll::Pending,
                        };
                    }
                }
            }
            match Pin::new(self.io.as_mut().expect("live transport"))
                .poll_write(task, &self.outbound)
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(Status::unavailable(
                        "zero progress writing HTTP/2 request",
                    )));
                }
                Poll::Ready(Ok(written)) if written > self.outbound.len() => {
                    return Poll::Ready(Err(Status::internal(
                        "transport overreported HTTP/2 write progress",
                    )));
                }
                Poll::Ready(Ok(written)) => self.outbound.advance(written),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(self.write_failed(error))),
                Poll::Pending => return Poll::Pending,
            }
        }
        task.waker().wake_by_ref();
        Poll::Pending
    }

    fn observe(&mut self, frame: Option<ReceivedFrame>) -> Result<(), Status> {
        match frame {
            Some(ReceivedFrame::Headers {
                stream_id,
                headers,
                end_stream,
            }) if stream_id == self.stream_id => self.response.headers(headers, end_stream),
            Some(ReceivedFrame::Data {
                stream_id,
                data,
                end_stream,
            }) if stream_id == self.stream_id => {
                self.response.data(end_stream)?;
                if self.body.len().saturating_add(data.len()) > self.body_limit {
                    return Err(Status::resource_exhausted(
                        "gRPC DATA retention bound exceeded",
                    ));
                }
                self.body.extend_from_slice(&data);
                Ok(())
            }
            Some(ReceivedFrame::Reset {
                stream_id,
                error_code,
            }) if stream_id == self.stream_id => Err(Status::from_h2_rst_stream_code(error_code)),
            Some(ReceivedFrame::GoAway {
                last_stream_id,
                error_code,
                debug_data,
            }) => {
                if error_code == crate::http::h2::ErrorCode::EnhanceYourCalm
                    && debug_data.as_ref() == b"too_many_pings"
                {
                    // This owner is the connection, including in duplex calls.
                    // Remove its notification before updating shared state so a
                    // repeated GOAWAY cannot multiply the same rejection twice.
                    if let Some(backoff) = self.keepalive_backoff.take() {
                        let (previous, next) = backoff.back_off();
                        let previous_interval_ns = previous.as_nanos().to_string();
                        let next_interval_ns = next.as_nanos().to_string();
                        self.cx.trace_with_fields(
                            "grpc.keepalive_backoff",
                            &[
                                ("previous_interval_ns", &previous_interval_ns),
                                ("next_interval_ns", &next_interval_ns),
                            ],
                        );
                        crate::tracing_compat::warn!(
                            previous_interval_ns = %previous_interval_ns,
                            next_interval_ns = %next_interval_ns,
                            "gRPC peer rejected keepalive frequency; backing off future connections"
                        );
                    }
                }
                if last_stream_id < self.stream_id
                    || error_code != crate::http::h2::ErrorCode::NoError
                {
                    Err(Status::unavailable(
                        "HTTP/2 GOAWAY refused the active gRPC stream",
                    ))
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }

    fn transport_status(&self, error: std::io::Error) -> Status {
        check_cancellation(&self.cx)
            .err()
            .unwrap_or_else(|| io_status(error))
    }

    fn read_failed(&mut self, status: Status) {
        self.read_failure = Some(self.write_failure.clone().unwrap_or(status));
        self.outbound_flushed = false;
        self.outbound = BytesMut::new();
        self.keepalive = None;
        self.io = None;
    }

    // A server that ended the call and closed the connection (a draining
    // grpc-go server does) fails our next write, while its response and
    // terminal status may already be waiting to be read. Reporting the write
    // failure would turn even an OK into a retryable UNAVAILABLE, and a retry
    // would repeat a completed upload. So stop writing and read: the peer's
    // status wins, and this failure is reported only if none arrives
    // (br-asupersync-244ump).
    fn write_failed(&mut self, error: std::io::Error) -> Status {
        let peer_closed = matches!(
            error.kind(),
            std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
        );
        let status = self.transport_status(error);
        if peer_closed && check_cancellation(&self.cx).is_ok() {
            self.outbound = BytesMut::new();
            self.write_failure = Some(status.clone());
        }
        status
    }

    fn finish(&mut self, status: Status) -> Status {
        self.final_status = Some(status.clone());
        if let Some(token) = self.cancel_waker.take() {
            self.cx.clear_cancel_waker(token);
        }
        self.timer = None;
        self.keepalive = None;
        self.keepalive_backoff = None;
        self.io = None;
        self.connection = None;
        self.inbound = BytesMut::new();
        self.outbound = BytesMut::new();
        self.body = BytesMut::new();
        self.unflushed_read_frames = 0;
        status
    }
}

impl<IO, C> Drop for NativeServerStream<IO, C> {
    fn drop(&mut self) {
        if let Some(token) = self.cancel_waker.take() {
            self.cx.clear_cancel_waker(token);
        }
    }
}

impl<IO, C> Streaming for NativeServerStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
    C: Codec,
{
    type Message = C::Decode;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<C::Decode, Status>>> {
        self.get_mut().poll_message(cx)
    }
}

fn earlier(first: Option<Time>, second: Option<Time>) -> Option<Time> {
    match (first, second) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

pub(crate) fn check_cancellation(cx: &Cx) -> Result<(), Status> {
    cx.checkpoint()
        .map_err(|_| match cx.cancel_reason().map(|reason| reason.kind) {
            Some(CancelKind::Deadline | CancelKind::Timeout) => {
                Status::deadline_exceeded("native gRPC caller deadline elapsed")
            }
            Some(CancelKind::PollQuota | CancelKind::CostBudget) => {
                Status::resource_exhausted("native gRPC caller budget exhausted")
            }
            _ => Status::cancelled("native gRPC caller cancelled"),
        })
}

fn io_status(error: std::io::Error) -> Status {
    GrpcError::transport_kind(
        TransportErrorKind::from_io_error_kind(error.kind()),
        format!("native gRPC transport: {error}"),
    )
    .into_status()
}

fn request_timeout(
    metadata: &Metadata,
    configured: Option<Duration>,
) -> Result<Option<Duration>, Status> {
    let mut peer = None;
    for (_, value) in metadata.iter().filter(|(key, _)| *key == "grpc-timeout") {
        if peer.is_some() {
            return Err(Status::invalid_argument("duplicate grpc-timeout"));
        }
        let MetadataValue::Ascii(value) = value else {
            return Err(Status::invalid_argument("binary grpc-timeout"));
        };
        peer = Some(
            parse_grpc_timeout(value)
                .ok_or_else(|| Status::invalid_argument("malformed grpc-timeout"))?,
        );
    }
    Ok(match (configured, peer) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    })
}

fn request_headers(
    authority: &str,
    path: &str,
    metadata: &Metadata,
    config: &NativeStreamConfig,
    deadline: Option<(Time, Time)>,
) -> Result<Vec<Header>, Status> {
    let valid_path = path
        .strip_prefix('/')
        .and_then(|path| path.split_once('/'))
        .is_some_and(|(service, method)| {
            !service.is_empty() && !method.is_empty() && !method.contains('/')
        });
    if authority.len() > config.max_metadata_bytes || path.len() > config.max_metadata_bytes {
        return Err(Status::resource_exhausted(
            "outbound gRPC route exceeds metadata bound",
        ));
    }
    if !valid_path
        || path
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || matches!(byte, b'?' | b'#' | b'\\'))
        || authority.is_empty()
        || authority.bytes().any(|byte| {
            !byte.is_ascii_graphic() || matches!(byte, b'/' | b'\\' | b'?' | b'#' | b'@')
        })
    {
        return Err(Status::invalid_argument(
            "invalid native gRPC authority or method path",
        ));
    }
    let mut headers = vec![
        Header::new(":method", "POST"),
        Header::new(":scheme", config.scheme),
        Header::new(":authority", authority),
        Header::new(":path", path),
        Header::new("content-type", "application/grpc"),
        Header::new("te", "trailers"),
    ];
    if config.send_compression == CompressionEncoding::Gzip {
        headers.push(Header::new("grpc-encoding", "gzip"));
    }
    headers.push(Header::new(
        "grpc-accept-encoding",
        if config.accept_gzip {
            "identity,gzip"
        } else {
            "identity"
        },
    ));
    if let Some((at, now)) = deadline {
        headers.push(Header::new(
            "grpc-timeout",
            format_grpc_timeout(Duration::from_nanos(at.duration_since(now))),
        ));
    }
    let mut used = headers
        .iter()
        .try_fold(0usize, |sum, header| {
            sum.checked_add(header.name.len())?
                .checked_add(header.value.len())?
                .checked_add(32)
        })
        .ok_or_else(|| Status::resource_exhausted("outbound metadata size overflow"))?;
    if used > config.max_metadata_bytes {
        return Err(Status::resource_exhausted(
            "outbound gRPC metadata exceeds its byte limit",
        ));
    }
    for (key, value) in metadata.iter() {
        if key == "grpc-timeout" {
            continue;
        }
        if key.starts_with(':')
            || matches!(
                key,
                "content-type"
                    | "content-length"
                    | "te"
                    | "host"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "upgrade"
                    | "grpc-status"
                    | "grpc-message"
                    | "grpc-status-details-bin"
                    | "grpc-encoding"
                    | "grpc-accept-encoding"
            )
        {
            return Err(Status::invalid_argument(
                "outbound metadata overrides a transport field",
            ));
        }
        // Account for expansion before cloning/encoding user metadata.
        let value_len = match value {
            MetadataValue::Ascii(value) => Some(value.len()),
            MetadataValue::Binary(value) => (value.len() / 3).checked_mul(4).and_then(|len| {
                len.checked_add(match value.len() % 3 {
                    0 => 0,
                    1 => 2,
                    _ => 3,
                })
            }),
        };
        used = value_len
            .and_then(|len| used.checked_add(len))
            .and_then(|len| len.checked_add(key.len()))
            .and_then(|len| len.checked_add(32))
            .ok_or_else(|| Status::resource_exhausted("outbound metadata size overflow"))?;
        if used > config.max_metadata_bytes {
            return Err(Status::resource_exhausted(
                "outbound gRPC metadata exceeds its byte limit",
            ));
        }
        let value = match value {
            MetadataValue::Ascii(value) => value.clone(),
            MetadataValue::Binary(value) => {
                base64::engine::general_purpose::STANDARD_NO_PAD.encode(value)
            }
        };
        headers.push(Header::new(key, value));
    }
    Ok(headers)
}

#[cfg(test)]
mod tests;
