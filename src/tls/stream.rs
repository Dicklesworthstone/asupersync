//! TLS stream implementation.
//!
//! This module provides `TlsStream` that wraps an underlying transport stream
//! and implements `AsyncRead` + `AsyncWrite` with TLS encryption.

#[cfg(feature = "tls")]
mod channel_binding;

#[cfg(feature = "tls")]
use super::early_data::{EarlyDataProvenance, EarlyDataTrackerHandle};
#[cfg(feature = "tls")]
use super::error::TlsError;
#[cfg(feature = "tls")]
use crate::io::{AsyncRead, AsyncWrite, ReadBuf};

// When tracing integration is enabled, the `debug!/trace!/error!` macros come from `tracing`.
// Import them explicitly so unqualified macro calls in this module compile under all feature sets.
#[cfg(all(feature = "tracing-integration", feature = "tls"))]
use crate::tracing_compat::{debug, error, trace};

#[cfg(feature = "tls")]
use rustls::{ClientConnection, ServerConnection};

#[cfg(feature = "tls")]
use std::io;
#[cfg(feature = "tls")]
use std::pin::Pin;
#[cfg(feature = "tls")]
use std::task::{Context, Poll};

// Bound record-draining work even when a transport always accepts tiny slices.
// One step may retry once after flushing a full transport buffer. The same
// budget spans handshake and application work within a public read/write poll.
#[cfg(feature = "tls")]
const TLS_WRITE_STEPS_PER_POLL: usize = 64;

// Some async transports use Interrupted to acknowledge cancellation, not just
// a signal. Preserve that terminal interruption; checkpoint also honors masks.
#[cfg(feature = "tls")]
fn interrupted_io_is_retryable() -> bool {
    !crate::cx::Cx::with_current(|cx| cx.checkpoint().is_err()).unwrap_or(false)
}

/// Internal state of the TLS stream.
#[cfg(any(feature = "tls", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlsState {
    /// Handshake in progress.
    Handshaking,
    /// TLS session is established.
    Ready,
    /// Local write-side shutdown initiated; reads may continue until peer close.
    ShuttingDown,
    /// Connection is closed.
    Closed,
}

#[cfg(any(feature = "tls", test))]
impl TlsState {
    const fn requires_handshake(self) -> bool {
        matches!(self, Self::Handshaking)
    }

    const fn allows_application_io(self) -> bool {
        matches!(self, Self::Ready)
    }

    const fn shutdown_pending(self) -> bool {
        matches!(self, Self::ShuttingDown)
    }

    const fn is_terminal(self) -> bool {
        matches!(self, Self::Closed)
    }
}

/// A TLS stream wrapping an underlying async transport.
///
/// This implements `AsyncRead` and `AsyncWrite`, transparently encrypting
/// and decrypting data over the underlying connection.
///
/// # Write Failures
///
/// During `poll_write`, a zero-byte transport write with TLS records pending
/// fails the stream with `WriteZero`; it is not retryable backpressure. Plaintext
/// accepted by rustls is counted once before that retained error is reported
/// by subsequent I/O. A successful write alone does not guarantee delivery.
///
/// # Cooperative Progress
///
/// Record draining yields after a bounded number of transport-write steps,
/// even when every short write succeeds. It wakes the current task before
/// yielding and keeps partial records in the stream. After plaintext has been
/// accepted, `poll_write` still reports that byte count rather than `Pending`;
/// use `poll_flush` to drive all accepted data through the transport.
/// A read that would otherwise wait also makes bounded progress on queued
/// writes and transport buffering, so a request is not stranded when its writer
/// switches to awaiting the response. Available plaintext and read errors take
/// precedence over that work: a blocked writer does not block incoming data.
/// Cancelling a read does not roll back previously accepted outgoing bytes.
/// Output errors encountered by that read are retained as terminal write errors.
/// An `Interrupted` transport error is retried only if the current context's
/// checkpoint does not acknowledge cancellation. Cancellation masks remain
/// effective. This does not add a cancellation observer to parked transports.
///
/// # Cancel-Safety
///
/// - `poll_read` is cancel-safe (partial reads don't lose data)
/// - `poll_write` is NOT cancel-safe during handshake
/// - `poll_shutdown` is NOT cancel-safe
#[cfg(feature = "tls")]
pub struct TlsStream<IO> {
    io: IO,
    conn: TlsConnection,
    state: TlsState,
    /// The wrapper completed negotiation, including its required final
    /// transport flush. Keep this separate from rustls's internal state so
    /// certificate metadata cannot make an incomplete/failed handshake look
    /// established, while remaining inspectable after a later clean close.
    handshake_completed: bool,
    read_closed: bool,
    /// Authenticated close_notify received; plaintext may still be buffered.
    peer_closed: bool,
    /// Our close_notify and preceding records reached the flushed transport.
    shutdown_flushed: bool,
    /// The transport accepted TLS bytes since its last successful flush.
    transport_needs_flush: bool,
    /// The error that ended reading, reported again by every later read.
    read_error: Option<(io::ErrorKind, String)>,
    /// A fatal transport write error must not let callers retry accepted
    /// plaintext or receive a spurious successful flush/shutdown.
    write_error: Option<(io::ErrorKind, String)>,
    /// Whether this server stream is allowed to capture TLS 1.3 0-RTT early data
    /// from rustls and expose exact byte-range provenance to an enforcing caller.
    early_data_enabled: bool,
    /// Decrypted TLS 1.3 0-RTT early-data bytes drained from `ServerConnection::early_data()`
    /// upon handshake completion, served strictly ahead of 1-RTT bytes so a single
    /// `poll_read` never mixes 0-RTT and 1-RTT plaintext.
    early_data_buf: Vec<u8>,
    /// Read cursor inside `early_data_buf`.
    early_data_offset: usize,
    /// Trustworthy atomic provenance shared with the HTTP request boundary.
    early_data_tracker: EarlyDataTrackerHandle,
}

/// Fallback `TlsStream` when TLS is disabled.
#[cfg(not(feature = "tls"))]
pub struct TlsStream<IO> {
    io: IO,
    _marker: std::marker::PhantomData<()>,
}

/// Wrapper to handle both client and server connections.
#[cfg(feature = "tls")]
enum TlsConnection {
    Client(ClientConnection),
    Server(ServerConnection),
}

#[cfg(feature = "tls")]
impl TlsConnection {
    fn is_handshaking(&self) -> bool {
        match self {
            Self::Client(c) => c.is_handshaking(),
            Self::Server(s) => s.is_handshaking(),
        }
    }

    fn wants_read(&self) -> bool {
        match self {
            Self::Client(c) => c.wants_read(),
            Self::Server(s) => s.wants_read(),
        }
    }

    fn wants_write(&self) -> bool {
        match self {
            Self::Client(c) => c.wants_write(),
            Self::Server(s) => s.wants_write(),
        }
    }

    fn reader(&mut self) -> rustls::Reader<'_> {
        match self {
            Self::Client(c) => c.reader(),
            Self::Server(s) => s.reader(),
        }
    }

    fn writer(&mut self) -> rustls::Writer<'_> {
        match self {
            Self::Client(c) => c.writer(),
            Self::Server(s) => s.writer(),
        }
    }

    fn read_tls(&mut self, rd: &mut dyn io::Read) -> io::Result<usize> {
        match self {
            Self::Client(c) => c.read_tls(rd),
            Self::Server(s) => s.read_tls(rd),
        }
    }

    fn write_tls(&mut self, wr: &mut dyn io::Write) -> io::Result<usize> {
        match self {
            Self::Client(c) => c.write_tls(wr),
            Self::Server(s) => s.write_tls(wr),
        }
    }

    fn process_new_packets(&mut self) -> Result<rustls::IoState, rustls::Error> {
        match self {
            Self::Client(c) => c.process_new_packets(),
            Self::Server(s) => s.process_new_packets(),
        }
    }

    fn send_close_notify(&mut self) {
        match self {
            Self::Client(c) => c.send_close_notify(),
            Self::Server(s) => s.send_close_notify(),
        }
    }

    fn protocol_version(&self) -> Option<rustls::ProtocolVersion> {
        match self {
            Self::Client(c) => c.protocol_version(),
            Self::Server(s) => s.protocol_version(),
        }
    }

    fn negotiated_cipher_suite(&self) -> Option<rustls::CipherSuite> {
        match self {
            Self::Client(c) => c.negotiated_cipher_suite(),
            Self::Server(s) => s.negotiated_cipher_suite(),
        }
        .map(|suite| suite.suite())
    }

    fn negotiated_key_exchange_group(&self) -> Option<rustls::NamedGroup> {
        match self {
            Self::Client(c) => c.negotiated_key_exchange_group(),
            Self::Server(s) => s.negotiated_key_exchange_group(),
        }
        .map(|group| group.name())
    }

    /// Leaf peer certificate (DER bytes), if the handshake produced one.
    /// Used by PostgreSQL SCRAM-SHA-256-PLUS channel binding
    /// (br-asupersync-7n2xsi).
    fn peer_leaf_certificate_der(&self) -> Option<Vec<u8>> {
        let certs = match self {
            Self::Client(c) => c.peer_certificates(),
            Self::Server(s) => s.peer_certificates(),
        }?;
        let leaf = certs.first()?;
        Some(leaf.as_ref().to_vec())
    }

    fn peer_certificate_chain_der(&self) -> Option<Vec<Vec<u8>>> {
        let certs = match self {
            Self::Client(c) => c.peer_certificates(),
            Self::Server(s) => s.peer_certificates(),
        }?;
        Some(certs.iter().map(|cert| cert.as_ref().to_vec()).collect())
    }

    fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Client(c) => c.alpn_protocol(),
            Self::Server(s) => s.alpn_protocol(),
        }
    }

    fn sni_hostname(&self) -> Option<&str> {
        match self {
            Self::Client(_) => None,
            Self::Server(s) => s.server_name(),
        }
    }
}

#[cfg(feature = "tls")]
impl<IO> TlsStream<IO> {
    /// Create a new client TLS stream.
    pub(crate) fn new_client(io: IO, conn: ClientConnection) -> Self {
        Self {
            io,
            conn: TlsConnection::Client(conn),
            state: TlsState::Handshaking,
            handshake_completed: false,
            read_closed: false,
            peer_closed: false,
            shutdown_flushed: false,
            transport_needs_flush: false,
            read_error: None,
            write_error: None,
            early_data_enabled: false,
            early_data_buf: Vec::new(),
            early_data_offset: 0,
            early_data_tracker: EarlyDataTrackerHandle::new(),
        }
    }

    /// Create a new server TLS stream (0-RTT disabled; `conn.reject_early_data()` already called).
    pub(crate) fn new_server(io: IO, conn: ServerConnection) -> Self {
        Self::new_server_inner(io, conn, false)
    }

    /// Create a new server TLS stream that captures TLS 1.3 0-RTT early data with
    /// exact byte-boundary provenance for an enforcing request pipeline.
    pub(crate) fn new_server_with_early_data(io: IO, conn: ServerConnection) -> Self {
        Self::new_server_inner(io, conn, true)
    }

    fn new_server_inner(io: IO, conn: ServerConnection, early_data_enabled: bool) -> Self {
        Self {
            io,
            conn: TlsConnection::Server(conn),
            state: TlsState::Handshaking,
            handshake_completed: false,
            read_closed: false,
            peer_closed: false,
            shutdown_flushed: false,
            transport_needs_flush: false,
            read_error: None,
            write_error: None,
            early_data_enabled,
            early_data_buf: Vec::new(),
            early_data_offset: 0,
            early_data_tracker: EarlyDataTrackerHandle::new(),
        }
    }

    /// Whether TLS 1.3 0-RTT early data was accepted during the handshake and
    /// produced at least one early-data plaintext byte.
    #[must_use]
    pub fn received_early_data(&self) -> bool {
        self.early_data_tracker.received_early_data()
    }

    /// Whether rustls accepted TLS 1.3 0-RTT early data on this connection.
    #[must_use]
    pub fn early_data_accepted(&self) -> bool {
        self.early_data_tracker.early_data_accepted()
    }

    /// Exact number of TLS 1.3 0-RTT early-data plaintext bytes accepted prior
    /// to `EndOfEarlyData` / handshake completion.
    #[must_use]
    pub fn early_data_bytes_total(&self) -> u64 {
        self.early_data_tracker.early_data_bytes_total()
    }

    /// Cumulative plaintext bytes yielded via `AsyncRead::poll_read` so far.
    #[must_use]
    pub fn plaintext_bytes_read(&self) -> u64 {
        self.early_data_tracker.plaintext_bytes_read()
    }

    /// Cloneable handle to this stream's trustworthy early-data byte-range tracker.
    #[must_use]
    pub fn early_data_tracker(&self) -> EarlyDataTrackerHandle {
        self.early_data_tracker.clone()
    }

    /// Classify the exact half-open plaintext byte interval `[start, end)` on this stream.
    #[must_use]
    pub fn provenance_for_byte_range(&self, start: u64, end: u64) -> EarlyDataProvenance {
        self.early_data_tracker.classify_byte_range(start, end)
    }

    /// Capture accepted 0-RTT early-data bytes from rustls at handshake completion.
    fn capture_early_data_on_handshake_complete(&mut self) {
        if !self.early_data_enabled {
            return;
        }
        if let TlsConnection::Server(server) = &mut self.conn
            && let Some(mut early_reader) = server.early_data()
        {
            let mut captured = Vec::new();
            match io::Read::read_to_end(&mut early_reader, &mut captured) {
                Ok(_) => {
                    let total = captured.len() as u64;
                    self.early_data_buf = captured;
                    self.early_data_offset = 0;
                    self.early_data_tracker.record_early_data_accepted(total);
                }
                Err(_) => {
                    self.early_data_tracker.mark_ambiguous();
                }
            }
        }
    }

    /// Get the negotiated ALPN protocol.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.conn.alpn_protocol()
    }

    /// Get the TLS protocol version.
    pub fn protocol_version(&self) -> Option<rustls::ProtocolVersion> {
        self.conn.protocol_version()
    }

    /// Get the negotiated cipher suite, once the handshake has chosen one.
    pub fn negotiated_cipher_suite(&self) -> Option<rustls::CipherSuite> {
        self.conn.negotiated_cipher_suite()
    }

    /// Get the negotiated key-exchange group, once the handshake has chosen
    /// one. rustls reports `None` for a handshake without a key exchange.
    pub fn negotiated_key_exchange_group(&self) -> Option<rustls::NamedGroup> {
        self.conn.negotiated_key_exchange_group()
    }

    /// Get the SNI hostname (server-side only).
    pub fn sni_hostname(&self) -> Option<&str> {
        self.conn.sni_hostname()
    }

    /// Returns the DER-encoded leaf peer certificate after this stream's
    /// handshake has completed, including its final transport flush.
    ///
    /// Required by PostgreSQL SCRAM-SHA-256-PLUS channel binding (RFC 5929
    /// `tls-server-end-point`). Rustls may learn a certificate before the
    /// wrapper can finish or successfully flush negotiation; this getter keeps
    /// that intermediate state private. It returns `None` before successful
    /// wrapper completion, after a failed handshake, or when the peer presented
    /// no certificate. A certificate from a previously established session
    /// remains inspectable after a later orderly or fatal close.
    /// (br-asupersync-7n2xsi)
    pub fn peer_leaf_certificate_der(&self) -> Option<Vec<u8>> {
        self.handshake_completed
            .then(|| self.conn.peer_leaf_certificate_der())
            .flatten()
    }

    /// Returns the DER-encoded certificates the peer presented, leaf first,
    /// in the order it sent them.
    ///
    /// Like [`Self::peer_leaf_certificate_der`], this is unavailable until the
    /// wrapper has completed and flushed negotiation. It returns `None` for
    /// incomplete/failed handshakes or when the peer presented no certificate,
    /// and preserves metadata from a session that was successfully established
    /// before a later close.
    pub fn peer_certificate_chain_der(&self) -> Option<Vec<Vec<u8>>> {
        self.handshake_completed
            .then(|| self.conn.peer_certificate_chain_der())
            .flatten()
    }

    /// Get a reference to the underlying IO.
    pub fn get_ref(&self) -> &IO {
        &self.io
    }

    /// Get a mutable reference to the underlying IO.
    pub fn get_mut(&mut self) -> &mut IO {
        &mut self.io
    }

    /// Destructure into underlying IO (discards TLS state).
    pub fn into_inner(self) -> IO {
        self.io
    }

    /// Check if the TLS session is established.
    pub fn is_ready(&self) -> bool {
        self.state.allows_application_io()
    }

    /// Check if the connection is closed.
    pub fn is_closed(&self) -> bool {
        self.state.is_terminal()
    }

    /// Record protocol closure independently of application EOF. A packet
    /// batch can authenticate both application data and close_notify; those
    /// bytes must remain readable, but the session is no longer open for
    /// channel binding. Use this path during both handshake and normal reads.
    fn process_new_packets(&mut self) -> Result<rustls::IoState, rustls::Error> {
        let state = self.conn.process_new_packets()?;
        self.peer_closed |= state.peer_has_closed();
        Ok(state)
    }

    fn note_read_eof(&mut self) {
        self.read_closed = true;
        // Peer EOF must not discard our own pending close_notify. A read can
        // run between shutdown polls while a write or transport flush stalls.
        if self.state.shutdown_pending() && self.shutdown_flushed {
            self.state = TlsState::Closed;
        }
    }

    /// Closes the stream on a read error and keeps the error for later
    /// reads. Reading again must not turn a truncated or corrupt stream
    /// into a clean end of file; rustls's own reader repeats such an
    /// error as well (br-asupersync-2dxusr item 4).
    fn fail_read(&mut self, kind: io::ErrorKind, message: String) -> io::Error {
        self.state = TlsState::Closed;
        let err = io::Error::new(kind, message.clone());
        self.read_error = Some((kind, message));
        err
    }

    fn fail_write(&mut self, error: io::Error) -> io::Error {
        self.state = TlsState::Closed;
        let kind = error.kind();
        let message = error.to_string();
        self.write_error = Some((kind, message.clone()));
        io::Error::new(kind, message)
    }

    fn retained_write_error(&self) -> Option<io::Error> {
        self.write_error
            .as_ref()
            .map(|(kind, message)| io::Error::new(*kind, message.clone()))
    }

    /// Classify an error while closing the TLS write side. WriteZero is the
    /// existing retryable zero-progress signal, and an Interrupted error that
    /// acknowledges context cancellation belongs to that cancelled wait rather
    /// than permanently poisoning the stream. Ordinary EINTR yields and wakes.
    /// Every other transport error is terminal and retained so a later shutdown
    /// cannot falsely report success after the transport has recovered.
    fn poll_shutdown_io_error(
        &mut self,
        cx: &mut Context<'_>,
        error: io::Error,
    ) -> Poll<io::Result<()>> {
        if error.kind() == io::ErrorKind::Interrupted && interrupted_io_is_retryable() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if matches!(
            error.kind(),
            io::ErrorKind::WriteZero | io::ErrorKind::Interrupted
        ) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Err(self.fail_write(error)))
    }

    /// Preserve the same reader error whether negotiation was driven by
    /// poll_read, poll_write, or a direct poll_handshake call. Closed alone
    /// would otherwise turn a failed handshake into an apparently clean EOF.
    fn fail_handshake(&mut self, error: TlsError) -> TlsError {
        self.state = TlsState::Closed;
        // Match the existing AsyncRead handshake adapter's io::Error::other.
        // The first handshake caller still receives its original TlsError.
        self.read_error = Some((io::ErrorKind::Other, error.to_string()));
        error
    }
}

#[cfg(not(feature = "tls"))]
impl<IO> TlsStream<IO> {
    /// Get a reference to the underlying IO.
    pub fn get_ref(&self) -> &IO {
        &self.io
    }

    /// Get a mutable reference to the underlying IO.
    pub fn get_mut(&mut self) -> &mut IO {
        &mut self.io
    }

    /// Destructure into underlying IO.
    pub fn into_inner(self) -> IO {
        self.io
    }
}

#[cfg(feature = "tls")]
impl<IO: AsyncRead + AsyncWrite + Unpin> TlsStream<IO> {
    /// Poll the TLS handshake to completion.
    ///
    /// Returns `Poll::Ready(Ok(()))` when the handshake is complete. Polling
    /// again after success performs no I/O and does not start a new handshake.
    ///
    /// # Errors
    ///
    /// A failed handshake or a stream whose local shutdown has started cannot
    /// be restarted. Subsequent polls return [`TlsError::Io`] with
    /// [`io::ErrorKind::NotConnected`]; create a new connection instead.
    /// After handshake failure, nonempty reads retain the failure as an
    /// [`io::ErrorKind::Other`] error rather than reporting a clean EOF.
    pub fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TlsError>> {
        let mut write_budget = TLS_WRITE_STEPS_PER_POLL;
        self.poll_handshake_budgeted(cx, &mut write_budget)
    }

    fn poll_handshake_budgeted(
        &mut self,
        cx: &mut Context<'_>,
        write_budget: &mut usize,
    ) -> Poll<Result<(), TlsError>> {
        // rustls may have completed its part before our final transport flush
        // fails. Its is_handshaking() flag alone cannot authorize a retry: that
        // would resurrect a Closed stream, or undo ShuttingDown, and make
        // application writes and tls-exporter bindings available again.
        match self.state {
            TlsState::Ready => return Poll::Ready(Ok(())),
            TlsState::ShuttingDown | TlsState::Closed => {
                return Poll::Ready(Err(TlsError::Io(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "cannot handshake a closed or shutting-down TLS stream",
                ))));
            }
            TlsState::Handshaking => {}
        }

        let mut steps = 0;
        loop {
            steps += 1;
            if steps >= 64 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            // Process any pending TLS data
            if let Err(e) = self.process_new_packets() {
                #[cfg(feature = "tracing-integration")]
                error!(error = %e, "TLS error during handshake");
                self.flush_alert_best_effort(cx, write_budget);
                return Poll::Ready(Err(self.fail_handshake(TlsError::Handshake(e.to_string()))));
            }

            let mut write_would_block = false;
            while self.conn.wants_write() {
                match self.poll_write_tls(cx, write_budget) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(self.fail_handshake(TlsError::Handshake(
                            "connection closed during handshake".into(),
                        ))));
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(self.fail_handshake(TlsError::Io(e))));
                    }
                    Poll::Pending => {
                        write_would_block = true;
                        break;
                    }
                }
            }
            // A transport may hold written bytes until flushed (a buffered
            // writer, a tunnel that frames on flush), and the peer cannot
            // answer a flight it never received.
            if !write_would_block {
                match self.poll_flush_transport(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(self.fail_handshake(TlsError::Io(e))));
                    }
                    Poll::Pending => write_would_block = true,
                }
            }

            // Check if handshake is complete (after flushing writes)
            if !self.conn.is_handshaking() {
                // The final flight (a TLS 1.3 client's Finished, a TLS 1.2
                // server's ChangeCipherSpec and Finished) must reach the
                // transport first: a caller that then only reads would wait
                // for a peer that is waiting for these bytes.
                if write_would_block {
                    return Poll::Pending;
                }
                self.capture_early_data_on_handshake_complete();
                self.handshake_completed = true;
                self.state = TlsState::Ready;
                #[cfg(feature = "tracing-integration")]
                debug!("TLS handshake complete");
                return Poll::Ready(Ok(()));
            }

            // Read TLS data if expected
            if self.conn.wants_read() {
                match self.poll_read_tls(cx) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(self.fail_handshake(TlsError::Handshake(
                            "connection closed during handshake".into(),
                        ))));
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(self.fail_handshake(TlsError::Io(e))));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            } else if write_would_block {
                // Can't write and nothing to read - we're blocked on write
                return Poll::Pending;
            }
        }
    }

    fn poll_read_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        struct AsyncReadAdapter<'a, 'b, IO> {
            io: &'a mut IO,
            cx: &'a mut Context<'b>,
        }

        impl<IO: AsyncRead + Unpin> io::Read for AsyncReadAdapter<'_, '_, IO> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let mut read_buf = ReadBuf::new(buf);
                match Pin::new(&mut *self.io).poll_read(self.cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => Ok(read_buf.filled().len()),
                    Poll::Ready(Err(e)) => Err(e),
                    Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
                }
            }
        }

        let mut adapter = AsyncReadAdapter {
            io: &mut self.io,
            cx,
        };

        match self.conn.read_tls(&mut adapter) {
            Ok(n) => Poll::Ready(Ok(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            // EINTR is not evidence of a failed TLS session. Re-poll rather
            // than closing the stream or stranding an unregistered waker.
            Err(e) if e.kind() == io::ErrorKind::Interrupted && interrupted_io_is_retryable() => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    /// Best-effort send of the records rustls queued before failing: the
    /// fatal alert that names the reason (RFC 8446 §6.2), for example a
    /// refused client certificate. Without it the peer sees a bare EOF and
    /// cannot tell a refusal from a dropped connection, so it retries
    /// (br-asupersync-bi2462.86.3). Never waits: a pending write or flush
    /// abandons the alert without replacing the original TLS failure. The
    /// caller's remaining write budget also bounds this last-gasp attempt.
    fn flush_alert_best_effort(&mut self, cx: &mut Context<'_>, write_budget: &mut usize) {
        while self.conn.wants_write() {
            match self.poll_write_tls(cx, write_budget) {
                Poll::Ready(Ok(written)) if written > 0 => {}
                _ => return,
            }
        }
        // write_tls drains rustls, not an underlying buffered transport. Even
        // a tiny alert can fit wholly in that buffer and never reach the peer
        // before the failed stream is dropped. Make one final flush attempt.
        if self.transport_needs_flush {
            let _ = self.poll_flush_transport(cx);
        }
    }

    fn poll_write_tls(
        &mut self,
        cx: &mut Context<'_>,
        write_budget: &mut usize,
    ) -> Poll<io::Result<usize>> {
        struct AsyncWriteAdapter<'a, 'b, IO> {
            io: &'a mut IO,
            cx: &'a mut Context<'b>,
        }

        impl<IO: AsyncWrite + Unpin> io::Write for AsyncWriteAdapter<'_, '_, IO> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
                    Poll::Ready(Ok(n)) => Ok(n),
                    Poll::Ready(Err(e)) => Err(e),
                    Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
                }
            }

            fn flush(&mut self) -> io::Result<()> {
                match Pin::new(&mut *self.io).poll_flush(self.cx) {
                    Poll::Ready(Ok(())) => Ok(()),
                    Poll::Ready(Err(e)) => Err(e),
                    Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
                }
            }
        }

        // The inner retry below is bounded to two writes: a successful flush
        // clears transport_needs_flush, so a second WouldBlock returns Pending.
        // Charge the whole step once, including a possible buffering flush.
        if *write_budget == 0 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        *write_budget -= 1;

        loop {
            let result = {
                let mut adapter = AsyncWriteAdapter {
                    io: &mut self.io,
                    cx,
                };
                self.conn.write_tls(&mut adapter)
            };
            match result {
                Ok(n) => {
                    self.transport_needs_flush |= n > 0;
                    return Poll::Ready(Ok(n));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if !self.transport_needs_flush {
                        return Poll::Pending;
                    }
                    // A bounded buffering transport can require a flush to
                    // accept the rest of this TLS record. Waiting for its
                    // write readiness before flushing would deadlock. Keep
                    // the flag across Pending/EINTR, including across polls.
                    std::task::ready!(self.poll_flush_transport(cx))?;
                    // A successful flush clears the flag. Retry the write
                    // once to register readiness again if still blocked;
                    // without newly accepted bytes we cannot loop on flush.
                }
                Err(e)
                    if e.kind() == io::ErrorKind::Interrupted && interrupted_io_is_retryable() =>
                {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    /// A signal-interrupted transport flush made no terminal progress. Yield
    /// with a wake instead of closing a handshake or losing a pending flush.
    fn poll_flush_transport(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.io).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.transport_needs_flush = false;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error))
                if error.kind() == io::ErrorKind::Interrupted && interrupted_io_is_retryable() =>
            {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            result => result,
        }
    }

    /// Drain rustls's records and flush transports that buffer accepted writes.
    fn poll_flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut write_budget = TLS_WRITE_STEPS_PER_POLL;
        self.poll_flush_tls_budgeted(cx, &mut write_budget)
    }

    fn poll_flush_tls_budgeted(
        &mut self,
        cx: &mut Context<'_>,
        write_budget: &mut usize,
    ) -> Poll<io::Result<()>> {
        while self.conn.wants_write() {
            match self.poll_write_tls(cx, write_budget) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to flush pending TLS records",
                    )));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        self.poll_flush_transport(cx)
    }

    /// Shared by both shutdown APIs so neither can skip buffered TLS bytes.
    fn poll_flush_close_notify(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.state.shutdown_pending() {
            #[cfg(feature = "tracing-integration")]
            debug!("Initiating TLS shutdown");
            self.state = TlsState::ShuttingDown;
            self.conn.send_close_notify();
        }

        if !self.shutdown_flushed {
            std::task::ready!(self.poll_flush_tls(cx))?;
            self.shutdown_flushed = true;
        }
        Poll::Ready(Ok(()))
    }

    /// Poll for graceful TLS write-side shutdown without shutting down the transport.
    ///
    /// Flushes all queued records and `close_notify`, including any transport
    /// buffering. Reads may continue until the peer closes its write side.
    ///
    /// # Errors
    ///
    /// Transport write and flush errors are preserved as [`TlsError::Io`]. A
    /// zero-byte write with TLS records still pending returns
    /// [`io::ErrorKind::WriteZero`], not a successful shutdown. A retained
    /// read or handshake failure is also returned as [`TlsError::Io`], without
    /// touching the transport. Drop a failed stream rather than attempting to
    /// gracefully flush data from a session that has already been rejected.
    pub fn poll_shutdown_tls(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TlsError>> {
        if let Some(error) = self.retained_write_error() {
            return Poll::Ready(Err(TlsError::Io(error)));
        }
        if let Some((kind, message)) = &self.read_error {
            return Poll::Ready(Err(TlsError::Io(io::Error::new(*kind, message.clone()))));
        }
        if self.state.is_terminal() {
            return Poll::Ready(Ok(()));
        }

        match self.poll_flush_close_notify(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => {
                return self
                    .poll_shutdown_io_error(cx, error)
                    .map(|result| result.map_err(TlsError::Io));
            }
            Poll::Pending => return Poll::Pending,
        }

        if self.read_closed {
            self.state = TlsState::Closed;
            #[cfg(feature = "tracing-integration")]
            debug!("TLS shutdown complete");
        } else {
            #[cfg(feature = "tracing-integration")]
            debug!("TLS close_notify flushed; awaiting peer EOF");
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "tls")]
impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if let Some(error) = self.retained_write_error() {
            return Poll::Ready(Err(error));
        }

        if let Some((kind, message)) = &self.read_error {
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }

        if self.read_closed || self.state.is_terminal() {
            return Poll::Ready(Ok(()));
        }

        let mut write_budget = TLS_WRITE_STEPS_PER_POLL;
        // Share the budget with any application work after handshake completion.
        if self.state.requires_handshake() {
            match self.poll_handshake_budgeted(cx, &mut write_budget) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    // poll_handshake already updates state to Closed on failure
                    self.read_error = Some((io::ErrorKind::Other, e.to_string()));
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        // Deliver captured 0-RTT early data strictly ahead of post-handshake 1-RTT
        // bytes without mixing the two in the same poll_read call.
        if self.early_data_offset < self.early_data_buf.len() {
            let remaining = &self.early_data_buf[self.early_data_offset..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.early_data_offset += n;
            self.early_data_tracker.record_plaintext_read(n as u64);
            if self.early_data_offset == self.early_data_buf.len() {
                self.early_data_buf.clear();
                self.early_data_buf.shrink_to_fit();
                self.early_data_offset = 0;
            }
            #[cfg(feature = "tracing-integration")]
            trace!(bytes = n, "TLS 0-RTT early-data read");
            return Poll::Ready(Ok(()));
        }

        let mut steps = 0;
        loop {
            steps += 1;
            if steps >= 64 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            // Try to read from the decrypted buffer
            match io::Read::read(&mut self.conn.reader(), buf.unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    if n > 0 {
                        self.early_data_tracker.record_plaintext_read(n as u64);
                        #[cfg(feature = "tracing-integration")]
                        trace!(bytes = n, "TLS read");
                        return Poll::Ready(Ok(()));
                    }
                    // Reader EOF: no more plaintext can arrive.
                    self.note_read_eof();
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Poll::Ready(Err(self.fail_read(e.kind(), e.to_string())));
                }
            }

            // Need more data - read from underlying IO
            match self.poll_read_tls(cx) {
                Poll::Ready(Ok(0)) => {
                    // Transport EOF without close_notify (since Reader::read didn't return Ok(0))
                    return Poll::Ready(Err(self.fail_read(
                        io::ErrorKind::UnexpectedEof,
                        "tls connection closed without close_notify".to_owned(),
                    )));
                }
                Poll::Ready(Ok(_)) => {
                    // Process the new TLS data
                    if let Err(e) = self.process_new_packets() {
                        self.flush_alert_best_effort(cx, &mut write_budget);
                        return Poll::Ready(Err(
                            self.fail_read(io::ErrorKind::InvalidData, e.to_string())
                        ));
                    }
                }
                // A transport read failure means the authenticated session
                // is unusable. Do not leave Ready/exporter access enabled,
                // and repeat the exact failure on subsequent reads instead
                // of turning it into clean EOF after a transport recovery.
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(self.fail_read(e.kind(), e.to_string())));
                }
                Poll::Pending => {
                    // A successful earlier write may have left half a record
                    // queued after backpressure or a cooperative yield. The
                    // peer cannot answer that request until the record arrives.
                    // Drive output only AFTER checking input, so a blocked
                    // writer cannot starve readable data or mask a read failure.
                    if (self.conn.wants_write() || self.transport_needs_flush)
                        && let Poll::Ready(Err(error)) =
                            self.poll_flush_tls_budgeted(cx, &mut write_budget)
                    {
                        return Poll::Ready(Err(self.fail_write(error)));
                    }
                    // The read already registered readiness. Output either
                    // registered its own readiness, self-woke on budget/EINTR,
                    // or completed; only the peer can supply the awaited input.
                    return Poll::Pending;
                }
            }
        }
    }
}

#[cfg(feature = "tls")]
impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(error) = self.retained_write_error() {
            return Poll::Ready(Err(error));
        }
        if self.state.shutdown_pending() || self.state.is_terminal() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS write side closed",
            )));
        }

        let mut write_budget = TLS_WRITE_STEPS_PER_POLL;
        // Share the budget with any application work after handshake completion.
        if self.state.requires_handshake() {
            match self.poll_handshake_budgeted(cx, &mut write_budget) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        // Write to the TLS session
        let mut n = io::Write::write(&mut self.conn.writer(), buf)?;
        #[cfg(feature = "tracing-integration")]
        trace!(bytes = n, "TLS write");

        // When rustls returns Ok(0) with a non-empty buffer, the internal
        // plaintext buffer is full. Flush pending TLS records to make room,
        // then retry. Returning Ok(0) would cause write_all() to raise
        // WriteZero, which is not a real error in this situation.
        if n == 0 && !buf.is_empty() {
            while self.conn.wants_write() {
                match self.poll_write_tls(cx, &mut write_budget) {
                    Poll::Ready(Ok(0)) => {
                        // No new plaintext was accepted. A zero transport
                        // write cannot free capacity; retrying would spin.
                        return Poll::Ready(Err(self.fail_write(io::ErrorKind::WriteZero.into())));
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(self.fail_write(e))),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let retry = io::Write::write(&mut self.conn.writer(), buf)?;
            #[cfg(feature = "tracing-integration")]
            trace!(bytes = retry, "TLS write retry after flush");
            if retry == 0 {
                // Buffer still full after flushing.  Schedule an immediate
                // re-poll so we don't hang — the flush loop above may have
                // completed entirely via Ready, leaving no waker registered.
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            // The retry created new records after the old queue drained.
            // Give them the same write progress as a first-attempt success:
            // returning here can strand a request when the caller next reads.
            n = retry;
        }

        // Flush encrypted data to underlying IO
        while self.conn.wants_write() {
            match self.poll_write_tls(cx, &mut write_budget) {
                Poll::Ready(Ok(0)) => {
                    let error = self.fail_write(io::ErrorKind::WriteZero.into());
                    // Preserve the same acceptance boundary as other fatal
                    // writes: never invite a retry of already accepted bytes.
                    return Poll::Ready(if n > 0 { Ok(n) } else { Err(error) });
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => {
                    let error = self.fail_write(e);
                    // rustls already accepted n bytes. Returning Err would
                    // make write_all retry them and could duplicate the data.
                    // Report acceptance once; expose the sticky transport
                    // failure to the next write, read, flush, or shutdown.
                    if n > 0 {
                        return Poll::Ready(Ok(n));
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    // If we wrote some data to the TLS session, report success
                    if n > 0 {
                        return Poll::Ready(Ok(n));
                    }
                    return Poll::Pending;
                }
            }
        }

        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = self.retained_write_error() {
            return Poll::Ready(Err(error));
        }
        if let Some((kind, message)) = &self.read_error {
            // A failed read already revoked this session. Do not publish
            // queued application records after that terminal boundary.
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }
        if self.state.is_terminal() && !self.shutdown_flushed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "cannot flush a failed TLS stream",
            )));
        }
        match self.poll_flush_tls(cx) {
            // Preserve the existing retryable zero-progress flush contract:
            // records stay queued and the caller is told that none advanced.
            Poll::Ready(Err(error)) if error.kind() != io::ErrorKind::WriteZero => {
                Poll::Ready(Err(self.fail_write(error)))
            }
            result => result,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = self.retained_write_error() {
            return Poll::Ready(Err(error));
        }
        if let Some((kind, message)) = &self.read_error {
            // An inner shutdown may flush (for example BufWriter). Closed
            // after failure is not a graceful close: do not publish queued
            // records or turn that failure into a successful shutdown.
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }
        if self.state.is_terminal() {
            return Pin::new(&mut self.io).poll_shutdown(cx);
        }

        // Never shut down the transport before its buffered close_notify has
        // been flushed, even if the peer already sent its own close_notify.
        // A failed flush is classified as in poll_shutdown_tls: a fatal error
        // is retained, so a retry cannot report a clean close (#81).
        match self.poll_flush_close_notify(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return self.poll_shutdown_io_error(cx, error),
            Poll::Pending => return Poll::Pending,
        }

        // Shutdown underlying IO. Reads may continue until the peer closes.
        match Pin::new(&mut self.io).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {
                if self.read_closed {
                    self.state = TlsState::Closed;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => self.poll_shutdown_io_error(cx, e),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<IO: std::fmt::Debug> std::fmt::Debug for TlsStream<IO> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(feature = "tls")]
        {
            f.debug_struct("TlsStream")
                .field("io", &self.io)
                .field("state", &self.state)
                .finish_non_exhaustive()
        }
        #[cfg(not(feature = "tls"))]
        {
            f.debug_struct("TlsStream")
                .field("io", &self.io)
                .finish_non_exhaustive()
        }
    }
}

#[cfg(test)]
#[path = "stream_inline_tests.rs"]
mod tests;

#[cfg(all(test, feature = "tls-ring"))]
#[path = "stream_flush_tests.rs"]
mod flush_tests;

#[cfg(all(test, feature = "tls-ring"))]
#[path = "stream_zero_write_tests.rs"]
mod zero_write_tests;

#[cfg(all(test, feature = "tls-ring"))]
#[path = "stream_shutdown_failure_tests.rs"]
mod shutdown_failure_tests;

#[cfg(all(test, feature = "tls-ring"))]
#[path = "stream_write_budget_tests.rs"]
mod write_budget_tests;

#[cfg(all(test, feature = "tls-ring"))]
#[path = "stream_peer_close_tests.rs"]
mod peer_close_tests;

#[cfg(all(test, feature = "tls-ring"))]
#[path = "stream_read_progress_tests.rs"]
mod read_progress_tests;
