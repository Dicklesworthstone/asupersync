//! Virtual TCP implementations for deterministic testing.
//!
//! This module provides [`VirtualTcpListener`] and [`VirtualTcpStream`] that
//! implement [`TcpListenerApi`] and [`TcpStreamApi`] respectively, using
//! in-memory buffers instead of real sockets.
//!
//! # Usage
//!
//! ```rust
//! use asupersync::net::tcp::traits::TcpListenerApi;
//! use asupersync::net::tcp::virtual_tcp::{VirtualTcpListener, VirtualTcpStream};
//!
//! async fn accept_injected() -> std::io::Result<()> {
//!     // Create a listener
//!     let listener = VirtualTcpListener::new("127.0.0.1:8080".parse().unwrap());
//!
//!     // Inject a connection (simulating an incoming client)
//!     let (client_stream, server_stream) = VirtualTcpStream::pair(
//!         "127.0.0.1:9000".parse().unwrap(),
//!         "127.0.0.1:8080".parse().unwrap(),
//!     );
//!     listener.inject_connection(server_stream, "127.0.0.1:9000".parse().unwrap());
//!
//!     // Accept the connection (`accept` is the `TcpListenerApi` trait method)
//!     let (stream, addr) = listener.accept().await?;
//!     assert_eq!(addr.port(), 9000);
//!     # let _ = (client_stream, stream);
//!     Ok(())
//! }
//! ```

use super::listener::AcceptWaiters;
use super::traits::{TcpListenerApi, TcpStreamApi};
use crate::io::{AsyncRead, AsyncWrite, ReadBuf};
use crate::sync::pl::{Mutex, MutexGuard};
use std::collections::VecDeque;
use std::io;
use std::net::{Shutdown, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll, Waker};

// Keep deterministic virtual TCP finite so backpressure remains testable, but
// large enough for real TLS/mTLS handshakes and full-size TLS records.
const VIRTUAL_TCP_CHANNEL_CAPACITY_BYTES: usize = 64 * 1024;
const VIRTUAL_TCP_ACCEPT_QUEUE_CAPACITY: usize = 16;

struct VirtualAcceptRegistration<'a> {
    waiters: &'a AcceptWaiters,
    owner: u64,
}

impl Drop for VirtualAcceptRegistration<'_> {
    fn drop(&mut self) {
        self.waiters.remove_virtual(self.owner);
    }
}

// =============================================================================
// VirtualTcpStream
// =============================================================================

/// Shared half of a virtual TCP connection's byte channel.
struct ChannelHalf {
    buf: VecDeque<u8>,
    waker: Option<Waker>,
    /// Waker for the writer, woken when the reader drains and frees capacity.
    write_waker: Option<Waker>,
    closed: bool,
    read_shutdown: bool,
}

impl ChannelHalf {
    fn new() -> Self {
        Self {
            buf: VecDeque::with_capacity(VIRTUAL_TCP_CHANNEL_CAPACITY_BYTES),
            waker: None,
            write_waker: None,
            closed: false,
            read_shutdown: false,
        }
    }

    fn take_wakers(&mut self) -> (Option<Waker>, Option<Waker>) {
        (self.waker.take(), self.write_waker.take())
    }
}

/// Return the locked half if the operation can progress. Otherwise install
/// its waker while observing the same state that made it wait. Executor
/// clone/drop callbacks may run peer I/O, so prepare and retire wakers
/// outside the lock and retry after preparing a replacement.
fn lock_ready_half<'a>(
    shared: &'a Mutex<ChannelHalf>,
    waker: &Waker,
    wait_slot: impl Fn(&mut ChannelHalf) -> Option<&mut Option<Waker>>,
) -> Option<MutexGuard<'a, ChannelHalf>> {
    let mut prepared = None;
    loop {
        let mut half = shared.lock();
        let Some(slot) = wait_slot(&mut half) else {
            if prepared.is_none() {
                return Some(half);
            }
            // Readiness changed during clone. Its drop can change it again.
            drop(half);
            drop(prepared.take());
            continue;
        };
        if slot.as_ref().is_some_and(|old| old.will_wake(waker)) {
            return None;
        }
        if let Some(replacement) = prepared.take() {
            let retired = slot.replace(replacement);
            drop(half);
            drop(retired);
            return None;
        }
        drop(half);
        prepared = Some(waker.clone());
    }
}

/// A virtual TCP stream backed by in-memory buffers.
///
/// Created via [`VirtualTcpStream::pair`], which returns two connected streams
/// (one for each side of the connection). Data written to one stream can be
/// read from the other.
///
/// # Cancel-Safety
///
/// All read/write operations are cancel-safe. Partial reads discard unread
/// data from the caller's perspective, and partial writes are valid.
pub struct VirtualTcpStream {
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    /// Channel from which this stream reads (the other side writes here).
    read_half: Arc<Mutex<ChannelHalf>>,
    /// Channel to which this stream writes (the other side reads from here).
    write_half: Arc<Mutex<ChannelHalf>>,
    nodelay: AtomicBool,
    ttl: AtomicU32,
    write_shutdown: AtomicBool,
}

impl std::fmt::Debug for VirtualTcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualTcpStream")
            .field("local_addr", &self.local_addr)
            .field("peer_addr", &self.peer_addr)
            .finish_non_exhaustive()
    }
}

impl VirtualTcpStream {
    /// Create a connected pair of virtual TCP streams.
    ///
    /// Data written to one stream can be read from the other.
    /// `a_addr` is the local address of the first stream (and peer of the second),
    /// `b_addr` is the local address of the second stream (and peer of the first).
    #[must_use]
    pub fn pair(a_addr: SocketAddr, b_addr: SocketAddr) -> (Self, Self) {
        let a_to_b = Arc::new(Mutex::new(ChannelHalf::new()));
        let b_to_a = Arc::new(Mutex::new(ChannelHalf::new()));

        let stream_a = Self {
            local_addr: a_addr,
            peer_addr: b_addr,
            read_half: Arc::clone(&b_to_a),
            write_half: Arc::clone(&a_to_b),
            nodelay: AtomicBool::new(false),
            ttl: AtomicU32::new(64),
            write_shutdown: AtomicBool::new(false),
        };

        let stream_b = Self {
            local_addr: b_addr,
            peer_addr: a_addr,
            read_half: a_to_b,
            write_half: b_to_a,
            nodelay: AtomicBool::new(false),
            ttl: AtomicU32::new(64),
            write_shutdown: AtomicBool::new(false),
        };

        (stream_a, stream_b)
    }
}

impl AsyncRead for VirtualTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if crate::cx::Cx::with_current(|c| c.checkpoint().is_err()).unwrap_or(false) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
        }
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let Some(mut half) = lock_ready_half(&this.read_half, cx.waker(), |half| {
            (half.buf.is_empty() && !half.closed && !half.read_shutdown).then_some(&mut half.waker)
        }) else {
            return Poll::Pending;
        };
        if half.read_shutdown || half.buf.is_empty() {
            return Poll::Ready(Ok(()));
        }

        let unfilled = buf.unfilled();
        let to_read = unfilled.len().min(half.buf.len());
        // Copy directly from VecDeque slices to avoid intermediate Vec allocation.
        let (front, back) = half.buf.as_slices();
        let front_copy = front.len().min(to_read);
        unfilled[..front_copy].copy_from_slice(&front[..front_copy]);
        if front_copy < to_read {
            unfilled[front_copy..to_read].copy_from_slice(&back[..to_read - front_copy]);
        }
        half.buf.drain(..to_read);
        // Wake the writer if it was blocked on a full buffer.
        let write_wake = half.write_waker.take();
        drop(half);
        buf.advance(to_read);
        if let Some(waker) = write_wake {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for VirtualTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if crate::cx::Cx::with_current(|c| c.checkpoint().is_err()).unwrap_or(false) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
        }
        let this = self.get_mut();
        if this.write_shutdown.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "write half shutdown",
            )));
        }

        let Some(mut half) = lock_ready_half(&this.write_half, cx.waker(), |half| {
            (!buf.is_empty()
                && half.buf.len() >= VIRTUAL_TCP_CHANNEL_CAPACITY_BYTES
                && !half.closed
                && !half.read_shutdown)
                .then_some(&mut half.write_waker)
        }) else {
            return Poll::Pending;
        };
        if half.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "peer closed",
            )));
        }

        if half.read_shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "peer shut down read half",
            )));
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Accept up to the remaining capacity, matching real TCP partial-write semantics.
        let available = VIRTUAL_TCP_CHANNEL_CAPACITY_BYTES.saturating_sub(half.buf.len());
        let to_write = buf.len().min(available);
        half.buf.extend(&buf[..to_write]);
        let wake = half.waker.take();
        drop(half);
        if let Some(waker) = wake {
            waker.wake();
        }
        Poll::Ready(Ok(to_write))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_shutdown.store(true, Ordering::Relaxed);

        // Signal EOF to the reader
        let mut half = this.write_half.lock();
        half.closed = true;
        let wake = half.waker.take();
        drop(half);
        if let Some(waker) = wake {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl Unpin for VirtualTcpStream {}

impl Drop for VirtualTcpStream {
    fn drop(&mut self) {
        *self.write_shutdown.get_mut() = true;

        let read_wake = {
            let mut half = self.read_half.lock();
            half.read_shutdown = true;
            half.buf.clear();
            half.take_wakers()
        };
        if let Some(waker) = read_wake.0 {
            waker.wake();
        }
        if let Some(waker) = read_wake.1 {
            waker.wake();
        }

        let write_wake = {
            let mut half = self.write_half.lock();
            half.closed = true;
            half.take_wakers()
        };
        if let Some(waker) = write_wake.0 {
            waker.wake();
        }
        if let Some(waker) = write_wake.1 {
            waker.wake();
        }
    }
}

#[allow(clippy::manual_async_fn)] // trait signature uses `impl Future`, not `async fn`
impl TcpStreamApi for VirtualTcpStream {
    fn connect<A: ToSocketAddrs + Send + 'static>(
        _addr: A,
    ) -> impl std::future::Future<Output = io::Result<Self>> + Send {
        async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "VirtualTcpStream::connect not supported; use VirtualTcpStream::pair()",
            ))
        }
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer_addr)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match how {
            Shutdown::Read | Shutdown::Both => {
                let mut half = self.read_half.lock();
                half.read_shutdown = true;
                half.buf.clear();
                let wake = half.take_wakers();
                drop(half);
                if let Some(waker) = wake.0 {
                    waker.wake();
                }
                if let Some(waker) = wake.1 {
                    waker.wake();
                }
            }
            Shutdown::Write => {}
        }
        match how {
            Shutdown::Write | Shutdown::Both => {
                self.write_shutdown.store(true, Ordering::Relaxed);
                let mut half = self.write_half.lock();
                half.closed = true;
                let wake = half.take_wakers();
                drop(half);
                if let Some(waker) = wake.0 {
                    waker.wake();
                }
                if let Some(waker) = wake.1 {
                    waker.wake();
                }
            }
            Shutdown::Read => {}
        }
        Ok(())
    }

    fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.nodelay.store(nodelay, Ordering::Relaxed);
        Ok(())
    }

    fn nodelay(&self) -> io::Result<bool> {
        Ok(self.nodelay.load(Ordering::Relaxed))
    }

    fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        self.ttl.store(ttl, Ordering::Relaxed);
        Ok(())
    }

    fn ttl(&self) -> io::Result<u32> {
        Ok(self.ttl.load(Ordering::Relaxed))
    }
}

// =============================================================================
// VirtualTcpListener
// =============================================================================

/// Internal state for the virtual listener.
struct VirtualListenerState {
    connections: VecDeque<(VirtualTcpStream, SocketAddr)>,
    closed: bool,
}

/// A virtual TCP listener for deterministic testing.
///
/// Instead of binding to a real network address, this listener accepts
/// connections that are injected via [`VirtualTcpListener::inject_connection`].
///
/// # Usage
///
/// ```rust,ignore
/// let listener = VirtualTcpListener::new("127.0.0.1:8080".parse().unwrap());
///
/// // From test code: inject a connection
/// let (client, server) = VirtualTcpStream::pair(
///     "127.0.0.1:9000".parse().unwrap(),
///     "127.0.0.1:8080".parse().unwrap(),
/// );
/// listener.inject_connection(server, "127.0.0.1:9000".parse().unwrap());
///
/// // From server code: accept the connection
/// let (stream, addr) = listener.accept().await?;
/// assert_eq!(addr, "127.0.0.1:9000".parse::<SocketAddr>().unwrap());
/// ```
pub struct VirtualTcpListener {
    addr: SocketAddr,
    state: Arc<Mutex<VirtualListenerState>>,
    accept_waiters: Arc<AcceptWaiters>,
}

impl Drop for VirtualTcpListener {
    fn drop(&mut self) {
        self.close();
    }
}

impl std::fmt::Debug for VirtualTcpListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualTcpListener")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl VirtualTcpListener {
    /// Create a new virtual listener bound to the given address.
    #[must_use]
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            state: Arc::new(Mutex::new(VirtualListenerState {
                connections: VecDeque::with_capacity(VIRTUAL_TCP_ACCEPT_QUEUE_CAPACITY),
                closed: false,
            })),
            accept_waiters: Arc::new(AcceptWaiters::default()),
        }
    }

    /// Inject a connection into the listener's accept queue.
    ///
    /// The stream will be returned by the next `accept()` call.
    /// `remote_addr` is the address reported as the peer address.
    pub fn inject_connection(&self, stream: VirtualTcpStream, remote_addr: SocketAddr) {
        {
            let mut state = self.state.lock();
            if state.closed {
                // Listener is closed: do not enqueue new virtual connections.
                return;
            }
            state.connections.push_back((stream, remote_addr));
        }
        self.accept_waiters.wake_all();
    }

    /// Returns the number of pending (injected but not yet accepted) connections.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.state.lock().connections.len()
    }

    /// Close the listener, causing future `accept()` calls to return an error.
    pub fn close(&self) {
        let connections = {
            let mut state = self.state.lock();
            state.closed = true;
            std::mem::take(&mut state.connections)
        };
        // A queued stream's drop can wake its peer and re-enter this listener.
        crate::runtime::io_driver::run_callbacks_then_wake(
            || drop(connections),
            std::iter::once(Waker::from(Arc::clone(&self.accept_waiters))),
        );
    }

    /// Returns a handle that can inject connections from another thread.
    #[must_use]
    pub fn injector(&self) -> VirtualConnectionInjector {
        VirtualConnectionInjector {
            state: Arc::clone(&self.state),
            accept_waiters: Arc::clone(&self.accept_waiters),
        }
    }
}

/// A thread-safe handle for injecting connections into a [`VirtualTcpListener`].
///
/// This is useful when test harness code runs on a different thread from the
/// server accept loop.
#[derive(Clone)]
pub struct VirtualConnectionInjector {
    state: Arc<Mutex<VirtualListenerState>>,
    accept_waiters: Arc<AcceptWaiters>,
}

impl VirtualConnectionInjector {
    /// Inject a connection into the listener's accept queue.
    pub fn inject(&self, stream: VirtualTcpStream, remote_addr: SocketAddr) {
        {
            let mut state = self.state.lock();
            if state.closed {
                // Listener is closed: do not enqueue new virtual connections.
                return;
            }
            state.connections.push_back((stream, remote_addr));
        }
        self.accept_waiters.wake_all();
    }
}

#[cfg(test)]
thread_local! {
    /// Runs between an accept's empty-queue check and its waker registration.
    static BEFORE_ACCEPT_REGISTER: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// One accept attempt: a queued connection, the closed error, or Pending with
/// the waker registered. The queue is checked again after registering: an
/// inject or close between the first check and the registration woke an empty
/// waiter list, and the acceptor slept with a connection queued or the
/// listener closed (br-asupersync-8vrx8q).
fn poll_accept_queue(
    state: &Mutex<VirtualListenerState>,
    accept_waiters: &AcceptWaiters,
    owner: Option<u64>,
    cx: &Context<'_>,
) -> Poll<io::Result<(VirtualTcpStream, SocketAddr)>> {
    if crate::cx::Cx::with_current(|c| c.checkpoint().is_err()).unwrap_or(false) {
        return Poll::Ready(Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
    }
    for registered in [false, true] {
        let mut guard = state.lock();
        if guard.closed {
            drop(guard);
            accept_waiters.wake_others(cx.waker());
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "virtual listener closed",
            )));
        }
        if let Some(conn) = guard.connections.pop_front() {
            drop(guard);
            accept_waiters.wake_others(cx.waker());
            return Poll::Ready(Ok(conn));
        }
        drop(guard);
        if registered {
            break;
        }
        #[cfg(test)]
        BEFORE_ACCEPT_REGISTER.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook();
            }
        });
        accept_waiters.register(owner, cx.waker());
    }
    Poll::Pending
}

#[allow(clippy::manual_async_fn)] // trait signature uses `impl Future`, not `async fn`
impl TcpListenerApi for VirtualTcpListener {
    type Stream = VirtualTcpStream;

    fn bind<A: ToSocketAddrs + Send + 'static>(
        addr: A,
    ) -> impl std::future::Future<Output = io::Result<Self>> + Send {
        async move {
            let socket_addr = addr.to_socket_addrs()?.next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "no socket addresses found")
            })?;
            Ok(Self::new(socket_addr))
        }
    }

    fn accept(
        &self,
    ) -> impl std::future::Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send {
        async move {
            let registration = VirtualAcceptRegistration {
                waiters: &self.accept_waiters,
                owner: self.accept_waiters.next_owner(),
            };
            std::future::poll_fn(|cx| {
                poll_accept_queue(
                    &self.state,
                    registration.waiters,
                    Some(registration.owner),
                    cx,
                )
            })
            .await
        }
    }

    fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<io::Result<(Self::Stream, SocketAddr)>> {
        poll_accept_queue(&self.state, &self.accept_waiters, None, cx)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }

    fn pending_connections(&self) -> Option<usize> {
        Some(self.pending_count())
    }

    fn set_ttl(&self, _ttl: u32) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "virtual_tcp_inline_tests.rs"]
mod tests;
