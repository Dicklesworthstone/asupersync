#![allow(warnings)]
#![allow(clippy::all)]
//! Integration tests for the io_uring reactor backend.
//!
//! These tests exercise real I/O using the `IoUringReactor` on Linux.
//! They verify: socket readiness, file I/O semantics, wake mechanism,
//! registration lifecycle, and cancellation during in-flight operations.
//!
//! Requires: Linux kernel 5.1+, feature `io-uring`.

#![cfg(all(target_os = "linux", feature = "io-uring"))]
#![allow(unsafe_code)]

use asupersync::runtime::reactor::{Events, Interest, IoUringReactor, Reactor, Token};
use std::io;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

// =========================================================================
// Helpers
// =========================================================================

/// Wrapper to implement Source for std types.
struct FdSource {
    fd: std::os::fd::RawFd,
}

impl FdSource {
    fn from_raw(fd: std::os::fd::RawFd) -> Self {
        Self { fd }
    }
}

impl AsRawFd for FdSource {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.fd
    }
}

fn bind_ephemeral() -> std::io::Result<TcpListener> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

// =========================================================================
// Construction
// =========================================================================

#[test]
fn reactor_creates_successfully() {
    let reactor = IoUringReactor::new();
    assert!(
        reactor.is_ok(),
        "io_uring reactor should create on Linux 5.1+"
    );
    let r = reactor.unwrap();
    assert!(r.is_empty());
    assert_eq!(r.registration_count(), 0);
}

// =========================================================================
// Registration lifecycle
// =========================================================================

#[test]
fn register_and_deregister_socket() {
    let reactor = IoUringReactor::new().unwrap();
    let listener = bind_ephemeral().unwrap();
    let source = FdSource::from_raw(listener.as_raw_fd());
    let token = Token::new(1);

    reactor
        .register(&source, token, Interest::READABLE)
        .expect("register should succeed");
    assert_eq!(reactor.registration_count(), 1);

    reactor
        .deregister(token)
        .expect("deregister should succeed");
    assert_eq!(reactor.registration_count(), 0);
}

#[test]
fn duplicate_register_fails() {
    let reactor = IoUringReactor::new().unwrap();
    let listener = bind_ephemeral().unwrap();
    let source = FdSource::from_raw(listener.as_raw_fd());
    let token = Token::new(10);

    reactor
        .register(&source, token, Interest::READABLE)
        .expect("first register should succeed");

    let result = reactor.register(&source, token, Interest::READABLE);
    assert!(result.is_err(), "duplicate register should fail");
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);

    reactor.deregister(token).unwrap();
}

#[test]
fn deregister_unknown_token_fails() {
    let reactor = IoUringReactor::new().unwrap();
    let result = reactor.deregister(Token::new(999));
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotFound);
}

#[test]
fn modify_interest() {
    let reactor = IoUringReactor::new().unwrap();
    let listener = bind_ephemeral().unwrap();
    let source = FdSource::from_raw(listener.as_raw_fd());
    let token = Token::new(20);

    reactor
        .register(&source, token, Interest::READABLE)
        .expect("register");
    reactor
        .modify(token, Interest::WRITABLE)
        .expect("modify should succeed");

    reactor.deregister(token).unwrap();
}

#[test]
fn modify_unknown_token_fails() {
    let reactor = IoUringReactor::new().unwrap();
    let result = reactor.modify(Token::new(999), Interest::READABLE);
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotFound);
}

// =========================================================================
// Poll and readiness
// =========================================================================

#[test]
fn poll_returns_zero_with_no_registrations() {
    let reactor = IoUringReactor::new().unwrap();
    let mut events = Events::with_capacity(64);

    let count = reactor.poll(&mut events, Some(Duration::ZERO)).unwrap();
    assert_eq!(count, 0);
}

#[test]
fn poll_detects_listener_readable_on_connect() {
    let reactor = IoUringReactor::new().unwrap();
    let listener = bind_ephemeral().unwrap();
    let addr = listener.local_addr().unwrap();
    let source = FdSource::from_raw(listener.as_raw_fd());
    let token = Token::new(100);

    reactor
        .register(&source, token, Interest::READABLE)
        .expect("register listener");

    // Connect from another thread to make the listener readable.
    let handle = thread::spawn(move || {
        let _client = TcpStream::connect(addr).expect("client connect");
    });

    // Poll — should detect readability.
    let mut events = Events::with_capacity(64);
    let mut found = false;
    for _ in 0..10 {
        let n = reactor
            .poll(&mut events, Some(Duration::from_millis(100)))
            .unwrap();
        if n > 0 {
            for event in &events {
                if event.token == token && event.is_readable() {
                    found = true;
                }
            }
            break;
        }
    }

    assert!(
        found,
        "should detect listener readable after client connect"
    );

    handle.join().unwrap();
    reactor.deregister(token).unwrap();
}

#[test]
fn poll_detects_stream_writable() {
    let reactor = IoUringReactor::new().unwrap();
    let listener = bind_ephemeral().unwrap();
    let addr = listener.local_addr().unwrap();

    // Connect a client.
    let client = TcpStream::connect(addr).unwrap();
    client.set_nonblocking(true).unwrap();
    let _server = listener.accept().unwrap();

    let source = FdSource::from_raw(client.as_raw_fd());
    let token = Token::new(200);
    reactor
        .register(&source, token, Interest::WRITABLE)
        .expect("register client");

    let mut events = Events::with_capacity(64);
    let mut found = false;
    for _ in 0..10 {
        let n = reactor
            .poll(&mut events, Some(Duration::from_millis(100)))
            .unwrap();
        if n > 0 {
            for event in &events {
                if event.token == token && event.is_writable() {
                    found = true;
                }
            }
            break;
        }
    }

    assert!(found, "connected TCP socket should be writable immediately");
    reactor.deregister(token).unwrap();
}

#[test]
fn poll_detects_stream_readable_after_write() {
    let reactor = IoUringReactor::new().unwrap();
    let listener = bind_ephemeral().unwrap();
    let addr = listener.local_addr().unwrap();

    let client = TcpStream::connect(addr).unwrap();
    client.set_nonblocking(true).unwrap();
    let (mut server, _) = listener.accept().unwrap();

    // Register client for readable.
    let source = FdSource::from_raw(client.as_raw_fd());
    let token = Token::new(300);
    reactor
        .register(&source, token, Interest::READABLE)
        .expect("register");

    // Write data from server side.
    server.write_all(b"hello io_uring").unwrap();
    server.flush().unwrap();

    // Poll should detect readable.
    let mut events = Events::with_capacity(64);
    let mut found = false;
    for _ in 0..10 {
        let n = reactor
            .poll(&mut events, Some(Duration::from_millis(100)))
            .unwrap();
        if n > 0 {
            for event in &events {
                if event.token == token && event.is_readable() {
                    found = true;
                }
            }
            break;
        }
    }

    assert!(found, "should detect readable after server writes data");
    reactor.deregister(token).unwrap();
}

// =========================================================================
// Socket send/recv roundtrip
// =========================================================================

#[test]
fn socket_send_recv_roundtrip_via_reactor() {
    let reactor = IoUringReactor::new().unwrap();
    let listener = bind_ephemeral().unwrap();
    let addr = listener.local_addr().unwrap();

    let mut client = TcpStream::connect(addr).unwrap();
    client.set_nonblocking(true).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    server.set_nonblocking(true).unwrap();

    // Register client for writable, server for readable.
    let client_src = FdSource::from_raw(client.as_raw_fd());
    let server_src = FdSource::from_raw(server.as_raw_fd());
    let client_token = Token::new(400);
    let server_token = Token::new(401);

    reactor
        .register(&client_src, client_token, Interest::WRITABLE)
        .unwrap();
    reactor
        .register(&server_src, server_token, Interest::READABLE)
        .unwrap();

    // Wait for client writable.
    let mut events = Events::with_capacity(64);
    let mut client_writable = false;
    for _ in 0..10 {
        reactor
            .poll(&mut events, Some(Duration::from_millis(50)))
            .unwrap();
        for event in &events {
            if event.token == client_token && event.is_writable() {
                client_writable = true;
            }
        }
        if client_writable {
            break;
        }
    }
    assert!(client_writable, "client should become writable");

    // Write data.
    let msg = b"io_uring roundtrip test";
    client.write_all(msg).unwrap();
    client.flush().unwrap();

    // Wait for server readable.
    let mut server_readable = false;
    for _ in 0..10 {
        reactor
            .poll(&mut events, Some(Duration::from_millis(50)))
            .unwrap();
        for event in &events {
            if event.token == server_token && event.is_readable() {
                server_readable = true;
            }
        }
        if server_readable {
            break;
        }
    }
    assert!(server_readable, "server should become readable after write");

    // Read data.
    let mut buf = [0u8; 128];
    let n = server.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], msg);

    reactor.deregister(client_token).unwrap();
    reactor.deregister(server_token).unwrap();
}

// =========================================================================
// Wake mechanism
// =========================================================================

#[test]
fn wake_interrupts_blocking_poll() {
    // Use Arc so the reactor can be shared across threads.
    let reactor = Arc::new(IoUringReactor::new().unwrap());
    let listener = bind_ephemeral().unwrap();
    let source = FdSource::from_raw(listener.as_raw_fd());
    let token = Token::new(500);

    reactor
        .register(&source, token, Interest::READABLE)
        .unwrap();

    // Spawn a thread that calls wake() after a short delay.
    let reactor_wake = Arc::clone(&reactor);
    let handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        reactor_wake.wake().expect("wake should succeed");
    });

    // Poll with a long timeout — wake() should interrupt it early.
    let start = std::time::Instant::now();
    let mut events = Events::with_capacity(64);
    let _ = reactor.poll(&mut events, Some(Duration::from_secs(5)));
    let elapsed = start.elapsed();

    // Should return well before the 5-second timeout.
    assert!(
        elapsed < Duration::from_secs(2),
        "wake() should interrupt poll early, took {elapsed:?}"
    );

    handle.join().unwrap();
    reactor.deregister(token).unwrap();
}

#[test]
fn wake_without_registrations() {
    let reactor = IoUringReactor::new().unwrap();
    // wake() should succeed even with no registrations.
    reactor
        .wake()
        .expect("wake should succeed with no registrations");
}

// =========================================================================
// Multiple registrations
// =========================================================================

#[test]
fn multiple_concurrent_registrations() {
    let reactor = IoUringReactor::new().unwrap();
    let mut listeners = Vec::new();
    let mut tokens = Vec::new();

    for i in 0..8 {
        let listener = bind_ephemeral().unwrap();
        let source = FdSource::from_raw(listener.as_raw_fd());
        let token = Token::new(600 + i);
        reactor
            .register(&source, token, Interest::READABLE)
            .unwrap();
        tokens.push(token);
        listeners.push(listener);
    }

    assert_eq!(reactor.registration_count(), 8);

    // Connect to all listeners to make them readable.
    let mut clients = Vec::new();
    for listener in &listeners {
        let addr = listener.local_addr().unwrap();
        clients.push(TcpStream::connect(addr).unwrap());
    }
    assert_eq!(clients.len(), listeners.len());

    // Poll should find at least some events.
    let mut events = Events::with_capacity(64);
    let mut total_events = 0;
    for _ in 0..20 {
        let n = reactor
            .poll(&mut events, Some(Duration::from_millis(50)))
            .unwrap();
        total_events += n;
        if total_events >= 8 {
            break;
        }
    }

    assert!(
        total_events >= 8,
        "should get readability for all 8 listeners, got {total_events}"
    );

    // Deregister all.
    for token in &tokens {
        reactor.deregister(*token).unwrap();
    }
    assert!(reactor.is_empty());
}

// =========================================================================
// Cancellation / deregister during poll
// =========================================================================

#[test]
fn deregister_cancels_in_flight_poll() {
    let reactor = IoUringReactor::new().unwrap();
    let listener = bind_ephemeral().unwrap();
    let source = FdSource::from_raw(listener.as_raw_fd());
    let token = Token::new(700);

    reactor
        .register(&source, token, Interest::READABLE)
        .unwrap();

    // Deregister before any event fires (simulates cancellation).
    reactor.deregister(token).unwrap();
    assert!(reactor.is_empty());

    // Poll should not return events for the deregistered token.
    let mut events = Events::with_capacity(64);
    let n = reactor
        .poll(&mut events, Some(Duration::from_millis(50)))
        .unwrap();
    for event in &events {
        assert_ne!(
            event.token, token,
            "should not get events for deregistered token"
        );
    }

    // n could be 0 or could include REMOVE completions — either is fine.
    let _ = n;
}

#[test]
fn deregister_during_active_io() {
    let reactor = IoUringReactor::new().unwrap();
    let listener = bind_ephemeral().unwrap();
    let addr = listener.local_addr().unwrap();
    let source = FdSource::from_raw(listener.as_raw_fd());
    let token = Token::new(800);

    reactor
        .register(&source, token, Interest::READABLE)
        .unwrap();

    // Connect from another thread — this will make the listener readable.
    let handle = thread::spawn(move || {
        let _client = TcpStream::connect(addr).expect("client connect");
        // Keep client alive briefly.
        thread::sleep(Duration::from_millis(100));
    });

    // Brief delay to let the connection start.
    thread::sleep(Duration::from_millis(20));

    // Deregister while I/O may be in-flight.
    reactor.deregister(token).unwrap();
    assert!(reactor.is_empty());

    // Poll should be safe — no panics, no events for deregistered token.
    let mut events = Events::with_capacity(64);
    let _ = reactor.poll(&mut events, Some(Duration::from_millis(100)));
    for event in &events {
        assert_ne!(
            event.token, token,
            "deregistered token should not appear in events"
        );
    }

    handle.join().unwrap();
}

// =========================================================================
// File I/O (pipe-based, since regular files aren't pollable)
// =========================================================================

#[test]
fn pipe_read_write_via_reactor() {
    let reactor = IoUringReactor::new().unwrap();

    // Create a pipe.
    let (read_fd, write_fd) = {
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(ret, 0, "pipe2 should succeed");
        fds.into()
    };

    // Register read end for readable.
    let read_source = FdSource::from_raw(read_fd);
    let read_token = Token::new(900);
    reactor
        .register(&read_source, read_token, Interest::READABLE)
        .unwrap();

    // Write data to the pipe.
    let msg = b"pipe via io_uring";
    let written = unsafe { libc::write(write_fd, msg.as_ptr().cast::<libc::c_void>(), msg.len()) };
    assert!(written >= 0, "write should succeed");
    let written = usize::try_from(written).unwrap();
    assert_eq!(written, msg.len());

    // Poll should detect readable.
    let mut events = Events::with_capacity(64);
    let mut found = false;
    for _ in 0..10 {
        let n = reactor
            .poll(&mut events, Some(Duration::from_millis(100)))
            .unwrap();
        if n > 0 {
            for event in &events {
                if event.token == read_token && event.is_readable() {
                    found = true;
                }
            }
            if found {
                break;
            }
        }
    }
    assert!(found, "pipe read end should become readable");

    // Read the data.
    let mut buf = [0u8; 128];
    let n = unsafe { libc::read(read_fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
    assert!(n > 0);
    let n = usize::try_from(n).unwrap();
    assert_eq!(&buf[..n], msg);

    reactor.deregister(read_token).unwrap();
    unsafe {
        libc::close(read_fd);
        libc::close(write_fd);
    }
}

#[test]
fn pipe_hangup_detected() {
    let reactor = IoUringReactor::new().unwrap();

    let (read_fd, write_fd) = {
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(ret, 0);
        fds.into()
    };

    let read_source = FdSource::from_raw(read_fd);
    let token = Token::new(950);
    reactor
        .register(&read_source, token, Interest::READABLE)
        .unwrap();

    // Close write end — should cause HUP on read end.
    unsafe {
        libc::close(write_fd);
    }

    let mut events = Events::with_capacity(64);
    let mut found_readable_or_hup = false;
    for _ in 0..10 {
        let n = reactor
            .poll(&mut events, Some(Duration::from_millis(100)))
            .unwrap();
        if n > 0 {
            for event in &events {
                if event.token == token && (event.is_readable() || event.is_hangup()) {
                    found_readable_or_hup = true;
                }
            }
            if found_readable_or_hup {
                break;
            }
        }
    }

    assert!(
        found_readable_or_hup,
        "closing write end should trigger readable or HUP on read end"
    );

    reactor.deregister(token).unwrap();
    unsafe {
        libc::close(read_fd);
    }
}

// =========================================================================
// Timeout behavior
// =========================================================================

#[test]
fn poll_with_zero_timeout_returns_immediately() {
    let reactor = IoUringReactor::new().unwrap();
    let listener = bind_ephemeral().unwrap();
    let source = FdSource::from_raw(listener.as_raw_fd());
    let token = Token::new(1000);

    reactor
        .register(&source, token, Interest::READABLE)
        .unwrap();

    let start = std::time::Instant::now();
    let mut events = Events::with_capacity(64);
    let _ = reactor.poll(&mut events, Some(Duration::ZERO));
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(100),
        "zero timeout should return immediately, took {elapsed:?}"
    );

    reactor.deregister(token).unwrap();
}

#[test]
fn poll_respects_timeout_duration() {
    let reactor = IoUringReactor::new().unwrap();
    let listener = bind_ephemeral().unwrap();
    let source = FdSource::from_raw(listener.as_raw_fd());
    let token = Token::new(1100);

    reactor
        .register(&source, token, Interest::READABLE)
        .unwrap();

    let start = std::time::Instant::now();
    let mut events = Events::with_capacity(64);
    let _ = reactor.poll(&mut events, Some(Duration::from_millis(100)));
    let elapsed = start.elapsed();

    // Should block for at least ~80ms (allowing some scheduling jitter).
    assert!(
        elapsed >= Duration::from_millis(50),
        "should block near the timeout duration, elapsed {elapsed:?}"
    );
    // Should not block much longer than the timeout.
    assert!(
        elapsed < Duration::from_secs(2),
        "should not block much longer than timeout, elapsed {elapsed:?}"
    );

    reactor.deregister(token).unwrap();
}

// =========================================================================
// Edge: re-arming after event delivery
// =========================================================================

/// Poll registrations are one-shot, as on the epoll and kqueue backends (see
/// the module docs): an observed event does not recur until the caller
/// re-arms with `modify`.
#[test]
fn events_fire_again_after_explicit_rearm() {
    let reactor = IoUringReactor::new().unwrap();
    let listener = bind_ephemeral().unwrap();
    let addr = listener.local_addr().unwrap();
    let source = FdSource::from_raw(listener.as_raw_fd());
    let token = Token::new(1200);

    reactor
        .register(&source, token, Interest::READABLE)
        .unwrap();

    // First connection.
    let _client1 = TcpStream::connect(addr).unwrap();

    let mut events = Events::with_capacity(64);
    let mut found = false;
    for _ in 0..10 {
        let n = reactor
            .poll(&mut events, Some(Duration::from_millis(100)))
            .unwrap();
        if n > 0 {
            for event in &events {
                if event.token == token {
                    found = true;
                }
            }
            break;
        }
    }
    assert!(found, "first connection should be detected");

    // Accept the first connection.
    let _accepted1 = listener.accept();

    // Second connection before any re-arm: the one-shot registration is spent.
    let _client2 = TcpStream::connect(addr).unwrap();
    let n = reactor
        .poll(&mut events, Some(Duration::from_millis(100)))
        .unwrap();
    assert!(
        n == 0 || events.iter().all(|event| event.token != token),
        "a one-shot registration must not fire again before it is re-armed"
    );

    // Re-arm; the pending second connection is now reported.
    reactor.modify(token, Interest::READABLE).unwrap();

    let mut found2 = false;
    for _ in 0..10 {
        let n = reactor
            .poll(&mut events, Some(Duration::from_millis(100)))
            .unwrap();
        if n > 0 {
            for event in &events {
                if event.token == token {
                    found2 = true;
                }
            }
            break;
        }
    }
    assert!(
        found2,
        "second connection should be detected after an explicit re-arm"
    );

    reactor.deregister(token).unwrap();
}

// =========================================================================
// Threads that only use the runtime
// =========================================================================

/// Waits until the thread behind `/proc/<path>/syscall` sleeps in a read. The
/// standard library reads a socket with `recvfrom`.
fn wait_until_parked_in_read(syscall: &std::path::Path) {
    let read = [libc::SYS_read, libc::SYS_recvfrom].map(|number| format!("{number} "));
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let now = std::fs::read_to_string(syscall).unwrap();
        if read.iter().any(|number| now.starts_with(number.as_str())) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the reader never parked in read: {now}"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

/// The kernel interrupts the thread that submitted a poll when that poll
/// completes. The thread that builds a multi-thread runtime and waits for its
/// sockets in `block_on` is no worker, so its own blocking reads must not end
/// with `Interrupted` (asupersync-2mc31r).
#[test]
fn a_blocking_read_outside_the_workers_is_not_interrupted() {
    let runtime = asupersync::runtime::RuntimeBuilder::multi_thread()
        .worker_threads(2)
        .with_reactor(Arc::new(IoUringReactor::new().unwrap()))
        .build()
        .unwrap();
    let listener = runtime
        .block_on(asupersync::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let this_thread = std::fs::read_link("/proc/thread-self").unwrap();
    let syscall = std::path::Path::new("/proc")
        .join(this_thread)
        .join("syscall");

    for round in 0..20 {
        // This thread, not a worker, asks for the listener's readiness.
        runtime.block_on(std::future::poll_fn(|cx| {
            assert!(listener.poll_accept(cx).is_pending());
            std::task::Poll::Ready(())
        }));

        let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        // With a timeout the kernel does not restart an interrupted read.
        reader
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let syscall = syscall.clone();
        let client = thread::spawn(move || {
            wait_until_parked_in_read(&syscall);
            let client = TcpStream::connect(addr).unwrap();
            thread::sleep(Duration::from_millis(20));
            writer.write_all(b"x").unwrap();
            client
        });

        let mut byte = [0_u8; 1];
        let read = reader.read(&mut byte);
        let client = client.join().unwrap();
        assert_eq!(read.map_err(|error| error.kind()), Ok(1), "round {round}");
        assert_eq!(&byte, b"x");

        let (_accepted, peer) = runtime.block_on(listener.accept()).unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
    }
}

/// Reads one byte on this thread with a time limit, so that the kernel does
/// not restart the read if it interrupts it. The byte comes 300 ms after the
/// thread has parked: a closed ring interrupts its threads only when the
/// kernel's worker gets to it.
fn assert_this_thread_reads_in_peace(after: &str) {
    let this_thread = std::fs::read_link("/proc/thread-self").unwrap();
    let syscall = std::path::Path::new("/proc")
        .join(this_thread)
        .join("syscall");
    let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
    reader
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let writing = thread::spawn(move || {
        wait_until_parked_in_read(&syscall);
        thread::sleep(Duration::from_millis(300));
        writer.write_all(b"x").unwrap();
    });
    let mut byte = [0_u8; 1];
    let read = reader.read(&mut byte);
    writing.join().unwrap();
    assert_eq!(read.map_err(|error| error.kind()), Ok(1), "after {after}");
    assert_eq!(&byte, b"x");
}

/// A thread is attached to a ring by opening it, and closing the ring
/// interrupts it. So the thread that builds a runtime, lets its workers do all
/// the work and drops it must not have opened the ring (asupersync-2mc31r).
#[test]
fn a_finished_runtime_does_not_interrupt_the_thread_that_built_it() {
    for round in 0..5 {
        let runtime = asupersync::runtime::RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .with_reactor(Arc::new(IoUringReactor::new().unwrap()))
            .build()
            .unwrap();
        let (address, bound) = std::sync::mpsc::channel();
        let served = runtime.handle().spawn(async move {
            let listener = asupersync::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
            address.send(listener.local_addr().unwrap()).unwrap();
            listener.accept().await.unwrap().1
        });
        let client = TcpStream::connect(bound.recv().unwrap()).unwrap();
        assert_eq!(runtime.block_on(served), client.local_addr().unwrap());
        assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
        assert_this_thread_reads_in_peace(&format!("the end of runtime {round}"));
    }
}

/// The first persistent edge-triggered registration probes the kernel with a
/// ring of its own and closes it. The registering thread must not have opened
/// that ring either.
#[test]
fn a_probe_of_the_kernel_does_not_interrupt_the_registering_thread() {
    for round in 0..5 {
        let reactor = IoUringReactor::new().unwrap();
        let (local, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let token = Token::new(round);
        reactor
            .register(
                &FdSource::from_raw(local.as_raw_fd()),
                token,
                Interest::READABLE | Interest::EDGE_TRIGGERED,
            )
            .unwrap();
        assert_this_thread_reads_in_peace(&format!("the probe of round {round}"));
        reactor.deregister(token).unwrap();
    }
}
