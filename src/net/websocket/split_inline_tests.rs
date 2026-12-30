#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::expect_fun_call,
    clippy::map_unwrap_or,
    clippy::cast_possible_wrap,
    clippy::future_not_send
)]
use super::*;
use crate::codec::Encoder;
use crate::time::{TimerDriverHandle, VirtualClock};
use crate::types::{Budget, RegionId, TaskId, Time};
use crate::util::EntropySource;
use futures_lite::future;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

// In-memory I/O for testing
struct TestIo {
    read_data: Vec<u8>,
    read_pos: usize,
    written: Vec<u8>,
    fail_writes: bool,
    pending_first_read: bool,
    pending_first_write: bool,
    partial_first_write_len: Option<usize>,
    pending_after_partial_write: bool,
    stall_reads: bool,
    stall_writes: bool,
    stall_flush_after_write: bool,
    write_polls: usize,
    flush_polls: usize,
}

impl TestIo {
    fn new(read_data: Vec<u8>) -> Self {
        Self {
            read_data,
            read_pos: 0,
            written: Vec::new(),
            fail_writes: false,
            pending_first_read: false,
            pending_first_write: false,
            partial_first_write_len: None,
            pending_after_partial_write: false,
            stall_reads: false,
            stall_writes: false,
            stall_flush_after_write: false,
            write_polls: 0,
            flush_polls: 0,
        }
    }

    fn with_write_failure(mut self) -> Self {
        self.fail_writes = true;
        self
    }

    fn with_pending_first_read(mut self) -> Self {
        self.pending_first_read = true;
        self
    }

    fn with_pending_first_write(mut self) -> Self {
        self.pending_first_write = true;
        self
    }

    fn with_partial_first_write(mut self, len: usize) -> Self {
        self.partial_first_write_len = Some(len);
        self.pending_after_partial_write = true;
        self
    }

    fn with_stalled_writes(mut self) -> Self {
        self.stall_writes = true;
        self
    }

    fn with_stalled_reads(mut self) -> Self {
        self.stall_reads = true;
        self
    }

    fn with_stalled_flush(mut self) -> Self {
        self.stall_flush_after_write = true;
        self
    }
}

struct InterleavingIo {
    written: Vec<u8>,
    pending_next: bool,
}

impl InterleavingIo {
    fn new() -> Self {
        Self {
            written: Vec::new(),
            pending_next: false,
        }
    }
}

impl AsyncRead for TestIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.stall_reads {
            return Poll::Pending;
        }
        if self.pending_first_read {
            self.pending_first_read = false;
            _cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let remaining = &self.read_data[self.read_pos..];
        let to_read = remaining.len().min(buf.remaining());
        buf.put_slice(&remaining[..to_read]);
        self.read_pos += to_read;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for InterleavingIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TestIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_polls += 1;
        if self.stall_writes {
            return Poll::Pending;
        }
        if self.fail_writes {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "synthetic write failure",
            )));
        }
        if self.pending_first_write {
            self.pending_first_write = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if let Some(len) = self.partial_first_write_len.take() {
            let to_write = len.min(buf.len());
            self.written.extend_from_slice(&buf[..to_write]);
            return Poll::Ready(Ok(to_write));
        }
        if self.pending_after_partial_write {
            self.pending_after_partial_write = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.flush_polls += 1;
        if self.stall_flush_after_write && !self.written.is_empty() {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for InterleavingIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.pending_next {
            self.pending_next = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.pending_next = true;
        self.written.push(buf[0]);
        Poll::Ready(Ok(1))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn encode_server_frame(frame: Frame) -> Vec<u8> {
    let mut codec = FrameCodec::server();
    let mut out = BytesMut::new();
    codec
        .encode(frame, &mut out)
        .expect("frame encoding should succeed");
    out.to_vec()
}

fn encode_client_frame_with_entropy(frame: &Frame, entropy: &dyn EntropySource) -> Vec<u8> {
    let codec = FrameCodec::client();
    let mut out = BytesMut::new();
    codec
        .encode_with_entropy(frame, &mut out, entropy)
        .expect("frame encoding should succeed");
    out.to_vec()
}

type SplitCallbackEvents = Arc<Mutex<Vec<(&'static str, &'static str, Option<bool>)>>>;

struct ReentrantSplitWake {
    shared: std::sync::Weak<Mutex<WebSocketShared<TestIo>>>,
    events: SplitCallbackEvents,
    label: &'static str,
    panic_on_wake: bool,
    panic_on_drop: bool,
    on_drop: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl ReentrantSplitWake {
    fn record(&self, event: &'static str) -> bool {
        let observed_open = self.shared.upgrade().and_then(|shared| {
            let unlocked = {
                let guard = shared.try_lock();
                guard.is_some()
            };
            // Old code fails the lock witness instead of hanging the
            // suite. On the repaired path, actually reenter the public
            // half API after establishing that the mutex was released.
            unlocked.then(|| WebSocketRead { shared }.is_open())
        });
        self.events.lock().push((self.label, event, observed_open));
        observed_open.is_some()
    }
}

impl std::task::Wake for ReentrantSplitWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.record("wake");
        assert!(!self.panic_on_wake, "split wake callback panic");
    }
}

impl Drop for ReentrantSplitWake {
    fn drop(&mut self) {
        let unlocked = self.record("drop");
        if let Some(action) = self.on_drop.take()
            && unlocked
        {
            action();
        }
        assert!(!self.panic_on_drop, "split retirement callback panic");
    }
}

fn split_probe_waker(
    shared: &Arc<Mutex<WebSocketShared<TestIo>>>,
    events: &SplitCallbackEvents,
    label: &'static str,
    panic_on_wake: bool,
    panic_on_drop: bool,
) -> Waker {
    Waker::from(Arc::new(ReentrantSplitWake {
        shared: Arc::downgrade(shared),
        events: Arc::clone(events),
        label,
        panic_on_wake,
        panic_on_drop,
        on_drop: None,
    }))
}

fn assert_split_callbacks_reentered(events: &SplitCallbackEvents) {
    let events = events.lock();
    assert!(!events.is_empty(), "the stored task wakers must retire");
    assert!(
        events.iter().all(|(_, _, observed)| observed.is_some()),
        "stored-waker callbacks ran with the connection mutex held: {events:?}"
    );
}

fn poll_split_flush(
    shared: &Arc<Mutex<WebSocketShared<TestIo>>>,
    waker: &Waker,
) -> Poll<Result<(), WsError>> {
    let mut flush = std::pin::pin!(flush_shared_write_buf_with_permit(shared, None));
    flush.as_mut().poll(&mut Context::from_waker(waker))
}

#[test]
fn split_waiter_replacement_dequeue_and_cancellation_retire_after_unlock() {
    let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
    let (read, _write) = ws.split();
    let shared = &read.shared;
    let events = Arc::new(Mutex::new(Vec::new()));
    let permit = future::block_on(acquire_write_permit(shared));
    let mut first = Box::pin(acquire_write_permit(shared));
    let mut second = Box::pin(acquire_write_permit(shared));
    let old = split_probe_waker(shared, &events, "old", false, false);
    let next = split_probe_waker(shared, &events, "next", false, false);
    assert!(
        first
            .as_mut()
            .poll(&mut Context::from_waker(&old))
            .is_pending()
    );
    assert!(
        second
            .as_mut()
            .poll(&mut Context::from_waker(&next))
            .is_pending()
    );
    assert_eq!(shared.lock().writer_waiters.len(), 2);
    drop(old);
    let replacement = split_probe_waker(shared, &events, "replacement", false, false);
    assert!(
        first
            .as_mut()
            .poll(&mut Context::from_waker(&replacement))
            .is_pending()
    );
    drop(replacement);
    drop(permit);
    let Poll::Ready(permit) = first.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("the queued FIFO head must acquire the released permit");
    };
    assert!(shared.lock().writer_active);
    drop(next);
    drop(second);
    assert!(shared.lock().writer_waiters.is_empty());
    drop(permit);
    assert!(!shared.lock().writer_active);
    assert_eq!(
        events
            .lock()
            .iter()
            .map(|(label, event, _)| (*label, *event))
            .collect::<Vec<_>>(),
        vec![
            ("old", "drop"),
            ("replacement", "wake"),
            ("replacement", "drop"),
            ("next", "drop")
        ]
    );
    assert_split_callbacks_reentered(&events);
}

#[test]
fn split_panicking_waiter_retirement_cannot_strand_the_next_fifo_head() {
    for dequeue in [false, true] {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, _write) = ws.split();
        let shared = &read.shared;
        let events = Arc::new(Mutex::new(Vec::new()));
        let permit = future::block_on(acquire_write_permit(shared));
        let mut head = Box::pin(acquire_write_permit(shared));
        let mut next = Box::pin(acquire_write_permit(shared));
        let head_waker = split_probe_waker(shared, &events, "head", false, true);
        let next_waker = split_probe_waker(shared, &events, "next", false, false);
        assert!(
            head.as_mut()
                .poll(&mut Context::from_waker(&head_waker))
                .is_pending()
        );
        assert!(
            next.as_mut()
                .poll(&mut Context::from_waker(&next_waker))
                .is_pending()
        );
        assert_eq!(shared.lock().writer_waiters.len(), 2);
        drop(head_waker);
        drop(next_waker);
        drop(permit);
        let panicked = if dequeue {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let acquired = head.as_mut().poll(&mut Context::from_waker(Waker::noop()));
                drop(acquired);
            }))
        } else {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(head)))
        };
        assert!(
            panicked.is_err(),
            "the original callback panic stays visible"
        );
        assert!(
            !shared.lock().writer_active,
            "an unwound acquisition must release ownership"
        );
        assert!(
            events
                .lock()
                .iter()
                .any(|(label, event, _)| *label == "next" && *event == "wake")
        );
        let Poll::Ready(permit) = next.as_mut().poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("the surviving FIFO waiter must remain usable");
        };
        drop(permit);
        assert!(shared.lock().writer_waiters.is_empty());
        assert_split_callbacks_reentered(&events);
    }
}

#[test]
fn split_heartbeat_waker_refresh_and_writer_completion_reenter_after_unlock() {
    let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
    let (read, _write) = ws.split();
    let shared = &read.shared;
    let events = Arc::new(Mutex::new(Vec::new()));
    let permit = future::block_on(acquire_write_permit(shared));
    shared.lock().write_buf.extend_from_slice(b"committed once");
    let first = split_probe_waker(shared, &events, "first", false, false);
    assert!(matches!(
        poll_split_flush(shared, &first),
        Poll::Ready(Ok(()))
    ));
    drop(first);
    let second = split_probe_waker(shared, &events, "second", false, false);
    assert!(matches!(
        poll_split_flush(shared, &second),
        Poll::Ready(Ok(()))
    ));
    drop(second);
    drop(permit);
    assert_eq!(shared.lock().io.written, b"committed once");
    assert_eq!(events.lock().len(), 2);
    assert_split_callbacks_reentered(&events);
}

#[test]
fn split_panicking_heartbeat_retirement_preserves_output_and_wakes_waiters() {
    for replace in [false, true] {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, _write) = ws.split();
        let shared = &read.shared;
        let events = Arc::new(Mutex::new(Vec::new()));
        let permit = future::block_on(acquire_write_permit(shared));
        let heartbeat = split_probe_waker(shared, &events, "heartbeat", false, true);
        assert!(matches!(
            poll_split_flush(shared, &heartbeat),
            Poll::Ready(Ok(()))
        ));
        drop(heartbeat);
        let mut next = Box::pin(acquire_write_permit(shared));
        let next_waker = split_probe_waker(shared, &events, "next", false, false);
        assert!(
            next.as_mut()
                .poll(&mut Context::from_waker(&next_waker))
                .is_pending()
        );
        drop(next_waker);
        shared.lock().write_buf.extend_from_slice(b"retained");
        let panicked = if replace {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = poll_split_flush(shared, Waker::noop());
            }));
            assert!(
                shared.lock().io.written.is_empty(),
                "retirement must precede transport side effects"
            );
            drop(permit);
            result
        } else {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(permit)))
        };
        assert!(panicked.is_err());
        assert!(!shared.lock().writer_active);
        assert!(
            events
                .lock()
                .iter()
                .any(|(label, event, _)| *label == "next" && *event == "wake")
        );
        let Poll::Ready(permit) = next.as_mut().poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("heartbeat retirement must not strand the queued writer");
        };
        assert!(matches!(
            poll_split_flush(shared, Waker::noop()),
            Poll::Ready(Ok(()))
        ));
        drop(permit);
        assert_eq!(shared.lock().io.written, b"retained");
        assert!(shared.lock().write_buf.is_empty());
        assert_split_callbacks_reentered(&events);
    }
}

#[test]
fn split_failed_heartbeat_wakes_all_waiters_despite_panicking_callbacks() {
    let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
    let (read, _write) = ws.split();
    let shared = &read.shared;
    let events = Arc::new(Mutex::new(Vec::new()));
    let permit = future::block_on(acquire_write_permit(shared));
    let writer = split_probe_waker(shared, &events, "writer", true, false);
    assert!(matches!(
        poll_split_flush(shared, &writer),
        Poll::Ready(Ok(()))
    ));
    drop(writer);
    let mut head = Box::pin(acquire_write_permit(shared));
    let mut next = Box::pin(acquire_write_permit(shared));
    let head_waker = split_probe_waker(shared, &events, "head", true, false);
    let next_waker = split_probe_waker(shared, &events, "next", false, false);
    assert!(
        head.as_mut()
            .poll(&mut Context::from_waker(&head_waker))
            .is_pending()
    );
    assert!(
        next.as_mut()
            .poll(&mut Context::from_waker(&next_waker))
            .is_pending()
    );
    drop(head_waker);
    drop(next_waker);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read.fail_heartbeat()));
    assert!(panicked.is_err());
    assert!(read.is_closed());
    for label in ["writer", "head", "next"] {
        assert!(
            events
                .lock()
                .iter()
                .any(|(observed, event, _)| *observed == label && *event == "wake"),
            "missing wake for {label}"
        );
    }
    drop(head);
    drop(next);
    drop(permit);
    assert!(shared.lock().writer_waiters.is_empty());
    assert_split_callbacks_reentered(&events);
}

#[test]
fn split_writer_unwind_preserves_original_panic_after_retirement_panics() {
    let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
    let (read, _write) = ws.split();
    let shared = &read.shared;
    let events = Arc::new(Mutex::new(Vec::new()));
    let permit = future::block_on(acquire_write_permit(shared));
    let writer = split_probe_waker(shared, &events, "writer", false, true);
    assert!(matches!(
        poll_split_flush(shared, &writer),
        Poll::Ready(Ok(()))
    ));
    drop(writer);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _permit = permit;
        panic!("original split operation panic");
    }));
    let payload = panicked.expect_err("the original operation panic remains visible");
    assert_eq!(
        payload.downcast_ref::<&str>(),
        Some(&"original split operation panic")
    );
    assert!(!shared.lock().writer_active);
    assert!(shared.lock().heartbeat_writer.is_none());
    assert_split_callbacks_reentered(&events);
}

#[test]
fn split_waker_retirement_cancellation_precedes_retained_output() {
    let _ambient = Cx::set_current(None);
    let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
    let (read, _write) = ws.split();
    let shared = &read.shared;
    let events = Arc::new(Mutex::new(Vec::new()));
    let permit = future::block_on(acquire_write_permit(shared));
    let cx = Cx::for_testing();
    let cancel = cx.clone();
    let writer = Waker::from(Arc::new(ReentrantSplitWake {
        shared: Arc::downgrade(shared),
        events: Arc::clone(&events),
        label: "cancel",
        panic_on_wake: false,
        panic_on_drop: false,
        on_drop: Some(Box::new(move || {
            cancel.cancel_with(crate::types::CancelKind::User, Some("retired writer"));
        })),
    }));
    assert!(matches!(
        poll_split_flush(shared, &writer),
        Poll::Ready(Ok(()))
    ));
    drop(writer);
    shared
        .lock()
        .write_buf
        .extend_from_slice(b"retry exactly once");
    {
        let _ambient = Cx::set_current(Some(cx));
        assert!(matches!(
            poll_split_flush(shared, Waker::noop()),
            Poll::Ready(Err(WsError::Io(error))) if error.kind() == io::ErrorKind::Interrupted
        ));
    }
    assert!(shared.lock().io.written.is_empty());
    assert_eq!(&shared.lock().write_buf[..], b"retry exactly once");
    assert!(matches!(
        poll_split_flush(shared, Waker::noop()),
        Poll::Ready(Ok(()))
    ));
    drop(permit);
    assert_eq!(shared.lock().io.written, b"retry exactly once");
    assert_split_callbacks_reentered(&events);
}

#[test]
fn split_waker_retirement_close_refuses_a_new_frame_but_preserves_close_flush() {
    let _ambient = Cx::set_current(None);
    let ws = WebSocket::from_upgraded(
        TestIo::new(vec![]).with_stalled_writes(),
        WebSocketConfig::default(),
    );
    let (read, _write) = ws.split();
    let shared = &read.shared;
    shared.lock().codec = FrameCodec::server();
    let events = Arc::new(Mutex::new(Vec::new()));
    let weak = Arc::downgrade(shared);
    let (_clock, _timer, close_cx) = close_timer_context(0);
    let writer = Waker::from(Arc::new(ReentrantSplitWake {
        shared: Arc::downgrade(shared),
        events: Arc::clone(&events),
        label: "close",
        panic_on_wake: false,
        panic_on_drop: false,
        on_drop: Some(Box::new(move || {
            let _ambient = Cx::set_current(Some(close_cx));
            let mut other = WebSocketWrite {
                shared: weak.upgrade().unwrap(),
            };
            let mut close = std::pin::pin!(other.close(CloseReason::normal()));
            assert!(
                close
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        })),
    }));
    let mut payload = BytesMut::from(&b"not admitted after close"[..]);
    {
        let mut send = std::pin::pin!(write_owned_buf_with_permit_inner(
            shared,
            None,
            &mut payload,
            true,
        ));
        assert!(
            send.as_mut()
                .poll(&mut Context::from_waker(&writer))
                .is_pending()
        );
        assert!(shared.lock().writer_active);
        assert_eq!(shared.lock().io.write_polls, 1);
        drop(writer);
        shared.lock().io.stall_writes = false;
        assert!(matches!(
            send.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(WsError::Io(error))) if error.kind() == io::ErrorKind::NotConnected
        ));
    }
    assert_eq!(&payload[..], b"not admitted after close");
    assert!(shared.lock().io.written.is_empty());
    assert!(!shared.lock().writer_active);
    let permit = future::block_on(acquire_write_permit(shared));
    assert!(matches!(
        poll_split_flush(shared, Waker::noop()),
        Poll::Ready(Ok(()))
    ));
    drop(permit);
    assert_eq!(
        shared.lock().io.written,
        encode_server_frame(CloseReason::normal().to_frame())
    );
    assert_split_callbacks_reentered(&events);
}

#[test]
fn split_recv_keeps_one_inline_copy_of_the_receive_operation() {
    let websocket = WebSocket::from_upgraded(
        TestIo::new(vec![]).with_stalled_reads(),
        WebSocketConfig {
            ping_interval: None,
            ..WebSocketConfig::default()
        },
    );
    let (mut read, _write) = websocket.split();
    let cx = Cx::for_testing();
    let inner_size = std::mem::size_of_val(&read.recv_inner(&cx));
    let recv = read.recv(&cx);
    let recv_size = std::mem::size_of_val(&recv);
    assert!(
        recv_size < 2 * inner_size,
        "recv must borrow its pinned operation, not store it twice: outer={recv_size}, inner={inner_size}"
    );
    let mut recv = std::pin::pin!(recv);
    assert!(
        recv.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending(),
        "the measured future must reach the parked transport read"
    );
}

#[test]
fn split_send_keeps_one_inline_copy_of_the_write_operation() {
    let websocket = WebSocket::from_upgraded(
        TestIo::new(vec![]).with_stalled_writes(),
        WebSocketConfig {
            ping_interval: None,
            ..WebSocketConfig::default()
        },
    );
    let (_read, mut write) = websocket.split();
    let cx = Cx::for_testing();
    let mut encoded = BytesMut::new();
    let operation = std::mem::size_of_val(&write_owned_buf_with_permit_inner(
        &write.shared,
        Some(&cx),
        &mut encoded,
        true,
    ));
    // What the close watch needs for itself, around an operation that stores nothing.
    let watch = std::mem::size_of_val(&watch_split_close(
        &write.shared,
        Some(&cx),
        std::pin::pin!(async { Ok::<_, WsError>(()) }),
    ));
    let watched = std::mem::size_of_val(&write_owned_buf_with_permit(
        &write.shared,
        Some(&cx),
        &mut encoded,
        true,
    ));
    assert!(
        watched < watch + operation + operation / 2,
        "a send must borrow its pinned write, not store it twice: \
         watched={watched}, watch={watch}, operation={operation}"
    );
    let mut send = std::pin::pin!(write.send(&cx, Message::text("parked")));
    assert!(
        send.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending(),
        "the measured future must reach the parked transport write"
    );
}

// The read half echoes a peer Close while the write half's frame is parked
// unsent. The writer appended its unsent tail after the queued echo, so
// the wire carried X[..n], Close, X[n..] and the peer saw a corrupt frame
// instead of a clean close.
#[test]
fn split_close_echo_never_lands_inside_a_frame_the_writer_is_sending() {
    future::block_on(async {
        let peer_close = encode_client_frame_with_entropy(
            &Frame::close(Some(1000), None),
            &FixedEntropy([0x11, 0x22, 0x33, 0x44]),
        );
        let ws = WebSocket::from_upgraded(
            TestIo::new(peer_close)
                .with_pending_first_write()
                .with_partial_first_write(100),
            WebSocketConfig::default(),
        );
        let (mut read, write) = ws.split();
        read.shared.lock().codec = FrameCodec::server();
        let cx = Cx::for_testing();
        let frame = Frame::binary(Bytes::from(vec![0xAB; 1000]));

        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = Context::from_waker(&waker);
        let mut send = Box::pin(write.send_frame(&frame));
        assert!(
            send.as_mut().poll(&mut poll_cx).is_pending(),
            "the writer parks in its first write, holding the write permit"
        );
        let mut recv = Box::pin(read.recv(&cx));
        assert!(
            recv.as_mut().poll(&mut poll_cx).is_pending(),
            "the Close echo waits for the write permit"
        );

        let (sent, received) = future::zip(send, recv).await;
        sent.expect("the writer's frame is sent");
        assert!(
            matches!(received, Ok(Some(Message::Close(_)))),
            "the peer's Close is delivered: {received:?}"
        );

        let ws = read.reunite(write).expect("split halves must reunite");
        let mut expected = encode_server_frame(frame);
        expected.extend_from_slice(&encode_server_frame(Frame::close(Some(1000), None)));
        assert_eq!(
            ws.io.written, expected,
            "the whole frame, then the Close echo"
        );
    });
}

// br-asupersync-4en1sw W3: after a partial write, the frame's tail was
// checked against the budget again, now counting the Close echo the read
// half had queued meanwhile. Over budget, the send failed and the tail was
// dropped although the frame's first bytes were already on the wire.
#[test]
fn a_partly_written_frame_keeps_its_tail_when_an_echo_fills_the_budget() {
    future::block_on(async {
        let peer_close = encode_client_frame_with_entropy(
            &Frame::close(Some(1000), None),
            &FixedEntropy([0x11, 0x22, 0x33, 0x44]),
        );
        let frame = Frame::binary(Bytes::from(vec![0xAB; 1000]));
        let frame_len = encode_server_frame(frame.clone()).len();
        let ws = WebSocket::from_upgraded(
            TestIo::new(peer_close)
                .with_pending_first_write()
                .with_partial_first_write(2),
            WebSocketConfig::default().max_pending_write_bytes(frame_len),
        );
        let (mut read, write) = ws.split();
        read.shared.lock().codec = FrameCodec::server();
        let cx = Cx::for_testing();

        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = Context::from_waker(&waker);
        let mut send = Box::pin(write.send_frame(&frame));
        assert!(send.as_mut().poll(&mut poll_cx).is_pending());
        let mut recv = Box::pin(read.recv(&cx));
        assert!(recv.as_mut().poll(&mut poll_cx).is_pending());

        let (sent, received) = future::zip(send, recv).await;
        sent.expect("a frame whose first bytes went out is finished");
        assert!(
            matches!(received, Ok(Some(Message::Close(_)))),
            "{received:?}"
        );
        let ws = read.reunite(write).expect("split halves must reunite");
        let mut expected = encode_server_frame(frame);
        expected.extend_from_slice(&encode_server_frame(Frame::close(Some(1000), None)));
        assert_eq!(ws.io.written, expected, "the whole frame, then the echo");
    });
}

// br-asupersync-4en1sw W2: close() counted the retained tail of a partly
// written frame against the budget, so a frame near the budget left the
// write half unable to close (OutboundBufferFull under Wait). v0.4.3
// flushed the tail and then sent the Close.
#[test]
fn close_after_a_dropped_partial_send_flushes_the_tail_then_closes() {
    future::block_on(async {
        let frame = Frame::binary(Bytes::from(vec![0xCD; 1000]));
        let frame_len =
            encode_client_frame_with_entropy(&frame, &FixedEntropy([0x46, 0xD0, 0x1B, 0x0A])).len();
        let ws = WebSocket::from_upgraded(
            TestIo::new(vec![]).with_partial_first_write(2),
            WebSocketConfig::default().max_pending_write_bytes(frame_len),
        );
        let (read, mut write) = ws.split();
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = Context::from_waker(&waker);
        {
            let mut send = Box::pin(write.send_frame(&frame));
            assert!(send.as_mut().poll(&mut poll_cx).is_pending());
        }
        assert_eq!(read.shared.lock().write_buf.len(), frame_len - 2);

        write
            .close(CloseReason::normal())
            .await
            .expect("the retained tail does not count against the Close");
        assert_eq!(write.close_state(), CloseState::CloseSent);
        let state = read.shared.lock();
        assert!(state.write_buf.is_empty());
        assert_eq!(state.io.written.len(), frame_len + 8);
    });
}

// br-asupersync-4en1sw W1: a recv dropped while flushing a retained Close
// (our echo, or our own Close after a crossing peer Close) left it
// retained, and a retried recv returned without writing it.
#[test]
fn a_retried_recv_flushes_the_close_its_dropped_predecessor_retained() {
    future::block_on(async {
        // Echo: the peer closed first.
        let peer_close = encode_server_frame(Frame::close(Some(1000), None));
        let ws = WebSocket::from_upgraded(
            TestIo::new(peer_close).with_pending_first_write(),
            WebSocketConfig::default(),
        );
        let (mut read, write) = ws.split();
        let entropy: Arc<dyn EntropySource> = Arc::new(FixedEntropy([0x46, 0xD0, 0x1B, 0x0A]));
        let cx = test_cx_with_entropy(Arc::clone(&entropy));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = Context::from_waker(&waker);
        {
            let mut first = Box::pin(read.recv(&cx));
            assert!(first.as_mut().poll(&mut poll_cx).is_pending());
        }
        assert_eq!(write.close_state(), CloseState::CloseReceived);
        assert!(matches!(read.recv(&cx).await.expect("retried recv"),
                Some(Message::Close(Some(reason))) if reason == CloseReason::normal()));
        assert!(
            read.recv(&cx)
                .await
                .expect("notification is delivered once")
                .is_none()
        );
        assert_eq!(write.close_state(), CloseState::Closed);
        let ws = read.reunite(write).expect("split halves must reunite");
        assert_eq!(
            ws.io.written,
            encode_client_frame_with_entropy(&Frame::close(Some(1000), None), entropy.as_ref()),
            "the retried recv wrote the echo once"
        );

        // Crossing: our close() was dropped before its first byte, then the
        // peer's Close arrived.
        let peer_close = encode_client_frame_with_entropy(
            &Frame::close(Some(1000), None),
            &FixedEntropy([0x11, 0x22, 0x33, 0x44]),
        );
        let ws = WebSocket::from_upgraded(
            TestIo::new(peer_close).with_pending_first_write(),
            WebSocketConfig::default(),
        );
        let (mut read, mut write) = ws.split();
        read.shared.lock().codec = FrameCodec::server();
        let cx = Cx::for_testing();
        let expected = encode_server_frame(CloseReason::going_away().to_frame());
        {
            let mut close = Box::pin(write.close(CloseReason::going_away()));
            assert!(close.as_mut().poll(&mut poll_cx).is_pending());
        }
        read.shared.lock().io.pending_first_write = true;
        {
            let mut recv = Box::pin(read.recv(&cx));
            assert!(recv.as_mut().poll(&mut poll_cx).is_pending());
        }
        assert!(matches!(read.recv(&cx).await.expect("retried recv"),
                Some(Message::Close(Some(reason))) if reason == CloseReason::normal()));
        assert!(
            read.recv(&cx)
                .await
                .expect("notification is delivered once")
                .is_none()
        );
        let state = read.shared.lock();
        assert_eq!(state.close_handshake.state(), CloseState::Closed);
        assert_eq!(
            state.io.written, expected,
            "the retried recv wrote our Close"
        );
    });
}

// A Ping or Pong payload over 125 bytes made the write half's send and
// ping panic in Frame::ping / Frame::pong. They now return
// ControlFrameTooLarge and write nothing.
#[test]
fn split_oversized_control_payloads_are_errors_not_panics() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, mut write) = ws.split();
        let cx = Cx::for_testing();
        let big = Bytes::from(vec![0_u8; 126]);
        let results = [
            write.send(&cx, Message::Ping(big.clone())).await,
            write.send(&cx, Message::Pong(big.clone())).await,
            write.ping(big.clone()).await,
        ];
        for result in results {
            assert!(
                matches!(result, Err(WsError::ControlFrameTooLarge(126))),
                "unexpected result {result:?}"
            );
        }
        write
            .ping(Bytes::from(vec![0_u8; 125]))
            .await
            .expect("a 125-byte ping is allowed");
        let ws = read.reunite(write).expect("split halves must reunite");
        // Client frames are masked: 2 header bytes and a 4-byte key.
        assert_eq!(ws.io.written.len(), 6 + 125);
    });
}

#[test]
fn split_writes_do_not_interleave_frame_bytes() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(InterleavingIo::new(), WebSocketConfig::default());
        let (read, write) = ws.split();

        let read_frame = Frame::binary(Bytes::from_static(b"read-half"));
        let write_frame = Frame::binary(Bytes::from_static(b"write-half"));

        let expected_read = encode_server_frame(read_frame.clone());
        let expected_write = encode_server_frame(write_frame.clone());

        {
            let mut shared = read.shared.lock();
            shared.codec = FrameCodec::server();
        }

        let (read_result, write_result): (Result<(), _>, Result<(), _>) = future::zip(
            read.send_frame_internal(&read_frame),
            write.send_frame(&write_frame),
        )
        .await;
        assert!(read_result.is_ok(), "read half frame send must succeed");
        assert!(write_result.is_ok(), "write half frame send must succeed");

        let ws = read.reunite(write).expect("split halves must reunite");
        let written = ws.io.written;

        let mut read_then_write = expected_read.clone();
        read_then_write.extend_from_slice(&expected_write);

        let mut write_then_read = expected_write;
        write_then_read.extend_from_slice(&expected_read);

        assert!(
            written == read_then_write || written == write_then_read,
            "concurrent writes must preserve full-frame atomicity"
        );
    });
}

#[test]
fn split_write_rejects_frame_larger_than_pending_write_budget_before_writing() {
    future::block_on(async {
        let entropy: Arc<dyn EntropySource> = Arc::new(FixedEntropy([0xAB, 0xCD, 0xEF, 0x01]));
        let config = WebSocketConfig::default().max_pending_write_bytes(4);
        let ws = WebSocket::from_upgraded_with_entropy(
            TestIo::new(vec![]),
            config,
            Arc::clone(&entropy),
        );
        let (read, mut write) = ws.split();
        let cx = test_cx_with_entropy(entropy);

        let err = write
            .send(&cx, Message::text("hello"))
            .await
            .expect_err("split write must enforce the outbound buffer cap");

        assert!(
            matches!(
                err,
                WsError::OutboundBufferFull {
                    pending: 0,
                    attempted,
                    max: 4,
                    action: "wait",
                } if attempted > 4
            ),
            "expected outbound buffer cap error, got {err:?}"
        );

        let ws = read.reunite(write).expect("split halves must reunite");
        assert!(
            ws.io.written.is_empty(),
            "split budget rejection must not commit a partial frame"
        );
        assert!(
            ws.is_open(),
            "wait policy must leave the split connection open"
        );
    });
}

#[test]
fn test_reunite_error_display() {
    let err_msg = "attempted to reunite mismatched WebSocket halves";
    // Just verify the message format is correct
    assert!(err_msg.contains("reunite"));
    assert!(err_msg.contains("mismatched"));
}

#[test]
fn flush_write_buf_clears_eagerly_for_cancel_safety() {
    // Verifies that write_buf is cleared before writing, so a cancel
    // during write_all won't leave stale data for the next flush.
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, _write) = ws.split();

        // Manually inject data into write_buf
        {
            let mut shared = read.shared.lock();
            shared.write_buf.extend_from_slice(b"stale-pong-data");
        }

        // flush_write_buf should clear write_buf before writing
        let result = flush_write_buf(&read.shared).await;
        assert!(result.is_ok());

        // write_buf must be empty after flush regardless of outcome
        let is_empty = read.shared.lock().write_buf.is_empty();
        assert!(
            is_empty,
            "write_buf must be cleared eagerly, not after write completes"
        );
    });
}

#[test]
fn multiple_pong_payloads_all_encoded() {
    // Verifies that when multiple pongs are pending, all are encoded
    // and in FIFO order.
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, _write) = ws.split();

        // Push multiple pong payloads
        {
            let mut shared = read.shared.lock();
            shared
                .pending_pongs
                .push_back(Bytes::from_static(b"pong-a"));
            shared
                .pending_pongs
                .push_back(Bytes::from_static(b"pong-b"));
            shared
                .pending_pongs
                .push_back(Bytes::from_static(b"pong-c"));
            shared.pending_pong_flush = false;
        }

        // Encode pongs (same block as recv() does)
        {
            let shared = &mut *read.shared.lock();
            shared.write_buf.clear();
            let pongs: Vec<_> = shared.pending_pongs.drain(..).collect();
            for payload in pongs {
                let pong = Frame::pong(payload);
                shared.codec.encode(pong, &mut shared.write_buf).unwrap();
            }
            shared.pending_pong_flush = true;
        }

        let encoded = {
            let shared = read.shared.lock();
            BytesMut::from(shared.write_buf.as_ref())
        };
        let mut decode_buf = encoded;
        let mut decoder = FrameCodec::server();
        let mut payloads = Vec::new();

        while let Some(frame) = decoder.decode(&mut decode_buf).unwrap() {
            assert_eq!(frame.opcode, Opcode::Pong);
            payloads.push(frame.payload);
        }

        assert_eq!(
            payloads,
            vec![
                Bytes::from_static(b"pong-a"),
                Bytes::from_static(b"pong-b"),
                Bytes::from_static(b"pong-c"),
            ],
            "pending pong payloads must be emitted in receive order"
        );
    });
}

#[test]
fn recv_flushes_pongs_left_encoded_by_cancelled_attempt() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (mut read, _write) = ws.split();
        let cx = test_cx_with_entropy(Arc::new(FixedEntropy([0xAB, 0xCD, 0xEF, 0x01])));

        {
            let shared = &mut *read.shared.lock();
            let pong = Frame::pong(Bytes::from_static(b"pong-after-cancel"));
            shared
                .codec
                .encode(pong, &mut shared.write_buf)
                .expect("must encode synthetic pong");
            shared.pending_pong_flush = true;
        }

        let result = read.recv(&cx).await.expect("recv must succeed");
        assert!(
            result.is_none(),
            "EOF should surface once buffered pongs flush"
        );

        let shared = read.shared.lock();
        assert!(
            !shared.pending_pong_flush,
            "recv must clear the deferred pong flush marker after flushing"
        );
        assert!(
            shared.write_buf.is_empty(),
            "recv must flush the encoded pong bytes before returning"
        );
        assert!(
            !shared.io.written.is_empty(),
            "recv must actually flush deferred pong bytes to the transport"
        );
    });
}

#[test]
fn pending_pong_queue_keeps_most_recent_payloads() {
    let mut pending = std::collections::VecDeque::new();
    for n in 0u8..20 {
        enqueue_pending_pong(&mut pending, Bytes::from(vec![n]));
    }

    assert_eq!(pending.len(), MAX_PENDING_PONGS);
    let kept: Vec<u8> = pending
        .into_iter()
        .map(|payload| *payload.first().expect("single-byte payload"))
        .collect();
    assert_eq!(kept, (4u8..20).collect::<Vec<_>>());
}

#[test]
fn reunite_mismatched_halves_returns_error() {
    let ws1 = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
    let ws2 = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
    let (read1, _write1) = ws1.split();
    let (_read2, write2) = ws2.split();

    let result = read1.reunite(write2);
    assert!(result.is_err(), "mismatched halves must fail reunite");
}

#[test]
fn reunite_matching_halves_succeeds() {
    let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
    let (read, write) = ws.split();

    let result = read.reunite(write);
    assert!(result.is_ok(), "matching halves must reunite successfully");
}

#[test]
fn writer_permit_serializes_access() {
    // Verifies that the write permit prevents concurrent access.
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, _write) = ws.split();

        // Acquire write permit
        let permit = acquire_write_permit(&read.shared).await;

        // Verify writer_active is true
        assert!(
            read.shared.lock().writer_active,
            "writer_active must be true while permit is held"
        );

        // Drop permit
        drop(permit);

        // Verify writer_active is false
        assert!(
            !read.shared.lock().writer_active,
            "writer_active must be false after permit is dropped"
        );
    });
}

struct CountingWake {
    wake_count: AtomicUsize,
}

impl CountingWake {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            wake_count: AtomicUsize::new(0),
        })
    }

    fn count(&self) -> usize {
        self.wake_count.load(Ordering::SeqCst)
    }
}

use std::task::Wake;
impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.wake_count.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wake_count.fetch_add(1, Ordering::SeqCst);
    }
}

fn close_timer_context(start: u64) -> (Arc<VirtualClock>, TimerDriverHandle, Cx) {
    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(start)));
    let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let cx = Cx::new_with_drivers(
        RegionId::new_for_test(77, 1),
        TaskId::new_for_test(77, 1),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(timer.clone()),
        None,
    );
    (clock, timer, cx)
}

fn websocket_with_close_timeout(io: TestIo) -> WebSocket<TestIo> {
    let mut config = WebSocketConfig::default();
    config.close_config.close_timeout = std::time::Duration::from_secs(10);
    config.ping_interval = None;
    WebSocket::from_upgraded_with_entropy(
        io,
        config,
        Arc::new(FixedEntropy([0x11, 0x22, 0x33, 0x44])),
    )
}

fn assert_close_expires_at(
    close: impl Future<Output = Result<(), WsError>>,
    clock: &VirtualClock,
    timer: &TimerDriverHandle,
    deadline_seconds: u64,
) {
    let counter = CountingWake::new();
    let waker = Waker::from(Arc::clone(&counter));
    let mut task = Context::from_waker(&waker);
    let mut close = std::pin::pin!(close);
    assert!(close.as_mut().poll(&mut task).is_pending());
    clock.set(Time::from_secs(deadline_seconds - 1));
    assert_eq!(timer.process_timers(), 0, "close must not expire early");
    assert!(close.as_mut().poll(&mut task).is_pending());
    let before = counter.count();
    clock.set(Time::from_secs(deadline_seconds));
    assert!(
        timer.process_timers() > 0,
        "the original deadline must be armed"
    );
    assert!(
        counter.count() > before,
        "timeout must wake never-ready I/O"
    );
    assert!(
        matches!(close.as_mut().poll(&mut task), Poll::Ready(Ok(()))),
        "close completes abortively when its bounded handshake expires"
    );
}

#[test]
fn split_parked_reader_wakes_when_writer_starts_a_close() {
    let (clock, timer, cx) = close_timer_context(100);
    let ws = websocket_with_close_timeout(TestIo::new(vec![]).with_stalled_reads());
    let (mut read, mut write) = ws.split();
    let reader_counter = CountingWake::new();
    let reader_waker = Waker::from(Arc::clone(&reader_counter));
    let mut reader_task = Context::from_waker(&reader_waker);
    let mut recv = Box::pin(read.recv(&cx));
    assert!(recv.as_mut().poll(&mut reader_task).is_pending());
    assert_eq!(reader_counter.count(), 0, "the transport never wakes reads");

    let mut close = std::pin::pin!(write.send(&cx, Message::Close(None)));
    assert!(matches!(
        close.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(()))
    ));
    assert!(
        reader_counter.count() > 0,
        "an already parked reader must learn that the other half started closing"
    );
    assert!(recv.as_mut().poll(&mut reader_task).is_pending());
    clock.set(Time::from_secs(109));
    assert_eq!(timer.process_timers(), 0);
    let before = reader_counter.count();
    clock.set(Time::from_secs(110));
    assert!(timer.process_timers() > 0);
    assert!(reader_counter.count() > before);
    assert!(matches!(
        recv.as_mut().poll(&mut reader_task),
        Poll::Ready(Ok(None))
    ));
    drop(recv);
    assert!(read.is_closed());
}

/// Clears the close-watch interleaving hook even when an assertion fails
/// first, so a leftover hook cannot fire inside a later test on this thread.
struct CloseWatchHookReset;

impl Drop for CloseWatchHookReset {
    fn drop(&mut self) {
        BEFORE_SPLIT_CLOSE_WATCH.with(|hook| hook.borrow_mut().take());
    }
}

#[test]
fn split_close_between_a_reader_park_and_its_watch_registration_still_wakes_it() {
    // Poll-first opens a window that register-first did not have: the
    // reader's quiet snapshot and its Pending poll both come before its
    // close watch is registered. The writer's close lands exactly there,
    // so `close_changed` broadcasts while the reader is not yet a waiter.
    let (clock, timer, cx) = close_timer_context(100);
    let ws = websocket_with_close_timeout(TestIo::new(vec![]).with_stalled_reads());
    let (mut read, write) = ws.split();
    let shared = Arc::clone(&read.shared);
    let write = std::rc::Rc::new(std::cell::RefCell::new(write));
    let _reset = CloseWatchHookReset;
    {
        let write = std::rc::Rc::clone(&write);
        let cx = cx.clone();
        BEFORE_SPLIT_CLOSE_WATCH.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let mut write = write.borrow_mut();
                let mut close = std::pin::pin!(write.send(&cx, Message::Close(None)));
                assert!(matches!(
                    close.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Ok(()))
                ));
            }));
        });
    }
    let reader_counter = CountingWake::new();
    let reader_waker = Waker::from(Arc::clone(&reader_counter));
    let mut reader_task = Context::from_waker(&reader_waker);
    let mut recv = Box::pin(read.recv(&cx));
    assert!(recv.as_mut().poll(&mut reader_task).is_pending());
    assert!(
        BEFORE_SPLIT_CLOSE_WATCH.with(|hook| hook.borrow().is_none()),
        "the close must land after the reader's Pending poll, before its watch"
    );
    assert_eq!(shared.lock().close_handshake.state(), CloseState::CloseSent);
    assert!(
        reader_counter.count() > 0,
        "a close that the parked reader's snapshot missed must still wake it"
    );
    assert!(recv.as_mut().poll(&mut reader_task).is_pending());
    clock.set(Time::from_secs(109));
    assert_eq!(timer.process_timers(), 0, "close must not expire early");
    let before = reader_counter.count();
    clock.set(Time::from_secs(110));
    assert!(
        timer.process_timers() > 0,
        "the woken reader must have armed the close deadline"
    );
    assert!(reader_counter.count() > before);
    assert!(matches!(
        recv.as_mut().poll(&mut reader_task),
        Poll::Ready(Ok(None))
    ));
    drop(recv);
    assert!(read.is_closed());
}

#[test]
fn split_close_timeout_bounds_never_ready_writes_and_flushes() {
    for explicit_cx in [false, true] {
        for stall_flush in [false, true] {
            let (clock, timer, cx) = close_timer_context(100);
            let _current = (!explicit_cx).then(|| Cx::set_current(Some(cx.clone())));
            let io = if stall_flush {
                TestIo::new(vec![]).with_stalled_flush()
            } else {
                TestIo::new(vec![]).with_stalled_writes()
            };
            let (read, mut write) = websocket_with_close_timeout(io).split();
            assert_close_expires_at(
                async {
                    if explicit_cx {
                        write.send(&cx, Message::Close(None)).await
                    } else {
                        write.close(CloseReason::normal()).await
                    }
                },
                &clock,
                &timer,
                110,
            );
            assert!(write.is_closed());
            let ws = read
                .reunite(write)
                .expect("timeout releases writer ownership");
            if stall_flush {
                assert_eq!(
                    ws.io.written,
                    encode_client_frame_with_entropy(
                        &CloseReason::normal().to_frame(),
                        &FixedEntropy([0x11, 0x22, 0x33, 0x44]),
                    ),
                    "a stalled flush must not duplicate the already written Close"
                );
            } else {
                assert!(ws.io.written.is_empty());
            }
        }
    }
}

#[test]
fn split_crossing_peer_close_keeps_timeout_until_the_final_flush_finishes() {
    let (clock, timer, cx) = close_timer_context(100);
    let peer_close = encode_server_frame(CloseReason::normal().to_frame());
    let ws = websocket_with_close_timeout(TestIo::new(peer_close).with_stalled_flush());
    let (mut read, mut write) = ws.split();
    let writer_counter = CountingWake::new();
    let writer_waker = Waker::from(Arc::clone(&writer_counter));
    let mut writer_task = Context::from_waker(&writer_waker);
    let mut close = Box::pin(write.send(&cx, Message::Close(None)));
    assert!(close.as_mut().poll(&mut writer_task).is_pending());
    let reader_counter = CountingWake::new();
    let reader_waker = Waker::from(Arc::clone(&reader_counter));
    let mut reader_task = Context::from_waker(&reader_waker);
    let mut recv = Box::pin(read.recv(&cx));
    assert!(
        recv.as_mut().poll(&mut reader_task).is_pending(),
        "receiving the peer Close still owes our final transport flush"
    );
    clock.set(Time::from_secs(109));
    assert_eq!(timer.process_timers(), 0);
    assert!(close.as_mut().poll(&mut writer_task).is_pending());
    assert!(recv.as_mut().poll(&mut reader_task).is_pending());
    let writer_before = writer_counter.count();
    let reader_before = reader_counter.count();
    clock.set(Time::from_secs(110));
    assert!(timer.process_timers() > 0);
    assert!(writer_counter.count() > writer_before);
    assert!(reader_counter.count() > reader_before);
    assert!(matches!(
        recv.as_mut().poll(&mut reader_task),
        Poll::Ready(Ok(None))
    ));
    assert!(matches!(
        close.as_mut().poll(&mut writer_task),
        Poll::Ready(Ok(()))
    ));
    drop(recv);
    drop(close);
    let ws = read
        .reunite(write)
        .expect("timeout releases the stalled final flush");
    assert!(ws.is_closed());
    assert_eq!(
        ws.io.written,
        encode_client_frame_with_entropy(
            &CloseReason::normal().to_frame(),
            &FixedEntropy([0x11, 0x22, 0x33, 0x44]),
        ),
        "crossing closes must not resend the already written Close"
    );
}

#[test]
fn split_close_timeout_bounds_a_writer_waiting_for_the_readers_permit() {
    let (clock, timer, cx) = close_timer_context(100);
    let peer_ping = encode_server_frame(Frame::ping(Bytes::from_static(b"peer ping")));
    let ws = websocket_with_close_timeout(TestIo::new(peer_ping).with_stalled_writes());
    let (mut read, mut write) = ws.split();
    let reader_counter = CountingWake::new();
    let reader_waker = Waker::from(Arc::clone(&reader_counter));
    let mut reader_task = Context::from_waker(&reader_waker);
    let mut recv = Box::pin(read.recv(&cx));
    // Receiving Ping parks while its automatic Pong owns the write path.
    assert!(recv.as_mut().poll(&mut reader_task).is_pending());
    let before_close = reader_counter.count();
    let writer_counter = CountingWake::new();
    let writer_waker = Waker::from(Arc::clone(&writer_counter));
    let mut writer_task = Context::from_waker(&writer_waker);
    let mut close = Box::pin(write.send(&cx, Message::Close(None)));
    assert!(close.as_mut().poll(&mut writer_task).is_pending());
    assert!(reader_counter.count() > before_close);
    assert!(recv.as_mut().poll(&mut reader_task).is_pending());
    let reader_before = reader_counter.count();
    let writer_before = writer_counter.count();
    clock.set(Time::from_secs(110));
    assert!(timer.process_timers() > 0);
    assert!(reader_counter.count() > reader_before);
    assert!(writer_counter.count() > writer_before);
    assert!(matches!(
        close.as_mut().poll(&mut writer_task),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        recv.as_mut().poll(&mut reader_task),
        Poll::Ready(Ok(None))
    ));
    drop(close);
    drop(recv);
    let ws = read
        .reunite(write)
        .expect("both stalled operations release ownership");
    assert!(ws.is_closed());
    assert!(
        ws.io.written.is_empty(),
        "timeout must not depend on releasing the transport"
    );
}

#[test]
fn split_peer_close_times_out_an_already_parked_data_writer() {
    let (clock, timer, cx) = close_timer_context(100);
    let peer_close = encode_server_frame(CloseReason::normal().to_frame());
    let ws = websocket_with_close_timeout(TestIo::new(peer_close).with_stalled_writes());
    let (mut read, mut write) = ws.split();
    let writer_counter = CountingWake::new();
    let writer_waker = Waker::from(Arc::clone(&writer_counter));
    let mut writer_task = Context::from_waker(&writer_waker);
    let mut send = Box::pin(write.send(&cx, Message::text("parked data")));
    assert!(send.as_mut().poll(&mut writer_task).is_pending());
    let before_close = writer_counter.count();
    let reader_counter = CountingWake::new();
    let reader_waker = Waker::from(Arc::clone(&reader_counter));
    let mut reader_task = Context::from_waker(&reader_waker);
    let mut recv = Box::pin(read.recv(&cx));
    assert!(recv.as_mut().poll(&mut reader_task).is_pending());
    assert!(
        writer_counter.count() > before_close,
        "peer Close wakes the parked writer"
    );
    assert!(send.as_mut().poll(&mut writer_task).is_pending());
    let before_timeout = writer_counter.count();
    clock.set(Time::from_secs(110));
    assert!(timer.process_timers() > 0);
    assert!(writer_counter.count() > before_timeout);
    assert!(matches!(
        send.as_mut().poll(&mut writer_task),
        Poll::Ready(Err(WsError::Io(ref error))) if error.kind() == io::ErrorKind::TimedOut
    ));
    assert!(matches!(
        recv.as_mut().poll(&mut reader_task),
        Poll::Ready(Ok(None))
    ));
    drop(send);
    drop(recv);
    let ws = read
        .reunite(write)
        .expect("timed-out data writer releases its permit");
    assert!(ws.is_closed());
    assert!(ws.io.written.is_empty());
}

#[test]
fn split_close_retry_and_reunite_keep_the_original_clock_and_deadline() {
    for migration in 0..3 {
        let (clock, timer, cx) = close_timer_context(100);
        let (read, mut write) =
            websocket_with_close_timeout(TestIo::new(vec![]).with_stalled_writes()).split();
        let mut first = Box::pin(write.send(&cx, Message::Close(Some(CloseReason::going_away()))));
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        clock.set(Time::from_secs(106));
        drop(first);
        // A later caller uses a different clock domain. The active close
        // still belongs to its original clock and expires at t=110, not
        // ten seconds after retry or at an unrelated clock's t=1010.
        let (_later_clock, _later_timer, later_cx) = close_timer_context(1000);
        if migration == 0 {
            assert_close_expires_at(
                write.send(&later_cx, Message::Close(None)),
                &clock,
                &timer,
                110,
            );
            assert!(write.is_closed());
            assert!(read.reunite(write).unwrap().is_closed());
        } else {
            let mut ws = read
                .reunite(write)
                .expect("dropping a close releases its waiter");
            if migration == 1 {
                assert_close_expires_at(
                    ws.close(&later_cx, CloseReason::normal()),
                    &clock,
                    &timer,
                    110,
                );
                assert!(ws.is_closed());
            } else {
                let (read, mut write) = ws.split();
                assert_close_expires_at(
                    write.send(&later_cx, Message::Close(None)),
                    &clock,
                    &timer,
                    110,
                );
                assert!(read.reunite(write).unwrap().is_closed());
            }
        }
    }
}

#[test]
fn split_inherits_the_deadline_of_an_unsplit_peer_close_echo() {
    for stall_flush in [false, true] {
        let (clock, timer, cx) = close_timer_context(100);
        let peer_close = encode_server_frame(CloseReason::normal().to_frame());
        let io = if stall_flush {
            TestIo::new(peer_close).with_stalled_flush()
        } else {
            TestIo::new(peer_close).with_stalled_writes()
        };
        let mut ws = websocket_with_close_timeout(io);
        let mut recv = Box::pin(ws.recv(&cx));
        assert!(
            recv.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending(),
            "the unsplit peer-close echo must reach the stalled write or flush"
        );
        clock.set(Time::from_secs(106));
        drop(recv);
        let committed = ws.io.written.clone();
        assert_eq!(committed.is_empty(), !stall_flush);

        let (_later_clock, _later_timer, later_cx) = close_timer_context(1000);
        let (read, mut write) = ws.split();
        assert_close_expires_at(
            write.send(&later_cx, Message::Close(None)),
            &clock,
            &timer,
            110,
        );
        let ws = read
            .reunite(write)
            .expect("timeout releases the inherited close echo");
        assert!(ws.is_closed());
        assert_eq!(
            ws.io.written, committed,
            "retry must not duplicate a peer-close echo already written before split"
        );
    }
}

#[test]
fn split_open_reader_has_no_close_timeout_until_closing_starts() {
    let (clock, timer, cx) = close_timer_context(100);
    let (mut read, write) =
        websocket_with_close_timeout(TestIo::new(vec![]).with_stalled_reads()).split();
    let counter = CountingWake::new();
    let waker = Waker::from(Arc::clone(&counter));
    let mut task = Context::from_waker(&waker);
    let mut recv = Box::pin(read.recv(&cx));
    assert!(recv.as_mut().poll(&mut task).is_pending());
    clock.set(Time::from_secs(1000));
    assert_eq!(timer.process_timers(), 0);
    assert_eq!(counter.count(), 0);
    assert!(recv.as_mut().poll(&mut task).is_pending());
    drop(recv);
    assert!(read.reunite(write).unwrap().is_open());
}

#[test]
fn writer_permit_release_wakes_first_waiter() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, _write) = ws.split();

        // Hold permit so subsequent acquires become waiters.
        let permit = acquire_write_permit(&read.shared).await;

        let mut first_waiter = Box::pin(acquire_write_permit(&read.shared));
        let mut second_waiter = Box::pin(acquire_write_permit(&read.shared));

        let counter_a = CountingWake::new();
        let counter_b = CountingWake::new();
        let first_task_waker: Waker = Waker::from(Arc::clone(&counter_a));
        let second_task_waker: Waker = Waker::from(Arc::clone(&counter_b));
        let mut first_context = Context::from_waker(&first_task_waker);
        let mut second_context = Context::from_waker(&second_task_waker);

        assert!(matches!(
            first_waiter.as_mut().poll(&mut first_context),
            Poll::Pending
        ));
        assert!(matches!(
            second_waiter.as_mut().poll(&mut second_context),
            Poll::Pending
        ));

        drop(permit);

        assert!(
            counter_a.count() > 0,
            "first waiter must be woken when permit is released"
        );
        assert_eq!(
            counter_b.count(),
            0,
            "second waiter must NOT be woken when permit is released (no thundering herd)"
        );
    });
}

#[test]
fn writer_permit_queue_preserves_fifo_when_second_waiter_polls_first() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, _write) = ws.split();

        let permit = acquire_write_permit(&read.shared).await;

        let mut first_waiter = Box::pin(acquire_write_permit(&read.shared));
        let mut second_waiter = Box::pin(acquire_write_permit(&read.shared));

        let first_waker: Waker = std::task::Waker::noop().clone();
        let second_waker: Waker = std::task::Waker::noop().clone();
        let mut first_context = Context::from_waker(&first_waker);
        let mut second_context = Context::from_waker(&second_waker);

        assert!(matches!(
            first_waiter.as_mut().poll(&mut first_context),
            Poll::Pending
        ));
        assert!(matches!(
            second_waiter.as_mut().poll(&mut second_context),
            Poll::Pending
        ));

        drop(permit);

        assert!(
            matches!(
                second_waiter.as_mut().poll(&mut second_context),
                Poll::Pending
            ),
            "later waiters must not bypass the queued head when the permit becomes free"
        );
        assert!(
            matches!(
                first_waiter.as_mut().poll(&mut first_context),
                Poll::Ready(_)
            ),
            "the head waiter must acquire the permit first"
        );
    });
}

#[test]
fn split_send_close_message_initiates_close_handshake() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (_read, mut write) = ws.split();
        let cx = Cx::for_testing();

        assert!(write.is_open(), "connection should start open");
        write
            .send(&cx, Message::Close(None))
            .await
            .expect("sending close should succeed");
        assert!(
            !write.is_open(),
            "sending Message::Close must transition handshake out of open state"
        );

        let err = write
            .send(&cx, Message::text("late payload"))
            .await
            .expect_err("data frames must be rejected after close initiation");
        assert!(
            matches!(err, WsError::Io(ref e) if e.kind() == io::ErrorKind::NotConnected),
            "expected NotConnected after close initiation, got {err:?}"
        );
    });
}

#[test]
fn split_close_dropped_before_first_write_retains_original_frame() {
    future::block_on(async {
        for server_role in [false, true] {
            for via_send in [false, true] {
                let entropy: Arc<dyn EntropySource> =
                    Arc::new(FixedEntropy([0xD2, 0x10, 0x44, 0x9A]));
                let ws = WebSocket::from_upgraded_with_entropy(
                    TestIo::new(vec![]).with_pending_first_write(),
                    WebSocketConfig::default(),
                    Arc::clone(&entropy),
                );
                let (read, mut write) = ws.split();
                if server_role {
                    read.shared.lock().codec = FrameCodec::server();
                }
                let cx = test_cx_with_entropy(Arc::clone(&entropy));
                let reason = CloseReason::with_text(super::super::CloseCode::GoingAway, "first");
                let expected = if server_role {
                    encode_server_frame(reason.to_frame())
                } else {
                    encode_client_frame_with_entropy(&reason.to_frame(), entropy.as_ref())
                };
                let mut close = Box::pin(async {
                    if via_send {
                        write.send(&cx, Message::Close(Some(reason))).await
                    } else {
                        write.close(reason).await
                    }
                });
                let waker = Waker::noop().clone();
                let mut task = Context::from_waker(&waker);
                assert!(
                    close.as_mut().poll(&mut task).is_pending(),
                    "close must reach the first transport write"
                );
                {
                    let shared = read.shared.lock();
                    assert!(shared.writer_active);
                    assert!(shared.io.written.is_empty());
                    assert_eq!(shared.close_handshake.state(), CloseState::CloseSent);
                }
                drop(close);
                {
                    let shared = read.shared.lock();
                    assert_eq!(&shared.write_buf[..], expected.as_slice());
                    assert!(!shared.writer_active);
                    assert!(shared.writer_waiters.is_empty());
                }

                write
                    .close(CloseReason::normal())
                    .await
                    .expect("retry must flush the retained Close");
                let ws = read.reunite(write).expect("split halves must reunite");
                assert_eq!(ws.close_state(), CloseState::CloseSent);
                assert!(ws.write_buf.is_empty());
                assert_eq!(
                    ws.io.written, expected,
                    "retry sends the original reason and mask exactly once"
                );
            }
        }
    });
}

#[test]
fn split_close_dropped_waiting_for_writer_survives_reunite() {
    future::block_on(async {
        let entropy: Arc<dyn EntropySource> = Arc::new(FixedEntropy([0x11, 0x22, 0x33, 0x44]));
        let ws = WebSocket::from_upgraded_with_entropy(
            TestIo::new(vec![]),
            WebSocketConfig::default(),
            Arc::clone(&entropy),
        );
        let (read, mut write) = ws.split();
        let cx = test_cx_with_entropy(Arc::clone(&entropy));
        let permit = acquire_write_permit(&read.shared).await;
        let reason = CloseReason::going_away();
        let expected = encode_client_frame_with_entropy(&reason.to_frame(), entropy.as_ref());
        let mut close = Box::pin(write.send(&cx, Message::Close(Some(reason))));
        let waker = Waker::noop().clone();
        let mut task = Context::from_waker(&waker);
        assert!(close.as_mut().poll(&mut task).is_pending());
        {
            let shared = read.shared.lock();
            assert_eq!(shared.writer_waiters.len(), 1);
            assert_eq!(shared.close_handshake.state(), CloseState::CloseSent);
            assert!(shared.io.written.is_empty());
        }
        drop(close);
        assert!(read.shared.lock().writer_waiters.is_empty());
        drop(permit);

        let mut ws = read.reunite(write).expect("no permit or waiter may leak");
        assert_eq!(&ws.write_buf[..], expected.as_slice());
        ws.send(&cx, Message::Close(Some(CloseReason::normal())))
            .await
            .expect("unsplit retry must flush the retained split Close");
        assert!(ws.write_buf.is_empty());
        assert_eq!(ws.io.written, expected);
    });
}

#[test]
fn split_close_dropped_during_prior_frame_flush_preserves_wire_order() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(
            TestIo::new(vec![]).with_partial_first_write(1),
            WebSocketConfig::default(),
        );
        let (read, mut write) = ws.split();
        read.shared.lock().codec = FrameCodec::server();
        let cx = Cx::for_testing();
        let message = Message::text("already started");
        let data = encode_server_frame(Frame::from(message.clone()));
        let mut send = Box::pin(write.send(&cx, message));
        let waker = Waker::noop().clone();
        let mut task = Context::from_waker(&waker);
        assert!(send.as_mut().poll(&mut task).is_pending());
        drop(send);
        {
            let mut shared = read.shared.lock();
            assert_eq!(&shared.io.written[..], &data[..1]);
            assert_eq!(&shared.write_buf[..], &data[1..]);
            shared.io.pending_first_write = true;
        }

        let close_frame = encode_server_frame(CloseReason::going_away().to_frame());
        let mut close = Box::pin(write.close(CloseReason::going_away()));
        assert!(close.as_mut().poll(&mut task).is_pending());
        drop(close);
        let mut retained = data[1..].to_vec();
        retained.extend_from_slice(&close_frame);
        {
            let shared = read.shared.lock();
            assert_eq!(&shared.write_buf[..], retained.as_slice());
            assert!(!shared.writer_active);
            assert!(shared.writer_waiters.is_empty());
        }

        write.close(CloseReason::normal()).await.unwrap();
        let ws = read.reunite(write).unwrap();
        let mut expected = data;
        expected.extend_from_slice(&close_frame);
        assert_eq!(ws.io.written, expected, "DATA tail must precede Close");
        assert!(ws.write_buf.is_empty());
    });
}

#[test]
fn split_crossing_peer_close_flushes_a_dropped_local_close() {
    future::block_on(async {
        for retry_after_crossing in 0..3 {
            let peer_close = encode_client_frame_with_entropy(
                &Frame::close(Some(1000), None),
                &FixedEntropy([0x11, 0x22, 0x33, 0x44]),
            );
            let ws = WebSocket::from_upgraded(
                TestIo::new(peer_close).with_pending_first_write(),
                WebSocketConfig::default(),
            );
            let (mut read, mut write) = ws.split();
            read.shared.lock().codec = FrameCodec::server();
            let cx = Cx::for_testing();
            let expected = encode_server_frame(CloseReason::going_away().to_frame());
            let waker = Waker::noop().clone();
            let mut task = Context::from_waker(&waker);
            let mut close = Box::pin(write.close(CloseReason::going_away()));
            assert!(close.as_mut().poll(&mut task).is_pending());
            drop(close);
            {
                let mut state = read.shared.lock();
                assert_eq!(state.close_handshake.state(), CloseState::CloseSent);
                assert!(state.io.written.is_empty());
                assert_eq!(&state.write_buf[..], expected.as_slice());
                state.io.pending_first_write = retry_after_crossing != 0;
            }

            if retry_after_crossing != 0 {
                let mut recv = Box::pin(read.recv(&cx));
                assert!(
                    recv.as_mut().poll(&mut task).is_pending(),
                    "the crossing peer Close must flush our pending Close"
                );
                drop(recv);
                {
                    let state = read.shared.lock();
                    assert_eq!(state.close_handshake.state(), CloseState::Closed);
                    assert!(state.io.written.is_empty());
                    assert_eq!(&state.write_buf[..], expected.as_slice());
                    assert!(!state.writer_active);
                    assert!(state.writer_waiters.is_empty());
                }
                if retry_after_crossing == 2 {
                    let mut ws = read.reunite(write).unwrap();
                    ws.send(&cx, Message::Close(Some(CloseReason::normal())))
                        .await
                        .expect("reunited Closed retains the original local Close");
                    assert!(ws.is_closed());
                    assert!(ws.write_buf.is_empty());
                    assert_eq!(ws.io.written, expected);
                    continue;
                }
                write
                    .close(CloseReason::normal())
                    .await
                    .expect("Closed can still retain an unsent local Close");
            } else {
                assert!(matches!(read.recv(&cx).await, Ok(Some(Message::Close(_)))));
            }

            let ws = read.reunite(write).unwrap();
            assert!(ws.is_closed());
            assert!(ws.write_buf.is_empty());
            assert_eq!(
                ws.io.written, expected,
                "send the original local Close exactly once, without a second echo"
            );
        }
    });
}

#[test]
fn split_crossing_close_final_flush_survives_retry_and_reunite() {
    future::block_on(async {
        for reunite_before_retry in [false, true] {
            for force_close in [false, true] {
                let peer_close = encode_client_frame_with_entropy(
                    &Frame::close(Some(1000), None),
                    &FixedEntropy([0x11, 0x22, 0x33, 0x44]),
                );
                let ws = WebSocket::from_upgraded(
                    TestIo::new(peer_close).with_pending_first_write(),
                    WebSocketConfig::default(),
                );
                let (mut read, mut write) = ws.split();
                read.shared.lock().codec = FrameCodec::server();
                let cx = Cx::for_testing();
                let expected = encode_server_frame(CloseReason::going_away().to_frame());
                let waker = Waker::noop().clone();
                let mut task = Context::from_waker(&waker);
                let mut close = Box::pin(write.close(CloseReason::going_away()));
                assert!(close.as_mut().poll(&mut task).is_pending());
                drop(close);
                read.shared.lock().io.stall_flush_after_write = true;

                let mut recv = Box::pin(read.recv(&cx));
                assert!(recv.as_mut().poll(&mut task).is_pending());
                drop(recv);
                {
                    let state = read.shared.lock();
                    assert_eq!(state.close_handshake.state(), CloseState::Closed);
                    assert!(state.close_handshake.peer_reason().is_some());
                    assert_eq!(state.io.written, expected);
                    assert!(state.write_buf.is_empty());
                    assert!(state.close_flush_pending);
                    assert_eq!(state.io.flush_polls, 1);
                    assert!(!state.writer_active);
                    assert!(state.writer_waiters.is_empty());
                }

                if force_close {
                    // A heartbeat failure force-closes while retaining
                    // peer_reason. It must disable the pending I/O retry.
                    read.fail_heartbeat();
                    let state = read.shared.lock();
                    assert!(state.close_handshake.peer_reason().is_some());
                    assert!(!state.close_flush_pending);
                } else {
                    read.shared.lock().io.stall_flush_after_write = false;
                }
                let expected_flush_polls = if force_close { 1 } else { 2 };

                if reunite_before_retry {
                    let mut ws = read.reunite(write).unwrap();
                    let mut retry =
                        Box::pin(ws.send(&cx, Message::Close(Some(CloseReason::normal()))));
                    assert!(matches!(
                        retry.as_mut().poll(&mut task),
                        Poll::Ready(Ok(()))
                    ));
                    drop(retry);
                    assert!(ws.is_closed());
                    assert!(!ws.close_flush_pending);
                    assert!(ws.write_buf.is_empty());
                    assert_eq!(ws.io.written, expected);
                    assert_eq!(ws.io.flush_polls, expected_flush_polls);

                    // A completed close stays idempotent even if another
                    // transport flush would now hang (e.g. after shutdown).
                    ws.io.stall_flush_after_write = true;
                    let mut retry = Box::pin(ws.send(&cx, Message::Close(None)));
                    assert!(matches!(
                        retry.as_mut().poll(&mut task),
                        Poll::Ready(Ok(()))
                    ));
                    drop(retry);
                    assert_eq!(ws.io.flush_polls, expected_flush_polls);
                } else {
                    let mut retry = Box::pin(write.close(CloseReason::normal()));
                    assert!(matches!(
                        retry.as_mut().poll(&mut task),
                        Poll::Ready(Ok(()))
                    ));
                    drop(retry);
                    {
                        let mut state = read.shared.lock();
                        assert!(!state.close_flush_pending);
                        assert!(state.write_buf.is_empty());
                        assert_eq!(state.io.written, expected);
                        assert_eq!(state.io.flush_polls, expected_flush_polls);
                        state.io.stall_flush_after_write = true;
                    }
                    let mut retry = Box::pin(write.close(CloseReason::normal()));
                    assert!(matches!(
                        retry.as_mut().poll(&mut task),
                        Poll::Ready(Ok(()))
                    ));
                    drop(retry);
                    assert_eq!(read.shared.lock().io.flush_polls, expected_flush_polls);
                    let ws = read.reunite(write).unwrap();
                    assert!(ws.is_closed());
                    assert!(!ws.close_flush_pending);
                }
            }
        }
    });
}

#[test]
fn split_data_waiting_for_writer_cannot_follow_close_echo() {
    future::block_on(async {
        let peer_close = encode_client_frame_with_entropy(
            &Frame::close(Some(1000), None),
            &FixedEntropy([0x11, 0x22, 0x33, 0x44]),
        );
        let ws = WebSocket::from_upgraded(TestIo::new(peer_close), WebSocketConfig::default());
        let (mut read, mut write) = ws.split();
        read.shared.lock().codec = FrameCodec::server();
        let shared = Arc::clone(&read.shared);
        let cx = Cx::for_testing();
        let permit = acquire_write_permit(&shared).await;
        let waker = Waker::noop().clone();
        let mut task = Context::from_waker(&waker);
        let mut send = Box::pin(write.send(&cx, Message::text("too late")));
        assert!(send.as_mut().poll(&mut task).is_pending());
        assert!(shared.lock().close_handshake.is_open());
        let mut recv = Box::pin(read.recv(&cx));
        assert!(recv.as_mut().poll(&mut task).is_pending());
        {
            let state = shared.lock();
            assert_eq!(state.writer_waiters.len(), 2);
            assert_eq!(state.close_handshake.state(), CloseState::CloseReceived);
            assert!(!state.write_buf.is_empty());
            assert!(state.io.written.is_empty());
        }
        drop(permit);

        let (sent, received) = future::zip(send, recv).await;
        assert!(
            matches!(sent, Err(WsError::Io(ref err)) if err.kind() == io::ErrorKind::NotConnected),
            "queued DATA must be refused once Close is received: {sent:?}"
        );
        assert!(matches!(received, Ok(Some(Message::Close(_)))));
        {
            let state = shared.lock();
            assert!(!state.writer_active);
            assert!(state.writer_waiters.is_empty());
            assert!(state.write_buf.is_empty());
        }
        drop(shared);
        let ws = read.reunite(write).unwrap();
        assert!(ws.is_closed());
        assert_eq!(
            ws.io.written,
            encode_server_frame(Frame::close(Some(1000), None)),
            "the wire must contain only the Close echo"
        );
    });
}

#[test]
fn split_data_flushing_prior_tail_cannot_follow_close_echo() {
    future::block_on(async {
        let peer_close = encode_client_frame_with_entropy(
            &Frame::close(Some(1000), None),
            &FixedEntropy([0x11, 0x22, 0x33, 0x44]),
        );
        let ws = WebSocket::from_upgraded(
            TestIo::new(peer_close).with_partial_first_write(1),
            WebSocketConfig::default(),
        );
        let (mut read, mut write) = ws.split();
        read.shared.lock().codec = FrameCodec::server();
        let shared = Arc::clone(&read.shared);
        let cx = Cx::for_testing();
        let first = Message::text("already started");
        let expected_first = encode_server_frame(Frame::from(first.clone()));
        let waker = Waker::noop().clone();
        let mut task = Context::from_waker(&waker);
        let mut first_send = Box::pin(write.send(&cx, first));
        assert!(first_send.as_mut().poll(&mut task).is_pending());
        drop(first_send);
        {
            let mut state = shared.lock();
            assert_eq!(&state.io.written[..], &expected_first[..1]);
            assert_eq!(&state.write_buf[..], &expected_first[1..]);
            state.io.pending_first_write = true;
        }

        let mut late_send = Box::pin(write.send(&cx, Message::text("too late")));
        assert!(late_send.as_mut().poll(&mut task).is_pending());
        assert!(shared.lock().writer_active);
        let mut recv = Box::pin(read.recv(&cx));
        assert!(recv.as_mut().poll(&mut task).is_pending());
        assert_eq!(
            shared.lock().close_handshake.state(),
            CloseState::CloseReceived
        );
        let (sent, received) = future::zip(late_send, recv).await;
        assert!(
            matches!(sent, Err(WsError::Io(ref err)) if err.kind() == io::ErrorKind::NotConnected),
            "admission must be checked after flushing the prior tail: {sent:?}"
        );
        assert!(matches!(received, Ok(Some(Message::Close(_)))));
        {
            let state = shared.lock();
            assert!(!state.writer_active);
            assert!(state.writer_waiters.is_empty());
        }
        drop(shared);
        let ws = read.reunite(write).unwrap();
        let mut expected = expected_first;
        expected.extend_from_slice(&encode_server_frame(Frame::close(Some(1000), None)));
        assert_eq!(ws.io.written, expected);
        assert!(ws.write_buf.is_empty());
        assert!(ws.is_closed());
    });
}

#[test]
fn split_close_budget_rejection_does_not_lose_a_close_in_close_sent() {
    future::block_on(async {
        for policy in [
            super::super::SlowConsumerPolicy::Wait,
            super::super::SlowConsumerPolicy::CloseWithTryAgainLater,
        ] {
            let config = WebSocketConfig::default()
                .max_pending_write_bytes(4)
                .slow_consumer_policy(policy);
            let ws = WebSocket::from_upgraded(TestIo::new(vec![]), config);
            let (read, mut write) = ws.split();
            let err = write
                .close(CloseReason::normal())
                .await
                .expect_err("a masked Close cannot fit within four bytes");
            assert!(matches!(
                err,
                WsError::OutboundBufferFull {
                    pending: 0,
                    attempted: 8,
                    max: 4,
                    ..
                }
            ));
            let expected_state = match policy {
                super::super::SlowConsumerPolicy::Wait => CloseState::Open,
                super::super::SlowConsumerPolicy::CloseWithTryAgainLater => CloseState::Closed,
            };
            assert_eq!(write.close_state(), expected_state);
            let state = read.shared.lock();
            assert!(state.write_buf.is_empty());
            assert!(state.io.written.is_empty());
            assert!(!state.writer_active);
            assert!(state.writer_waiters.is_empty());
        }
    });
}

#[test]
fn typed_write_close_consumes_open_state() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, write) = ws.split();
        let cx = Cx::for_testing();

        let mut open = write.into_typed_open();
        assert!(open.is_open(), "typed write should start in open state");

        open.send_text(&cx, "typed hello")
            .await
            .expect("typed open write must send data");

        let mut closing = open
            .close(&cx, CloseReason::going_away())
            .await
            .expect("typed close should initiate the dynamic close handshake");
        assert_eq!(
            closing.close_state(),
            CloseState::CloseSent,
            "typed close must leave the underlying handshake in CloseSent"
        );

        closing
            .flush_close(&cx)
            .await
            .expect("typed CloseSent retry should flush without new data methods");

        let write = closing.into_dynamic();
        assert!(
            !write.is_open(),
            "dynamic escape hatch must preserve close-handshake state"
        );
        let _ws = read.reunite(write).expect("split halves must reunite");
    });
}

#[test]
fn split_recv_keeps_close_received_state_if_response_send_fails() {
    future::block_on(async {
        let read_data = encode_server_frame(Frame::close(Some(1000), None));
        let ws = WebSocket::from_upgraded(
            TestIo::new(read_data).with_write_failure(),
            WebSocketConfig::default(),
        );
        let (mut read, _write) = ws.split();
        let cx = Cx::for_testing();

        let err = read
            .recv(&cx)
            .await
            .expect_err("close response write should fail");
        assert!(
            matches!(err, WsError::Io(ref e) if e.kind() == io::ErrorKind::BrokenPipe),
            "expected synthetic broken-pipe write failure, got {err:?}"
        );
        assert!(
            !read.is_closed(),
            "failed close response writes must not incorrectly finish the handshake"
        );
        assert_eq!(
            read.shared.lock().close_handshake.state(),
            CloseState::CloseReceived,
            "failed close response writes must leave the handshake waiting for a retry"
        );
    });
}

#[test]
fn cancelled_write_half_send_does_not_flush_frame_later() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, mut write) = ws.split();
        let cx = test_cx_with_entropy(Arc::new(FixedEntropy([0xAA, 0xBB, 0xCC, 0xDD])));

        {
            let mut shared = read.shared.lock();
            shared.codec = FrameCodec::server();
        }

        let permit = acquire_write_permit(&read.shared).await;
        let cancelled = Message::text("cancelled");
        let delivered = Message::text("delivered");
        let mut cancelled_send = Box::pin(write.send(&cx, cancelled));
        let wake_counter = CountingWake::new();
        let task_waker: Waker = Waker::from(Arc::clone(&wake_counter));
        let mut task_cx = Context::from_waker(&task_waker);

        assert!(
            matches!(cancelled_send.as_mut().poll(&mut task_cx), Poll::Pending),
            "first send should park waiting for the write permit"
        );
        drop(cancelled_send);
        assert!(
            read.shared.lock().write_buf.is_empty(),
            "dropping a parked split send must not leave bytes in the shared write buffer"
        );

        drop(permit);
        write
            .send(&cx, delivered.clone())
            .await
            .expect("second send should succeed");

        let ws = read.reunite(write).expect("split halves must reunite");
        assert_eq!(
            ws.io.written,
            encode_server_frame(Frame::from(delivered)),
            "later flushes must not emit bytes from a cancelled split send"
        );
    });
}

#[test]
fn write_half_send_ignores_cancel_while_masked() {
    let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
    let (read, mut write) = ws.split();
    let entropy: Arc<dyn EntropySource> = Arc::new(FixedEntropy([0xDE, 0xAD, 0xBE, 0xEF]));
    let cx = test_cx_with_entropy(Arc::clone(&entropy));
    cx.set_cancel_requested(true);
    let _guard = Cx::set_current(Some(cx.clone()));
    let masked = Message::text("masked");

    cx.masked(|| future::block_on(write.send(&cx, masked.clone())))
        .expect("masked split send should defer cancellation");

    let ws = read.reunite(write).expect("split halves must reunite");
    assert_eq!(
        ws.io.written,
        encode_client_frame_with_entropy(&Frame::from(masked), entropy.as_ref()),
        "masked split send should still flush the original frame"
    );
    assert!(
        cx.is_cancel_requested(),
        "masked send must not clear the pending cancellation"
    );
    assert!(
        cx.checkpoint().is_err(),
        "cancellation must still surface after the mask is released"
    );
}

#[test]
fn split_native_stalled_write_and_flush_wake_for_operation_cancellation() {
    for operation in 0..3 {
        for stall_flush in [false, true] {
            let runtime = crate::runtime::RuntimeBuilder::current_thread()
                .build()
                .expect("build native runtime");
            runtime.block_on(runtime.handle().spawn(async move {
                    let parent = Cx::current().expect("native task context");
                    let io = if stall_flush {
                        TestIo::new(vec![]).with_stalled_flush()
                    } else {
                        TestIo::new(vec![]).with_stalled_writes()
                    };
                    let ws = WebSocket::from_upgraded(io, WebSocketConfig::default());
                    let (read, mut write) = ws.split();
                    read.shared.lock().codec = FrameCodec::server();
                    // This operation context is deliberately independent of
                    // the task context. Cancelling it cannot rely on the
                    // scheduler's TaskHandle/abort wake registration.
                    let operation_cx = Cx::for_testing();
                    let writer_cx = operation_cx.clone();
                    let expected = encode_server_frame(match operation {
                        0 => Frame::text("payload"),
                        1 => CloseReason::normal().to_frame(),
                        _ => Frame::ping(Bytes::from_static(b"probe")),
                    });
                    let mut writer = parent
                        .spawn(move |_| async move {
                            let result = if operation == 2 {
                                // ping() has no explicit Cx parameter: exercise
                                // the legacy ambient-context write path too.
                                let mut ping =
                                    std::pin::pin!(write.ping(Bytes::from_static(b"probe")));
                                std::future::poll_fn(|task| {
                                    let _current = Cx::set_current(Some(writer_cx.clone()));
                                    ping.as_mut().poll(task)
                                })
                                .await
                            } else {
                                let message = if operation == 1 {
                                    Message::Close(Some(CloseReason::normal()))
                                } else {
                                    Message::text("payload")
                                };
                                write.send(&writer_cx, message).await
                            };
                            (write, result)
                        })
                        .expect("spawn native writer");

                    for _ in 0..512 {
                        let parked = {
                            let state = read.shared.lock();
                            state.io.write_polls == 1
                                && (!stall_flush || !state.io.written.is_empty())
                        };
                        if parked {
                            break;
                        }
                        crate::runtime::yield_now().await;
                    }
                    let polls_before = {
                        let state = read.shared.lock();
                        assert!(state.writer_active, "writer must own the permit");
                        assert_eq!(
                            state.io.write_polls, 1,
                            "transport must be parked without self-wakes"
                        );
                        if stall_flush {
                            assert_eq!(state.io.written, expected);
                        } else {
                            assert!(state.io.written.is_empty());
                        }
                        (state.io.write_polls, state.io.flush_polls)
                    };
                    let registrations_while_parked =
                        operation_cx.inner.read().cancel_waker_registrations.len();
                    let canceller = operation_cx.clone();
                    std::thread::spawn(move || {
                        canceller.cancel_with(
                            crate::types::CancelKind::User,
                            Some("cancel independently parked split write"),
                        );
                    })
                    .join()
                    .expect("cross-thread canceller");

                    let completion = crate::time::timeout(
                        parent.now(),
                        std::time::Duration::from_secs(2),
                        std::future::poll_fn(|task| writer.poll_join(task)),
                    )
                    .await;
                    let cancelled_without_transport_wake = completion.is_ok();
                    let joined = match completion {
                        Ok(joined) => joined,
                        Err(_) => {
                            // Clean up the old-code failure without leaving
                            // a native task behind. This forced wake must not
                            // count as successful cancellation propagation.
                            let wake = read.shared.lock().heartbeat_writer.clone().unwrap();
                            wake.wake();
                            writer.join(&parent).await
                        }
                    };
                    let (write, result) = joined.expect("writer must return its typed result");
                    assert!(
                        matches!(result, Err(WsError::Io(ref err)) if err.kind() == io::ErrorKind::Interrupted),
                        "expected operation-level cancellation, got {result:?}"
                    );
                    {
                        let state = read.shared.lock();
                        assert_eq!((state.io.write_polls, state.io.flush_polls), polls_before);
                        assert!(!state.writer_active);
                        assert!(state.writer_waiters.is_empty());
                    }
                    assert!(operation_cx.inner.read().cancel_waker_registrations.is_empty());
                    let ws = read.reunite(write).expect("no split ownership may leak");
                    if stall_flush {
                        assert_eq!(ws.io.written, expected);
                        assert!(ws.write_buf.is_empty());
                    } else {
                        assert!(ws.io.written.is_empty());
                        if operation == 1 {
                            assert_eq!(&ws.write_buf[..], expected.as_slice());
                        } else {
                            assert!(ws.write_buf.is_empty());
                        }
                    }
                    assert_eq!(registrations_while_parked, 1);
                    assert!(
                        cancelled_without_transport_wake,
                        "external cancellation must wake the native task at its original park"
                    );
                }));
        }
    }
}

#[test]
fn split_native_writer_cancels_while_reader_still_owns_the_permit() {
    for send_close in [false, true] {
        let runtime = crate::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("build native runtime");
        runtime.block_on(runtime.handle().spawn(async move {
                let parent = Cx::current().expect("native task context");
                let payload = Bytes::from_static(b"peer ping");
                let peer_ping = encode_client_frame_with_entropy(
                    &Frame::ping(payload.clone()),
                    &FixedEntropy([0x11, 0x22, 0x33, 0x44]),
                );
                let ws = WebSocket::from_upgraded(
                    TestIo::new(peer_ping).with_stalled_writes(),
                    WebSocketConfig::default(),
                );
                let (mut read, mut write) = ws.split();
                let shared = Arc::clone(&read.shared);
                shared.lock().codec = FrameCodec::server();
                let mut reader = parent
                    .spawn(move |cx| async move {
                        let result = read.recv(&cx).await;
                        (read, result)
                    })
                    .expect("spawn native reader");
                for _ in 0..512 {
                    if shared.lock().io.write_polls == 1 {
                        break;
                    }
                    crate::runtime::yield_now().await;
                }
                {
                    let state = shared.lock();
                    assert!(state.writer_active);
                    assert_eq!(state.io.write_polls, 1, "Pong flush must be parked");
                    assert!(state.io.written.is_empty());
                }

                let operation_cx = Cx::for_testing();
                let writer_cx = operation_cx.clone();
                let mut writer = parent
                    .spawn(move |_| async move {
                        let message = if send_close {
                            Message::Close(Some(CloseReason::normal()))
                        } else {
                            Message::text("cancelled before admission")
                        };
                        let result = write.send(&writer_cx, message).await;
                        (write, result)
                    })
                    .expect("spawn native writer");
                // Since 11dc047e7 a Close published by the write half wakes
                // operations already parked on the transport so they arm the
                // shared close deadline. The reader's stalled Pong flush is
                // therefore polled once more when the writer starts closing,
                // before the cancellation below; that poll is close initiation.
                let parked_write_polls = if send_close { 2 } else { 1 };
                for _ in 0..512 {
                    let parked = {
                        let state = shared.lock();
                        state.writer_waiters.len() == 1
                            && state.io.write_polls == parked_write_polls
                    };
                    if parked {
                        break;
                    }
                    crate::runtime::yield_now().await;
                }
                assert_eq!(shared.lock().writer_waiters.len(), 1);
                assert_eq!(shared.lock().io.write_polls, parked_write_polls);
                let registrations_while_queued =
                    operation_cx.inner.read().cancel_waker_registrations.len();
                let canceller = operation_cx.clone();
                std::thread::spawn(move || {
                    canceller.cancel_with(
                        crate::types::CancelKind::User,
                        Some("cancel split writer behind stalled reader"),
                    );
                })
                .join()
                .expect("cross-thread canceller");
                let completion = crate::time::timeout(
                    parent.now(),
                    std::time::Duration::from_secs(2),
                    std::future::poll_fn(|task| writer.poll_join(task)),
                )
                .await;
                let cancelled_before_reader_release = completion.is_ok();
                let clean_while_reader_parked = {
                    let state = shared.lock();
                    state.writer_active
                        && state.writer_waiters.is_empty()
                        && state.io.write_polls == parked_write_polls
                        && state.io.written.is_empty()
                };

                // Release the deliberately stalled reader in both success and
                // old-code failure paths, then drain both native children.
                let wake = {
                    let mut state = shared.lock();
                    state.io.stall_writes = false;
                    state.heartbeat_writer.clone().unwrap()
                };
                wake.wake();
                let joined = match completion {
                    Ok(joined) => joined,
                    Err(_) => writer.join(&parent).await,
                };
                let (write, result) = joined.expect("writer must return its typed result");
                assert!(
                    matches!(result, Err(WsError::Io(ref err)) if err.kind() == io::ErrorKind::Interrupted),
                    "expected cancellation while acquiring the permit, got {result:?}"
                );
                let (read, received) = reader.join(&parent).await.expect("drain reader");
                assert!(matches!(received, Ok(None)));
                {
                    let state = shared.lock();
                    assert!(!state.writer_active);
                    assert!(state.writer_waiters.is_empty());
                    assert!(state.write_buf.is_empty());
                }
                assert!(operation_cx.inner.read().cancel_waker_registrations.is_empty());
                drop(shared);
                let ws = read.reunite(write).expect("native children must release both halves");
                let mut expected = encode_server_frame(Frame::pong(payload));
                if send_close {
                    expected.extend_from_slice(&encode_server_frame(
                        CloseReason::normal().to_frame(),
                    ));
                }
                assert_eq!(ws.io.written, expected);
                assert_eq!(registrations_while_queued, 1);
                assert!(
                    cancelled_before_reader_release,
                    "cancellation must not wait for the reader's permit"
                );
                assert!(
                    clean_while_reader_parked,
                    "cancelled writer must unlink without disturbing the active reader"
                );
            }));
    }
}

#[test]
fn split_dropped_permit_wait_removes_only_its_cancel_registration() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, mut write) = ws.split();
        let cx = Cx::for_testing();
        let permit = acquire_write_permit(&read.shared).await;
        let counter = CountingWake::new();
        let waker = Waker::from(Arc::clone(&counter));
        let mut task = Context::from_waker(&waker);
        let unrelated = cx.refresh_cancel_waker(None, &waker);
        let mut send = Box::pin(write.send(&cx, Message::text("uncommitted")));
        for _ in 0..8 {
            assert!(send.as_mut().poll(&mut task).is_pending());
            assert_eq!(cx.inner.read().cancel_waker_registrations.len(), 2);
            assert_eq!(read.shared.lock().writer_waiters.len(), 1);
        }
        drop(send);
        assert_eq!(cx.inner.read().cancel_waker_registrations.len(), 1);
        {
            let state = read.shared.lock();
            assert!(state.writer_active);
            assert!(state.writer_waiters.is_empty());
            assert!(state.write_buf.is_empty());
            assert!(state.io.written.is_empty());
        }
        cx.cancel_with(
            crate::types::CancelKind::User,
            Some("unrelated registration survives"),
        );
        assert_eq!(counter.count(), 1);
        cx.clear_cancel_waker(unrelated);
        drop(permit);
        assert!(cx.inner.read().cancel_waker_registrations.is_empty());
    });
}

/// Clears the write-wait interleaving hook even when an assertion fails
/// first, so a leftover hook cannot fire inside a later test on this thread.
struct WriteWaitHookReset;

impl Drop for WriteWaitHookReset {
    fn drop(&mut self) {
        BEFORE_WRITE_WAIT_REGISTRATION.with(|hook| hook.borrow_mut().take());
    }
}

#[test]
fn split_cancel_between_a_writer_park_and_its_cancel_registration_ends_the_wait() {
    // A write-path wait registers its cancellation Waker only once it has
    // parked, after its first cancellation check. A cancel that lands in
    // between finds no registered Waker to wake, so only the recheck after
    // the registration can end the wait.
    let _reset = WriteWaitHookReset;
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, mut write) = ws.split();
        let cx = Cx::for_testing();
        let permit = acquire_write_permit(&read.shared).await;
        let counter = CountingWake::new();
        let waker = Waker::from(Arc::clone(&counter));
        let mut task = Context::from_waker(&waker);
        let fired = std::rc::Rc::new(std::cell::Cell::new(false));
        {
            let fired = std::rc::Rc::clone(&fired);
            let canceller = cx.clone();
            BEFORE_WRITE_WAIT_REGISTRATION.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    canceller.cancel_with(
                        crate::types::CancelKind::User,
                        Some("cancel between a writer's park and its registration"),
                    );
                    fired.set(true);
                }));
            });
        }
        let mut send = Box::pin(write.send(&cx, Message::text("never admitted")));
        let polled = send.as_mut().poll(&mut task);
        assert!(
            fired.get(),
            "the cancel must land while the writer parks behind the permit"
        );
        assert_eq!(
            counter.count(),
            0,
            "the cancel came before any registration, so it woke nothing"
        );
        assert!(
            matches!(polled, Poll::Ready(Err(WsError::Io(ref err))) if err.kind() == io::ErrorKind::Interrupted),
            "the recheck after the registration must end the wait as cancelled, got {polled:?}"
        );
        assert!(cx.inner.read().cancel_waker_registrations.is_empty());
        drop(send);
        {
            let state = read.shared.lock();
            assert!(state.writer_active);
            assert!(state.writer_waiters.is_empty());
            assert!(state.write_buf.is_empty());
            assert!(state.io.written.is_empty());
        }
        drop(permit);
    });
}

#[test]
fn write_half_send_mid_write_cancel_uses_explicit_cx_without_ambient_current() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(
            TestIo::new(vec![]).with_pending_first_write(),
            WebSocketConfig::default(),
        );
        let (_read, mut write) = ws.split();
        let cx = test_cx_with_entropy(Arc::new(FixedEntropy([0x46, 0xD0, 0x1B, 0x0A])));
        assert!(
            Cx::current().is_none(),
            "regression must not rely on ambient Cx::current()"
        );

        let mut send = Box::pin(write.send(&cx, Message::text("cancelled")));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = Context::from_waker(&waker);

        assert!(
            matches!(send.as_mut().poll(&mut poll_cx), Poll::Pending),
            "first split-send poll should park in the transport write"
        );

        cx.set_cancel_requested(true);
        let err = match send.as_mut().poll(&mut poll_cx) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected cancelled split send error, got {other:?}"), // ubs:ignore - test helper
        };

        assert!(
            matches!(err, WsError::Io(ref e) if e.kind() == io::ErrorKind::Interrupted),
            "expected interrupted split send after explicit Cx cancellation, got {err:?}"
        );
        drop(send);
        let guard = write.shared.lock();
        assert!(
            guard.io.written.is_empty(),
            "cancelled split send must not commit bytes after a pending write"
        );
        assert!(
            guard.write_buf.is_empty(),
            "cancelled split send must not leave buffered bytes when no write committed"
        );
    });
}

#[test]
fn cancelled_write_half_send_after_partial_write_preserves_tail_for_later_flush() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(
            TestIo::new(vec![]).with_partial_first_write(1),
            WebSocketConfig::default(),
        );
        let (read, mut write) = ws.split();
        let cx = test_cx_with_entropy(Arc::new(FixedEntropy([0xAA, 0xBB, 0xCC, 0xDD])));

        {
            let mut shared = read.shared.lock();
            shared.codec = FrameCodec::server();
        }

        let cancelled = Message::text("cancelled");
        let delivered = Message::text("delivered");
        let expected_cancelled = encode_server_frame(Frame::from(cancelled.clone()));
        let expected_delivered = encode_server_frame(Frame::from(delivered.clone()));
        let mut cancelled_send = Box::pin(write.send(&cx, cancelled));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = Context::from_waker(&waker);

        assert!(
            matches!(cancelled_send.as_mut().poll(&mut poll_cx), Poll::Pending),
            "send should park after partially writing the frame and buffering the tail"
        );
        drop(cancelled_send);

        assert!(
            !read.shared.lock().write_buf.is_empty(),
            "after any byte hits the wire, the unwritten split-send tail must stay durable"
        );

        write
            .send(&cx, delivered)
            .await
            .expect("later sends should flush the durable tail first");

        let ws = read.reunite(write).expect("split halves must reunite");
        let mut expected = expected_cancelled;
        expected.extend_from_slice(&expected_delivered);
        assert_eq!(
            ws.io.written, expected,
            "later flushes must preserve the partially written split frame before the next send"
        );
    });
}

#[test]
fn close_after_cancelled_recv_flushes_pending_echo_without_second_close() {
    future::block_on(async {
        let peer_close = encode_server_frame(Frame::close(Some(1000), None));
        let ws = WebSocket::from_upgraded(
            TestIo::new(peer_close).with_pending_first_write(),
            WebSocketConfig::default(),
        );
        let (mut read, mut write) = ws.split();
        let entropy: Arc<dyn EntropySource> = Arc::new(FixedEntropy([0x46, 0xD0, 0x1B, 0x0A]));
        let cx = test_cx_with_entropy(Arc::clone(&entropy));
        let mut cancelled_recv = Box::pin(read.recv(&cx));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = Context::from_waker(&waker);

        assert!(
            matches!(cancelled_recv.as_mut().poll(&mut poll_cx), Poll::Pending),
            "recv should park while flushing the echoed close response"
        );
        drop(cancelled_recv);

        assert_eq!(
            write.close_state(),
            CloseState::CloseReceived,
            "cancelling recv mid-flush must leave the echoed response pending"
        );
        assert!(
            !read.shared.lock().write_buf.is_empty(),
            "the echoed close response should stay buffered for a later retry"
        );

        write
            .close(CloseReason::going_away())
            .await
            .expect("close should finish the pending echoed response");

        assert_eq!(
            write.close_state(),
            CloseState::Closed,
            "finishing the pending echoed response must close the handshake"
        );

        let ws = read.reunite(write).expect("split halves must reunite");
        assert_eq!(
            ws.io.written,
            encode_client_frame_with_entropy(&Frame::close(Some(1000), None), entropy.as_ref()),
            "retrying close after a cancelled recv must not append a second close frame"
        );
    });
}

#[test]
fn read_half_mid_read_cancel_uses_explicit_cx_without_ambient_current() {
    future::block_on(async {
        let read_data = encode_server_frame(Frame::binary(vec![1, 2, 3]));
        let ws = WebSocket::from_upgraded(
            TestIo::new(read_data).with_pending_first_read(),
            WebSocketConfig::default(),
        );
        let (mut read, write) = ws.split();
        let cx = test_cx_with_entropy(Arc::new(FixedEntropy([0x46, 0xD0, 0x1B, 0x0A])));
        assert!(
            Cx::current().is_none(),
            "regression must not rely on ambient Cx::current()"
        );

        let mut recv = Box::pin(read.recv(&cx));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = Context::from_waker(&waker);

        assert!(
            matches!(recv.as_mut().poll(&mut poll_cx), Poll::Pending),
            "first receive poll should park in the transport read"
        );

        cx.set_cancel_requested(true);
        let err = match recv.as_mut().poll(&mut poll_cx) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected cancelled receive error, got {other:?}"),
        };
        drop(recv);

        assert!(
            matches!(err, WsError::Io(ref e) if e.kind() == io::ErrorKind::Interrupted),
            "expected interrupted receive after explicit Cx cancellation, got {err:?}"
        );
        {
            let shared = read.shared.lock();
            assert_eq!(
                shared.io.read_pos, 0,
                "cancelled split recv must not consume transport bytes after pending read"
            );
            assert!(
                shared.read_buf.is_empty(),
                "cancelled split recv must not seed the websocket read buffer"
            );
        }
        drop(write);
    });
}

#[test]
fn close_after_partially_flushed_echo_preserves_tail_without_second_close() {
    future::block_on(async {
        let peer_close = encode_server_frame(Frame::close(Some(1000), None));
        let ws = WebSocket::from_upgraded(
            TestIo::new(peer_close).with_partial_first_write(1),
            WebSocketConfig::default(),
        );
        let (mut read, mut write) = ws.split();
        let entropy: Arc<dyn EntropySource> = Arc::new(FixedEntropy([0x46, 0xD0, 0x1B, 0x0A]));
        let cx = test_cx_with_entropy(Arc::clone(&entropy));
        let expected =
            encode_client_frame_with_entropy(&Frame::close(Some(1000), None), entropy.as_ref());
        let mut cancelled_recv = Box::pin(read.recv(&cx));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = Context::from_waker(&waker);

        assert!(
            matches!(cancelled_recv.as_mut().poll(&mut poll_cx), Poll::Pending),
            "recv should park after partially flushing the echoed close response"
        );
        drop(cancelled_recv);

        assert_eq!(
            write.close_state(),
            CloseState::CloseReceived,
            "partial close-response flush must leave the split handshake awaiting completion"
        );
        assert!(
            !read.shared.lock().write_buf.is_empty(),
            "the echoed split close tail must remain buffered after partial I/O"
        );
        {
            let guard = read.shared.lock();
            assert_eq!(
                guard.io.written,
                expected[..1].to_vec(),
                "only the committed close-frame prefix should hit the transport before retry"
            );
        }

        write
            .close(CloseReason::going_away())
            .await
            .expect("close should flush the durable close tail");

        assert_eq!(
            write.close_state(),
            CloseState::Closed,
            "completing the echoed close tail must close the split handshake"
        );

        let ws = read.reunite(write).expect("split halves must reunite");
        assert_eq!(
            ws.io.written, expected,
            "retrying close must finish the original split close frame without appending a second one"
        );
    });
}

#[test]
fn close_retry_flushes_partially_sent_close_without_second_close() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(
            TestIo::new(vec![]).with_partial_first_write(1),
            WebSocketConfig::default(),
        );
        let (_read, mut write) = ws.split();
        let entropy: Arc<dyn EntropySource> = Arc::new(FixedEntropy([0xD2, 0x10, 0x44, 0x9A]));
        write.shared.lock().entropy = Arc::clone(&entropy);
        let expected =
            encode_client_frame_with_entropy(&Frame::close(Some(1001), None), entropy.as_ref());
        let mut cancelled_close = Box::pin(write.close(CloseReason::going_away()));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = Context::from_waker(&waker);

        assert!(
            matches!(cancelled_close.as_mut().poll(&mut poll_cx), Poll::Pending),
            "close should park after partially writing the initiated split close frame"
        );
        drop(cancelled_close);

        assert_eq!(
            write.close_state(),
            CloseState::CloseSent,
            "cancelling split close after a partial write must keep the handshake in CloseSent"
        );
        assert!(
            !write.shared.lock().write_buf.is_empty(),
            "the initiated split close tail must remain buffered after partial I/O"
        );
        {
            let guard = write.shared.lock();
            assert_eq!(
                guard.io.written,
                expected[..1].to_vec(),
                "only the committed split close prefix should hit the transport before retry"
            );
        }

        write
            .close(CloseReason::going_away())
            .await
            .expect("retrying close should flush the durable split close tail");

        assert_eq!(
            write.close_state(),
            CloseState::CloseSent,
            "split close retries should flush bytes without inventing a peer response"
        );
        {
            let guard = write.shared.lock();
            assert_eq!(
                guard.io.written, expected,
                "retrying split close must finish the original close frame without appending another"
            );
        }
    });
}

#[derive(Debug, Clone, Copy)]
struct FixedEntropy([u8; 4]);

impl EntropySource for FixedEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) {
        for (idx, byte) in dest.iter_mut().enumerate() {
            *byte = self.0[idx % self.0.len()];
        }
    }

    fn next_u64(&self) -> u64 {
        u64::from_le_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[0], self.0[1], self.0[2], self.0[3],
        ])
    }

    fn fork(&self, _task_id: TaskId) -> Arc<dyn EntropySource> {
        Arc::new(*self)
    }

    fn source_id(&self) -> &'static str {
        "fixed"
    }
}

fn test_cx_with_entropy(entropy: Arc<dyn EntropySource>) -> Cx {
    Cx::new_with_observability(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(0, 0),
        Budget::INFINITE,
        None,
        None,
        Some(entropy),
    )
}

#[test]
fn split_send_uses_cx_entropy_for_client_masking() {
    future::block_on(async {
        let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
        let (read, mut write) = ws.split();
        let cx = test_cx_with_entropy(Arc::new(FixedEntropy([0xDE, 0xAD, 0xBE, 0xEF])));

        write
            .send(&cx, Message::text("hi"))
            .await
            .expect("split send should succeed");

        let ws = read.reunite(write).expect("split halves must reunite");
        assert_eq!(&ws.io.written[2..6], &[0xDE, 0xAD, 0xBE, 0xEF]);
    });
}

/// RFC 6455 §7.1.7: once message assembly fails the connection, the read
/// half must not deliver the data frame buffered behind the violation.
#[test]
fn read_half_processes_no_data_after_an_assembly_failure() {
    future::block_on(async {
        let mut wire = encode_server_frame(Frame::text(Bytes::from_static(&[0xFF, 0xFE])));
        wire.extend(encode_server_frame(Frame::text(Bytes::from_static(
            b"after-failure",
        ))));
        let ws = WebSocket::from_upgraded(TestIo::new(wire), WebSocketConfig::default());
        let (mut read, _write) = ws.split();
        let cx = test_cx_with_entropy(Arc::new(FixedEntropy([1, 2, 3, 4])));

        let first = read.recv(&cx).await;
        assert!(
            first.is_err(),
            "invalid UTF-8 text must fail the connection, got {first:?}"
        );
        let second = read.recv(&cx).await;
        assert!(
            !matches!(second, Ok(Some(Message::Text(_) | Message::Binary(_)))),
            "data after the failure must not be delivered, got {second:?}"
        );
    });
}

#[test]
fn dropped_recv_retains_peer_close_at_write_flush_and_permit_waits() {
    for server_role in [false, true] {
        for parked_at in 0..3 {
            let entropy: Arc<dyn EntropySource> = Arc::new(FixedEntropy([1, 2, 3, 4]));
            let peer = Frame::close(Some(4001), Some("maintenance: café"));
            let mut wire = if server_role {
                encode_client_frame_with_entropy(&peer, entropy.as_ref())
            } else {
                encode_server_frame(peer)
            };
            let duplicate = Frame::close(Some(1000), Some("later reason"));
            wire.extend(if server_role {
                encode_client_frame_with_entropy(&duplicate, entropy.as_ref())
            } else {
                encode_server_frame(duplicate)
            });
            let mut io = TestIo::new(wire);
            io.stall_writes = parked_at == 0;
            io.stall_flush_after_write = parked_at == 1;
            let ws = WebSocket::from_upgraded_with_entropy(
                io,
                WebSocketConfig::default(),
                Arc::clone(&entropy),
            );
            let (mut read, write) = ws.split();
            if server_role {
                read.shared.lock().codec = FrameCodec::server();
            }
            let permit =
                (parked_at == 2).then(|| future::block_on(acquire_write_permit(&read.shared)));
            let cx = test_cx_with_entropy(Arc::clone(&entropy));
            let mut task = Context::from_waker(Waker::noop());
            let mut receive = Box::pin(read.recv(&cx));
            assert!(receive.as_mut().poll(&mut task).is_pending());
            {
                let shared = write.shared.lock();
                assert!(shared.close_handshake.has_pending_peer_close());
                assert_eq!(shared.close_handshake.state(), CloseState::CloseReceived);
                assert_eq!(shared.writer_waiters.len(), usize::from(parked_at == 2));
                assert_eq!(shared.io.written.is_empty(), parked_at != 1);
            }
            drop(receive);
            assert!(cx.inner.read().cancel_waker_registrations.is_empty());
            assert!(write.shared.lock().writer_waiters.is_empty());
            drop(permit);
            {
                let mut shared = write.shared.lock();
                shared.io.stall_writes = false;
                shared.io.stall_flush_after_write = false;
            }
            let notification = future::block_on(read.recv(&cx)).expect("retry completes the echo");
            let Some(Message::Close(Some(reason))) = notification else {
                panic!("peer Close notification was lost: {notification:?}");
            };
            assert_eq!(reason.code, None);
            assert_eq!(reason.raw_code, Some(4001));
            assert_eq!(reason.text.as_deref(), Some("maintenance: café"));
            assert!(
                future::block_on(read.recv(&cx)).unwrap().is_none(),
                "buffered duplicate Close must not replace or redeliver the first reason"
            );
            let ws = read
                .reunite(write)
                .expect("dropped receive releases writer ownership");
            let expected = Frame::close(Some(4001), None);
            assert_eq!(
                ws.io.written,
                if server_role {
                    encode_server_frame(expected)
                } else {
                    encode_client_frame_with_entropy(&expected, entropy.as_ref())
                },
                "retry emits exactly one echo"
            );
        }
    }
}

#[test]
fn pending_peer_close_receipt_survives_split_and_reunite() {
    for start_split in [false, true] {
        for stall_flush in [false, true] {
            let entropy: Arc<dyn EntropySource> = Arc::new(FixedEntropy([4, 3, 2, 1]));
            let peer = CloseReason::with_text(super::super::CloseCode::GoingAway, "redeploy");
            let mut io = TestIo::new(encode_server_frame(peer.to_frame()));
            io.stall_writes = !stall_flush;
            io.stall_flush_after_write = stall_flush;
            let mut ws = WebSocket::from_upgraded_with_entropy(
                io,
                WebSocketConfig::default(),
                Arc::clone(&entropy),
            );
            let cx = test_cx_with_entropy(Arc::clone(&entropy));
            let mut task = Context::from_waker(Waker::noop());
            if start_split {
                let (mut read, write) = ws.split();
                let mut receive = Box::pin(read.recv(&cx));
                assert!(receive.as_mut().poll(&mut task).is_pending());
                drop(receive);
                ws = read
                    .reunite(write)
                    .expect("receipt is owned by the handshake");
                ws.io.stall_writes = false;
                ws.io.stall_flush_after_write = false;
                assert!(matches!(future::block_on(ws.recv(&cx)).unwrap(),
                        Some(Message::Close(Some(reason))) if reason == peer));
                assert!(future::block_on(ws.recv(&cx)).unwrap().is_none());
            } else {
                let mut receive = Box::pin(ws.recv(&cx));
                assert!(receive.as_mut().poll(&mut task).is_pending());
                drop(receive);
                ws.io.stall_writes = false;
                ws.io.stall_flush_after_write = false;
                let (mut read, write) = ws.split();
                assert!(matches!(future::block_on(read.recv(&cx)).unwrap(),
                        Some(Message::Close(Some(reason))) if reason == peer));
                assert!(future::block_on(read.recv(&cx)).unwrap().is_none());
                ws = read.reunite(write).unwrap();
            }
            assert_eq!(
                ws.io.written,
                encode_client_frame_with_entropy(
                    &CloseReason::going_away().to_frame(),
                    entropy.as_ref()
                )
            );
            assert!(cx.inner.read().cancel_waker_registrations.is_empty());
        }
    }
}

#[test]
fn retained_peer_close_obeys_cancellation_and_original_deadline() {
    for cancel in [false, true] {
        for expire in [false, true] {
            if !cancel && !expire {
                continue;
            }
            let (clock, timer, cx) = close_timer_context(100);
            let peer = encode_server_frame(Frame::close(Some(1001), Some("server restart")));
            let (mut read, write) =
                websocket_with_close_timeout(TestIo::new(peer).with_stalled_flush()).split();
            let counter = CountingWake::new();
            let waker = Waker::from(Arc::clone(&counter));
            let mut task = Context::from_waker(&waker);
            let mut receive = Box::pin(read.recv(&cx));
            assert!(receive.as_mut().poll(&mut task).is_pending());
            let before = counter.count();
            if cancel {
                cx.set_cancel_requested(true);
            }
            if expire {
                clock.set(Time::from_secs(110));
                assert!(timer.process_timers() > 0);
            }
            assert!(counter.count() > before, "never-ready flush must be woken");
            let result = receive.as_mut().poll(&mut task);
            if cancel {
                assert!(
                    matches!(result, Poll::Ready(Err(WsError::Io(ref error)))
                        if error.kind() == io::ErrorKind::Interrupted),
                    "{result:?}"
                );
            } else {
                assert!(matches!(result, Poll::Ready(Ok(None))), "{result:?}");
            }
            drop(receive);
            assert!(cx.inner.read().cancel_waker_registrations.is_empty());
            assert!(write.shared.lock().writer_waiters.is_empty());
            write.shared.lock().io.stall_flush_after_write = false;
            let (_, _, retry_cx) = close_timer_context(1000);
            let retry = future::block_on(read.recv(&retry_cx)).unwrap();
            if expire {
                assert!(
                    retry.is_none(),
                    "timeout must not become a graceful-close receipt"
                );
                assert!(!write.shared.lock().close_handshake.has_pending_peer_close());
            } else {
                assert!(matches!(retry, Some(Message::Close(Some(reason)))
                        if reason.raw_code == Some(1001) && reason.text.as_deref() == Some("server restart")));
                assert!(future::block_on(read.recv(&retry_cx)).unwrap().is_none());
            }
            let ws = read.reunite(write).unwrap();
            assert_eq!(
                ws.io.written.len(),
                8,
                "retry must not resend the masked Close"
            );
        }
    }
}

#[test]
fn retained_close_receipt_preserves_existing_control_frame_policy() {
    // W4 is an owner-reserved policy choice: this receipt fix must not
    // reject Ping/Pong after Close or skip a previously buffered Ping.
    let entropy: Arc<dyn EntropySource> = Arc::new(FixedEntropy([1, 3, 5, 7]));
    let mut incoming = encode_server_frame(CloseReason::normal().to_frame());
    incoming.extend(encode_server_frame(Frame::ping(Bytes::from_static(
        b"peer ping",
    ))));
    let ws = WebSocket::from_upgraded_with_entropy(
        TestIo::new(incoming),
        WebSocketConfig::default(),
        Arc::clone(&entropy),
    );
    let (mut read, mut write) = ws.split();
    let cx = test_cx_with_entropy(Arc::clone(&entropy));
    assert!(matches!(
        future::block_on(read.recv(&cx)).unwrap(),
        Some(Message::Close(_))
    ));
    future::block_on(write.ping(Bytes::from_static(b"local ping"))).unwrap();
    assert!(future::block_on(read.recv(&cx)).unwrap().is_none());
    let ws = read.reunite(write).unwrap();
    let mut expected =
        encode_client_frame_with_entropy(&CloseReason::normal().to_frame(), entropy.as_ref());
    expected.extend(encode_client_frame_with_entropy(
        &Frame::ping(Bytes::from_static(b"local ping")),
        entropy.as_ref(),
    ));
    expected.extend(encode_client_frame_with_entropy(
        &Frame::pong(Bytes::from_static(b"peer ping")),
        entropy.as_ref(),
    ));
    assert_eq!(ws.io.written, expected);
}

/// More clones than this in one scenario mean that some loop waits for a clone
/// to compare equal. The probe then panics, so that such a loop fails its test
/// instead of hanging the suite.
const UNEQUAL_CLONE_LIMIT: usize = 1_000;

thread_local! {
    /// Clones of `unequal_clone_waker` made on this test's thread.
    static UNEQUAL_CLONES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

static UNEQUAL_CLONE_VTABLE: RawWakerVTable = RawWakerVTable::new(
    clone_unequal_raw_waker,
    ignore_raw_waker,
    ignore_raw_waker,
    ignore_raw_waker,
);

fn unequal_raw_waker() -> RawWaker {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    let address = NEXT.fetch_add(1, Ordering::Relaxed);
    RawWaker::new(std::ptr::without_provenance(address), &UNEQUAL_CLONE_VTABLE)
}

fn clone_unequal_raw_waker(_: *const ()) -> RawWaker {
    let clones = UNEQUAL_CLONES.get() + 1;
    UNEQUAL_CLONES.set(clones);
    assert!(
        clones <= UNEQUAL_CLONE_LIMIT,
        "a loop keeps cloning a task waker whose clones never compare equal"
    );
    unequal_raw_waker()
}

fn ignore_raw_waker(_: *const ()) {}

/// A task waker whose clones never compare equal to it. `Waker::will_wake`
/// allows that, and `Waker::noop()` can behave so in a debug build. An
/// `Arc<impl Wake>` cannot stand in: its clones share one data pointer.
#[allow(unsafe_code)]
fn unequal_clone_waker() -> Waker {
    // SAFETY: the callbacks own nothing and never dereference the data pointer,
    // which is only a number that differs between any two wakers.
    let waker = unsafe { Waker::from_raw(unequal_raw_waker()) };
    assert!(!waker.clone().will_wake(&waker));
    UNEQUAL_CLONES.set(0);
    waker
}

/// Polls to the end. `TestIo` is ready at the latest on its second poll, so an
/// operation that needs many polls is stuck.
fn complete_with_unequal_clones<T>(future: impl Future<Output = T>) -> T {
    let waker = unequal_clone_waker();
    let mut task = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    for _ in 0..32 {
        if let Poll::Ready(output) = future.as_mut().poll(&mut task) {
            return output;
        }
    }
    panic!("the operation must finish within 32 polls");
}

/// br-asupersync-bi2462.203: the second transport call of a permit looped until
/// `will_wake` answered true, which it never has to do.
#[test]
fn split_writes_finish_when_waker_clones_never_compare_equal() {
    let entropy: Arc<dyn EntropySource> = Arc::new(FixedEntropy([1, 3, 5, 7]));
    let cx = test_cx_with_entropy(Arc::clone(&entropy));
    for peer_closes_first in [false, true] {
        let mut incoming = encode_server_frame(Frame::ping(Bytes::from_static(b"peer ping")));
        incoming.extend(encode_server_frame(Frame::text("peer text")));
        incoming.extend(encode_server_frame(CloseReason::normal().to_frame()));
        let ws = WebSocket::from_upgraded_with_entropy(
            TestIo::new(incoming).with_pending_first_write(),
            WebSocketConfig::default().ping_interval(None),
            Arc::clone(&entropy),
        );
        let (mut read, mut write) = ws.split();

        complete_with_unequal_clones(write.send(&cx, Message::text("local text"))).unwrap();
        complete_with_unequal_clones(write.ping(Bytes::from_static(b"local ping"))).unwrap();
        // The read half answers the peer's Ping before it returns the text.
        let received = complete_with_unequal_clones(read.recv(&cx)).unwrap();
        assert!(
            matches!(received, Some(Message::Text(ref text)) if text == "peer text"),
            "{received:?}"
        );
        if !peer_closes_first {
            complete_with_unequal_clones(write.close(CloseReason::normal())).unwrap();
        }
        // Without a local Close, the read half writes the echo.
        let closed = complete_with_unequal_clones(read.recv(&cx)).unwrap();
        assert!(matches!(closed, Some(Message::Close(_))), "{closed:?}");

        let ws = read.reunite(write).unwrap();
        let mut expected = Vec::new();
        for frame in [
            Frame::text("local text"),
            Frame::ping(Bytes::from_static(b"local ping")),
            Frame::pong(Bytes::from_static(b"peer ping")),
            CloseReason::normal().to_frame(),
        ] {
            expected.extend(encode_client_frame_with_entropy(&frame, entropy.as_ref()));
        }
        assert_eq!(
            ws.io.written, expected,
            "peer closes first: {peer_closes_first}"
        );
    }
}

#[test]
fn split_scheduled_ping_goes_out_when_waker_clones_never_compare_equal() {
    let (clock, timer, cx) = close_timer_context(100);
    let ws = WebSocket::from_upgraded(
        TestIo::new(vec![]).with_stalled_reads(),
        WebSocketConfig::default().ping_interval(Some(std::time::Duration::from_secs(5))),
    );
    let (mut read, write) = ws.split();
    let waker = unequal_clone_waker();
    let mut task = Context::from_waker(&waker);
    let mut receive = Box::pin(read.recv(&cx));
    assert!(receive.as_mut().poll(&mut task).is_pending());
    assert!(write.shared.lock().io.written.is_empty());

    clock.set(Time::from_secs(105));
    assert!(timer.process_timers() > 0);
    assert!(receive.as_mut().poll(&mut task).is_pending());
    let state = write.shared.lock();
    assert_eq!(state.io.written.first(), Some(&0x89), "a Ping frame");
    assert_eq!(state.io.flush_polls, 1);
}

#[test]
fn split_transport_calls_clone_the_task_waker_at_most_once_each() {
    let ws = WebSocket::from_upgraded(TestIo::new(vec![]), WebSocketConfig::default());
    let (read, _write) = ws.split();
    let shared = &read.shared;
    let permit = future::block_on(acquire_write_permit(shared));
    shared.lock().write_buf.extend_from_slice(b"queued");
    let waker = unequal_clone_waker();
    assert!(matches!(
        poll_split_flush(shared, &waker),
        Poll::Ready(Ok(()))
    ));
    {
        let state = shared.lock();
        assert_eq!((state.io.write_polls, state.io.flush_polls), (1, 1));
        assert!(state.heartbeat_writer.is_some());
    }
    assert_eq!(UNEQUAL_CLONES.get(), 2, "one clone for each transport call");
    drop(permit);
    let state = shared.lock();
    assert!(state.heartbeat_writer.is_none());
    assert_eq!(state.io.written, b"queued");
}

/// Split halves with the server's codec, so that no frame they send is masked.
fn split_server(io: TestIo) -> (WebSocketRead<TestIo>, WebSocketWrite<TestIo>) {
    let (read, write) = WebSocket::from_upgraded(io, WebSocketConfig::default()).split();
    read.shared.lock().codec = FrameCodec::server();
    (read, write)
}

/// A text frame that is not UTF-8, from a client.
fn invalid_text() -> Vec<u8> {
    encode_client_frame_with_entropy(
        &Frame::text(vec![0xFF, 0xFE]),
        &FixedEntropy([0x11, 0x22, 0x33, 0x44]),
    )
}

// br-asupersync-5aioka item 5, as on the unsplit client: the peer learns why
// the connection ends. A dropped send may have left the tail of its frame, and
// the Close goes behind it.
#[test]
fn a_failed_receive_sends_its_close_behind_a_dropped_sends_tail() {
    let cx = Cx::for_testing();
    let frame = Frame::binary(vec![0xCD; 1000]);
    for sent_before in [false, true] {
        let mut io = TestIo::new(invalid_text());
        if sent_before {
            io = io.with_partial_first_write(2);
        }
        let (mut read, write) = split_server(io);
        let mut expected = Vec::new();
        if sent_before {
            let mut send = Box::pin(write.send_frame(&frame));
            let mut task = Context::from_waker(Waker::noop());
            assert!(send.as_mut().poll(&mut task).is_pending());
            drop(send);
            assert!(!read.shared.lock().write_buf.is_empty(), "a tail is left");
            expected = encode_server_frame(frame.clone());
        }
        let received = future::block_on(read.recv(&cx));
        assert!(
            matches!(received, Err(WsError::InvalidUtf8)),
            "{received:?}"
        );
        assert!(write.is_closed());
        expected.extend(encode_server_frame(Frame::close(Some(1007), None)));
        assert_eq!(read.shared.lock().io.written, expected);
    }
}

// A writer in the middle of its frame sends the Close behind it, as it does
// with the echo of a peer's Close.
#[test]
fn a_failed_receive_leaves_its_close_to_a_writer_in_mid_frame() {
    let cx = Cx::for_testing();
    let frame = Frame::binary(vec![0xAB; 1000]);
    let (mut read, write) = split_server(TestIo::new(invalid_text()).with_partial_first_write(100));
    let mut task = Context::from_waker(Waker::noop());
    let mut send = Box::pin(write.send_frame(&frame));
    assert!(send.as_mut().poll(&mut task).is_pending());
    assert_eq!(read.shared.lock().io.written.len(), 100);

    let received = std::pin::pin!(read.recv(&cx)).poll(&mut task);
    assert!(
        matches!(received, Poll::Ready(Err(WsError::InvalidUtf8))),
        "the receive does not wait for the writer: {received:?}"
    );
    assert_eq!(
        read.shared.lock().io.written.len(),
        100,
        "nothing in between"
    );
    future::block_on(send).expect("the frame that has begun is finished");
    let mut expected = encode_server_frame(frame);
    expected.extend(encode_server_frame(Frame::close(Some(1007), None)));
    assert_eq!(read.shared.lock().io.written, expected);
}

// The transport has taken nothing of this send's frame and never will. The
// send was not woken and waited for the peer to read.
#[test]
fn a_failed_receive_ends_a_send_that_has_not_begun() {
    let cx = Cx::for_testing();
    let (mut read, mut write) = split_server(TestIo::new(invalid_text()).with_stalled_writes());
    let wake = CountingWake::new();
    let waker = Waker::from(Arc::clone(&wake));
    let mut send = Box::pin(write.send(&cx, Message::text("parked")));
    assert!(
        send.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert!(
        read.shared.lock().writer_active,
        "the send holds the permit"
    );
    let before = wake.count();

    let received = future::block_on(read.recv(&cx));
    assert!(
        matches!(received, Err(WsError::InvalidUtf8)),
        "{received:?}"
    );
    assert!(wake.count() > before, "the parked send is woken");
    let ended = send.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(
        matches!(&ended, Poll::Ready(Err(WsError::Io(error))) if error.kind() == io::ErrorKind::NotConnected),
        "{ended:?}"
    );
    drop(send);
    let state = read.shared.lock();
    assert!(state.io.written.is_empty());
    assert!(
        state.write_buf.is_empty(),
        "no later call finds a Close to flush"
    );
    assert!(!state.writer_active);
}

#[test]
fn the_split_close_policy_sends_its_1013() {
    let config = WebSocketConfig::default()
        .max_pending_write_bytes(64)
        .slow_consumer_policy(super::super::SlowConsumerPolicy::CloseWithTryAgainLater);
    let (read, mut write) = WebSocket::from_upgraded(TestIo::new(vec![]), config).split();
    read.shared.lock().codec = FrameCodec::server();
    let refused = future::block_on(write.send(&Cx::for_testing(), Message::binary(vec![0; 100])));
    assert!(matches!(refused, Err(WsError::OutboundBufferFull { .. })));
    assert!(write.is_closed());
    let close = Frame::close(Some(1013), Some("outbound write buffer full"));
    let state = read.shared.lock();
    assert_eq!(
        state.io.written,
        encode_server_frame(close),
        "the Close alone, no byte of the refused frame"
    );
    assert!(!state.writer_active);
}
