use super::*;
use crate::stream::{StreamExt, iter};
use std::cell::{Cell, RefCell};
use std::future::{pending, poll_fn, ready};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Wake, Waker};

fn poll<S: Stream + Unpin>(stream: &mut S, waker: &Waker) -> Poll<Option<S::Item>> {
    Pin::new(stream).poll_next(&mut Context::from_waker(waker))
}

#[test]
fn ready_stop_preserves_ready_source_and_fuses() {
    let mut stream = iter([10, 20]).take_until(ready(()));
    assert_eq!(stream.size_hint(), (0, Some(2)));
    assert_eq!(poll(&mut stream, Waker::noop()), Poll::Ready(None));
    assert!(stream.is_terminated());
    assert_eq!(poll(&mut stream, Waker::noop()), Poll::Ready(None));
    assert_eq!(stream.size_hint(), (0, Some(0)));
    assert_eq!(
        poll(&mut stream.into_inner(), Waker::noop()),
        Poll::Ready(Some(10))
    );
}

#[test]
fn source_eof_drops_stop_registration_while_adapter_is_retained() {
    let owner = Rc::new(());
    let held = Rc::clone(&owner);
    let stop = async move {
        pending::<()>().await;
        drop(held);
    };
    let mut stream = iter([1]).take_until(Box::pin(stop));
    assert_eq!(poll(&mut stream, Waker::noop()), Poll::Ready(Some(1)));
    assert_eq!(Rc::strong_count(&owner), 2);
    assert_eq!(poll(&mut stream, Waker::noop()), Poll::Ready(None));
    assert!(stream.is_terminated());
    assert_eq!(Rc::strong_count(&owner), 1);
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct Idle;

impl Stream for Idle {
    type Item = ();
    fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<()>> {
        Poll::Pending
    }
}

#[test]
fn independent_stop_wakes_idle_stream_after_poller_changes() {
    let registered = RefCell::new(None);
    let stopped = Cell::new(false);
    let stop = poll_fn(|cx| {
        if stopped.get() {
            Poll::Ready(())
        } else {
            *registered.borrow_mut() = Some(cx.waker().clone());
            Poll::Pending
        }
    });
    let mut stream = Idle.take_until(stop);
    let first = Arc::new(WakeCount::default());
    let second = Arc::new(WakeCount::default());
    assert!(poll(&mut stream, &Waker::from(Arc::clone(&first))).is_pending());
    assert!(poll(&mut stream, &Waker::from(Arc::clone(&second))).is_pending());
    stopped.set(true);
    registered.borrow_mut().take().unwrap().wake();
    assert_eq!(first.0.load(Ordering::SeqCst), 0);
    assert_eq!(second.0.load(Ordering::SeqCst), 1);
    assert_eq!(poll(&mut stream, Waker::noop()), Poll::Ready(None));
}

#[test]
fn item_that_triggers_stop_is_delivered_once() {
    let stopped = Cell::new(false);
    let stop = poll_fn(|_| {
        if stopped.get() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    let mut stream = iter([1, 2]).inspect(|_| stopped.set(true)).take_until(stop);
    assert_eq!(poll(&mut stream, Waker::noop()), Poll::Ready(Some(1)));
    assert_eq!(poll(&mut stream, Waker::noop()), Poll::Ready(None));
    assert_eq!(
        poll(&mut stream.into_inner(), Waker::noop()),
        Poll::Ready(Some(2))
    );
}

#[test]
fn stack_pinned_source_and_async_signal_need_no_box() {
    struct PinnedSource {
        next: Cell<Option<u8>>,
        _pin: std::marker::PhantomPinned,
    }
    impl Stream for PinnedSource {
        type Item = u8;
        fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<u8>> {
            Poll::Ready(self.next.take())
        }
    }

    let source = std::pin::pin!(PinnedSource {
        next: Cell::new(Some(9)),
        _pin: std::marker::PhantomPinned,
    });
    let stop = std::pin::pin!(async { pending::<()>().await });
    let mut stream = source.take_until(stop);
    assert_eq!(poll(&mut stream, Waker::noop()), Poll::Ready(Some(9)));
    assert_eq!(poll(&mut stream, Waker::noop()), Poll::Ready(None));
}
