//! Stop a stream when an independently polled future completes.

use super::Stream;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// A stream that ends when its stop future resolves or its source ends.
///
/// Created by [`StreamExt::take_until`](super::StreamExt::take_until).
/// Each poll checks the stop future first. A ready stop signal leaves the
/// next source item untouched, even when both are ready. If the signal is
/// pending, the source gets one poll. An item obtained in that poll is
/// delivered even if the source triggered the signal while producing it.
///
/// Both sides receive the polling task's current waker, so a stop signal
/// can complete an idle subscription. Once either side ends, the adapter
/// drops the stop future and subsequent polls return `None`. The source
/// remains available through [`into_inner`](Self::into_inner).
///
/// The adapter starts no tasks and allocates no memory. For an
/// address-sensitive source or future, pass a handle created with
/// [`std::pin::pin!`] or [`Box::pin`]. Dropping a borrowed handle returns
/// control of the underlying value to its owner.
#[derive(Debug)]
#[must_use = "streams do nothing unless polled"]
pub struct TakeUntil<S, F> {
    source: S,
    stop: Option<F>,
}

impl<S, F> TakeUntil<S, F> {
    pub(crate) fn new(source: S, stop: F) -> Self {
        Self {
            source,
            stop: Some(stop),
        }
    }

    /// Returns the source with any items it still holds.
    pub fn into_inner(self) -> S {
        self.source
    }

    /// Whether the stop signal or source EOF has been observed.
    pub const fn is_terminated(&self) -> bool {
        self.stop.is_none()
    }
}

impl<S: Stream + Unpin, F: Future + Unpin> Stream for TakeUntil<S, F> {
    type Item = S::Item;

    fn poll_next(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let Some(stop) = this.stop.as_mut() else {
            return Poll::Ready(None);
        };
        if Pin::new(stop).poll(task).is_ready() {
            this.stop = None;
            return Poll::Ready(None);
        }
        let item = Pin::new(&mut this.source).poll_next(task);
        if matches!(item, Poll::Ready(None)) {
            this.stop = None;
        }
        item
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        if self.is_terminated() {
            (0, Some(0))
        } else {
            (0, self.source.size_hint().1)
        }
    }
}

#[cfg(test)]
#[path = "take_until_tests.rs"]
mod tests;
