//! Then (async map) combinator.

use super::Stream;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Stream for the [`then`](super::StreamExt::then) method.
#[derive(Debug)]
#[must_use = "streams do nothing unless polled"]
pub struct Then<S, Fut, F> {
    stream: S,
    f: F,
    pending: Option<Fut>,
    done: bool,
}

// Only the pinned `stream` and `pending` count: no other field is ever pinned.
impl<S: Unpin, Fut: Unpin, F> Unpin for Then<S, Fut, F> {}

struct ThenProj<'a, S, Fut, F> {
    stream: Pin<&'a mut S>,
    f: &'a mut F,
    pending: Pin<&'a mut Option<Fut>>,
    done: &'a mut bool,
}

impl<S, Fut, F> Then<S, Fut, F> {
    #[allow(unsafe_code)]
    fn project(self: Pin<&mut Self>) -> ThenProj<'_, S, Fut, F> {
        // SAFETY: `stream` and `pending` are structurally pinned; `f` and `done` are not pinned.
        let this = unsafe { self.get_unchecked_mut() };
        ThenProj {
            stream: unsafe { Pin::new_unchecked(&mut this.stream) },
            f: &mut this.f,
            pending: unsafe { Pin::new_unchecked(&mut this.pending) },
            done: &mut this.done,
        }
    }

    #[inline]
    pub(crate) fn new(stream: S, f: F) -> Self {
        Self {
            stream,
            f,
            pending: None,
            done: false,
        }
    }

    /// Returns a reference to the underlying stream.
    #[inline]
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Returns a mutable reference to the underlying stream.
    #[inline]
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Consumes the combinator, returning the underlying stream.
    #[inline]
    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl<S, Fut, F> Stream for Then<S, Fut, F>
where
    S: Stream,
    F: FnMut(S::Item) -> Fut,
    Fut: Future,
{
    type Item = Fut::Output;

    #[inline]
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        if *this.done {
            return Poll::Ready(None);
        }

        loop {
            if let Some(fut) = this.pending.as_mut().as_pin_mut() {
                match fut.poll(cx) {
                    Poll::Ready(item) => {
                        this.pending.set(None);
                        return Poll::Ready(Some(item));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }

            match this.stream.as_mut().poll_next(cx) {
                Poll::Ready(Some(item)) => {
                    let fut = (this.f)(item);
                    this.pending.set(Some(fut));
                }
                Poll::Ready(None) => {
                    *this.done = true;
                    return Poll::Ready(None);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        if self.done {
            return (0, Some(0));
        }
        let (lower, upper) = self.stream.size_hint();
        let pending_len = usize::from(self.pending.is_some());
        (
            lower.saturating_add(pending_len),
            upper.and_then(|u| u.checked_add(pending_len)),
        )
    }
}

#[cfg(test)]
#[path = "then_inline_tests.rs"]
mod tests;
