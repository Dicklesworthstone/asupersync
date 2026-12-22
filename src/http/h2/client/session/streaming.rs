//! Incremental response delivery without transferring the session transport.

use super::super::streaming::{SourceOwner, request_trailers};
use super::{
    Arc, Bytes, Context, DATA_CHUNK, Header, Http2ClientError, Mutex, OwnedSemaphorePermit, Pin,
    Poll, ResponseState, UploadStep, VecDeque, Waker, fmt, invalid, io,
};
use crate::bytes::{Buf, BytesCursor};
use crate::http::body::{Body, Frame as BodyFrame, HeaderMap, HeaderName, HeaderValue, SizeHint};

/// Type erasure keeps the shared session independent of each producer's type.
/// The implementation owns a pinned producer and one unpinned DATA buffer.
pub(super) trait UploadSource: Send {
    fn poll_upload(
        &mut self, task: &mut Context<'_>, capacity: usize,
    ) -> Poll<Result<UploadStep, Http2ClientError>>;
    fn is_done(&self) -> bool;
}

pub(super) struct SessionUpload<B: Body> {
    source: SourceOwner<B>,
    data: Option<(Box<B::Data>, usize)>,
    produced: u64,
    expected: Option<u64>,
    limit: usize,
    header_bytes: usize,
    trailers: Option<Vec<Header>>,
    saw_trailers: bool,
    eof: bool,
}

impl<B: Body> SessionUpload<B> {
    pub(super) fn new(
        source: SourceOwner<B>, expected: Option<u64>, limit: usize, header_bytes: usize,
    ) -> Self {
        Self {
            source, data: None, produced: 0, expected, limit, header_bytes,
            trailers: None, saw_trailers: false, eof: false,
        }
    }
}

impl<B> UploadSource for SessionUpload<B>
where
    B: Body + Send,
    B::Data: Send,
    B::Error: fmt::Display,
{
    fn poll_upload(
        &mut self, task: &mut Context<'_>, capacity: usize,
    ) -> Poll<Result<UploadStep, Http2ClientError>> {
        let _owner = self.source.owner.clone().set_current_restricted();
        if self.eof { return Poll::Ready(Ok(UploadStep::Finished)); }
        if let Some((data, remaining)) = self.data.as_mut() {
            if capacity == 0 { return Poll::Pending; }
            if data.remaining() != *remaining || data.chunk().is_empty() {
                return Poll::Ready(Err(invalid(
                    "request body buffer violated its remaining/chunk contract",
                )));
            }
            let length = capacity.min(*remaining).min(data.chunk().len());
            let bytes = data.copy_to_bytes(length);
            *remaining -= length;
            if bytes.len() != length || data.remaining() != *remaining {
                return Poll::Ready(Err(invalid(
                    "request body buffer did not advance by the emitted length",
                )));
            }
            if *remaining == 0 { self.data = None; }
            return Poll::Ready(Ok(UploadStep::Data(bytes, false)));
        }
        match self.source.poll_frame(task) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Err(error))) => Poll::Ready(Err(Http2ClientError::Io(
                io::Error::other(format!("HTTP/2 request body failed: {error}")),
            ))),
            Poll::Ready(Some(Ok(BodyFrame::Data(data)))) => {
                // Store before calling buffer methods: even a malformed or
                // panicking buffer is destroyed under its request owner.
                self.data = Some((Box::new(data), 0));
                if self.saw_trailers {
                    return Poll::Ready(Err(invalid("request DATA follows trailers")));
                }
                let (data, remaining) = self.data.as_mut().expect("stored above");
                let length = data.remaining() as u64;
                if length > (self.limit as u64).saturating_sub(self.produced) {
                    return Poll::Ready(Err(Http2ClientError::BodyTooLarge {
                        request: true, limit: self.limit,
                    }));
                }
                if self.expected.is_some_and(|expected| length > expected.saturating_sub(self.produced)) {
                    return Poll::Ready(Err(invalid("request body exceeds content-length")));
                }
                self.produced += length;
                *remaining = length as usize;
                if length == 0 { self.data = None; }
                Poll::Ready(Ok(UploadStep::Progress))
            }
            Poll::Ready(Some(Ok(BodyFrame::Trailers(trailers)))) => {
                if self.saw_trailers {
                    return Poll::Ready(Err(invalid("multiple request trailer frames")));
                }
                self.trailers = Some(request_trailers(trailers, self.header_bytes)?);
                self.saw_trailers = true;
                Poll::Ready(Ok(UploadStep::Progress))
            }
            Poll::Ready(None) => {
                if self.expected.is_some_and(|expected| expected != self.produced) {
                    return Poll::Ready(Err(invalid("request body ends before content-length")));
                }
                self.eof = true;
                Poll::Ready(Ok(self.trailers.take().map_or_else(
                    || UploadStep::Data(Bytes::new(), true), UploadStep::Trailers,
                )))
            }
        }
    }

    fn is_done(&self) -> bool { self.eof }
}

impl<B: Body> Drop for SessionUpload<B> {
    fn drop(&mut self) {
        let _owner = self.source.owner.clone().set_current_restricted();
        drop(self.data.take());
        // SourceOwner scopes producer destruction separately, including when
        // an outstanding user buffer panics during its own destruction.
    }
}

/// Final response headers and an independently consumed session response body.
///
/// The paired session driver must keep running. The original request deadline
/// and cancellation remain active until the peer completes this stream.
#[must_use = "consume or drop the response body to release its admission credit"]
#[non_exhaustive]
pub struct Http2SessionStreamingResponse {
    /// Final response status, after informational responses.
    pub status: u16,
    /// Final response fields, excluding the status pseudo-header.
    pub headers: Vec<Header>,
    /// Incremental DATA and trailers from this stream only.
    pub body: Http2SessionBody,
}

impl fmt::Debug for Http2SessionStreamingResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http2SessionStreamingResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("body", &self.body)
            .finish()
    }
}

impl Http2SessionStreamingResponse {
    /// Whether the final response HEADERS carried END_STREAM.
    ///
    /// This records the wire boundary at publication; later DATA or trailers
    /// cannot change it. Protocol adapters use it to distinguish a genuine
    /// headers-only result from status fields sent before the body ends.
    #[must_use]
    pub fn headers_end_stream(&self) -> bool {
        self.body.headers_end_stream
    }

    /// Return the first final response field with this case-insensitive name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_str())
    }
}

#[derive(Default)]
struct State {
    // Coalescing prevents a peer's one-byte DATA frames from allocating one
    // queue node per byte of advertised receive credit.
    chunks: VecDeque<Vec<u8>>,
    buffered: usize,
    released: u32,
    terminal: Option<Result<Vec<Header>, Http2ClientError>>,
    dropped: bool,
    driver: Option<Waker>,
    consumer: Option<Waker>,
}

pub(super) struct StreamingState {
    state: Mutex<State>,
    // The driver AND the body retain this permit. Dropping the body cannot
    // free admission while its stream still occupies the driver's memory.
    _credit: OwnedSemaphorePermit,
}

impl StreamingState {
    pub(super) fn new(credit: OwnedSemaphorePermit) -> Self {
        Self { state: Mutex::new(State::default()), _credit: credit }
    }

    pub(super) fn register_driver(&self, task: &Context<'_>) -> bool {
        let replacement = task.waker().clone();
        let (old, dropped) = {
            let mut state = self.state.lock();
            (state.driver.replace(replacement), state.dropped)
        };
        // Waker clone/drop/wake callbacks never run under the body mutex.
        drop(old);
        dropped
    }

    pub(super) fn take_released(&self) -> u32 {
        std::mem::take(&mut self.state.lock().released)
    }

    pub(super) fn push(&self, mut data: &[u8]) {
        if data.is_empty() { return; }
        let wake = {
            let mut state = self.state.lock();
            if state.dropped || state.terminal.is_some() { return; }
            state.buffered += data.len();
            while !data.is_empty() {
                if state.chunks.back().is_none_or(|chunk| chunk.len() == DATA_CHUNK) {
                    state.chunks.push_back(Vec::with_capacity(DATA_CHUNK));
                }
                let chunk = state.chunks.back_mut().expect("body chunk allocated");
                let length = data.len().min(DATA_CHUNK - chunk.len());
                chunk.extend_from_slice(&data[..length]);
                data = &data[length..];
            }
            state.consumer.take()
        };
        if let Some(wake) = wake { wake.wake(); }
    }

    pub(super) fn finish(&self, result: Result<Vec<Header>, Http2ClientError>) {
        let wake = {
            let mut state = self.state.lock();
            if state.terminal.is_some() || state.dropped { return; }
            if result.is_err() {
                // A known terminal failure must not hide behind unread DATA.
                state.chunks.clear();
                state.buffered = 0;
            }
            state.terminal = Some(result);
            state.consumer.take()
        };
        if let Some(wake) = wake { wake.wake(); }
    }
}

/// Incremental body of one request on a shared HTTP/2 session.
///
/// DATA receive credit is returned only when the caller polls for the next
/// frame. The driver continues processing other streams and connection-level
/// control frames while this consumer is parked. Retained DATA is bounded by
/// the session's advertised per-stream receive window (at most 16 MiB), plus
/// one partial 16 KiB allocation; the client's total response limit also applies.
/// Fragments are coalesced, so frame boundaries are not preserved. Bytes the
/// caller retains after requesting another frame are outside this bound.
///
/// Dropping an unfinished body wakes the driver to reset only its stream.
/// It never closes the shared transport or spawns a drain task. Admission is
/// retained until both the driver retires the stream and the body is consumed
/// or dropped. A fully received body remains readable after session shutdown.
#[must_use = "consume or drop the body to release its admission credit"]
pub struct Http2SessionBody {
    headers_end_stream: bool,
    shared: Option<Arc<StreamingState>>,
    credit_due: u32,
    remaining: Option<u64>,
    limit: usize,
    delivered: usize,
}

impl fmt::Debug for Http2SessionBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http2SessionBody")
            .field("delivered", &self.delivered)
            .field("done", &self.shared.is_none())
            .finish_non_exhaustive()
    }
}

impl Http2SessionBody {
    pub(super) fn new(
        shared: Arc<StreamingState>,
        response: &ResponseState,
        headers_end_stream: bool,
    ) -> Self {
        Self {
            headers_end_stream,
            shared: Some(shared), credit_due: 0,
            remaining: if response.bodyless() { Some(0) } else { response.content_length },
            limit: response.limit, delivered: 0,
        }
    }
}

impl Body for Http2SessionBody {
    type Data = BytesCursor;
    type Error = Http2ClientError;

    fn poll_frame(
        self: Pin<&mut Self>, task: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let Some(shared) = this.shared.as_ref().cloned() else {
            return Poll::Ready(None);
        };
        let mut replacement = Some(task.waker().clone());
        let (chunk, terminal, wake, old) = {
            let mut state = shared.state.lock();
            let wake = if this.credit_due != 0 {
                // At most one receive window can be outstanding, well below
                // u32::MAX; the driver drains this count before returning credit.
                state.released += std::mem::take(&mut this.credit_due);
                state.driver.take()
            } else { None };
            let chunk = state.chunks.pop_front();
            if let Some(chunk) = &chunk { state.buffered -= chunk.len(); }
            let terminal = if chunk.is_none() { state.terminal.take() } else { None };
            let old = if chunk.is_none() && terminal.is_none() {
                std::mem::replace(&mut state.consumer, replacement.take())
            } else {
                state.consumer.take()
            };
            (chunk, terminal, wake, old)
        };
        drop(old);
        drop(replacement);
        if let Some(wake) = wake { wake.wake(); }
        if let Some(chunk) = chunk {
            this.credit_due = u32::try_from(chunk.len()).expect("bounded body chunk");
            this.delivered += chunk.len();
            this.remaining = this.remaining.map(|remaining| remaining.saturating_sub(chunk.len() as u64));
            return Poll::Ready(Some(Ok(BodyFrame::Data(BytesCursor::new(Bytes::from(chunk))))));
        }
        match terminal {
            Some(Ok(headers)) => {
                this.shared = None;
                if headers.is_empty() { return Poll::Ready(None); }
                let mut trailers = HeaderMap::new();
                for header in headers {
                    trailers.append(HeaderName::from_string(&header.name), HeaderValue::from_string(header.value));
                }
                Poll::Ready(Some(Ok(BodyFrame::Trailers(trailers))))
            }
            Some(Err(error)) => {
                this.shared = None;
                Poll::Ready(Some(Err(error)))
            }
            None => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool { self.shared.is_none() }

    fn size_hint(&self) -> SizeHint {
        if self.shared.is_none() { return SizeHint::with_exact(0); }
        if let Some(remaining) = self.remaining { return SizeHint::with_exact(remaining); }
        let mut hint = SizeHint::new();
        hint.set_upper(self.limit.saturating_sub(self.delivered) as u64);
        hint
    }
}

impl Drop for Http2SessionBody {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.take() {
            let (driver, consumer) = {
                let mut state = shared.state.lock();
                state.dropped = true;
                state.chunks.clear();
                state.buffered = 0;
                (state.driver.take(), state.consumer.take())
            };
            drop(consumer);
            if let Some(driver) = driver { driver.wake(); }
        }
    }
}
