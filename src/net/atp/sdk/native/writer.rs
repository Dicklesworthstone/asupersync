//! A bounded writable producer for a scope-owned native upload.
//!
//! Writes feed the existing disk-spooling uploader. Flush acknowledges completed
//! local spool writes, not remote delivery or crash durability. Shutdown sends
//! EOF and waits for the actual worker join, peer receipt, and local cleanup.
//! The manifest-first wire still starts only after EOF; this is not a live
//! unknown-length network stream.

#[cfg(unix)]
#[path = "checkpoint_writer.rs"]
mod checkpoint;
#[cfg(unix)]
pub use checkpoint::{NativeCheckpointWriter, NativeCheckpointWriterTerminal};

use super::super::{NativeTransferClient, NativeTransferError};
use super::{
    MAX_UPLOAD_BUFFER, NativeUploadError, NativeUploadOptions, NativeUploadReport, SpoolObserver,
    validate_upload,
};
use crate::cx::{Cx, Scope};
use crate::io::{AsyncRead, AsyncWrite, ReadBuf};
use crate::runtime::{JoinError, TaskHandle};
use crate::types::{CancelReason, Policy};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

/// The retained canonical join and, when returned, the complete upload report.
///
/// Local cleanup failure does not erase a successful peer receipt. A runtime
/// rejection before execution can have a join error without an upload report.
/// If late cancellation rejects a report the worker already returned, this
/// remains the canonical join error; inspect
/// [`NativeUploadWriter::retained_report`] for the independent upload result.
pub type NativeUploadWriterTerminal = Result<NativeUploadReport, JoinError>;

#[derive(Debug, Default)]
struct InputState {
    bytes: VecDeque<u8>,
    accepted: u64,
    spooled: u64,
    high_water: usize,
    eof: bool,
    aborted: bool,
    reader_gone: bool,
    reader_waker: Option<Waker>,
    writer_waker: Option<Waker>,
}

#[derive(Debug)]
struct Input {
    capacity: usize,
    state: Mutex<InputState>,
}

// No user Waker clone/drop runs while the queue is locked. A missing incoming
// owner tells the caller to unlock, clone, and recheck the readiness predicate.
fn register(
    slot: &mut Option<Waker>,
    incoming: &mut Option<Waker>,
    current: &Waker,
) -> Option<Option<Waker>> {
    if slot.as_ref().is_some_and(|old| old.will_wake(current)) {
        Some(None)
    } else {
        incoming.take().map(|new| slot.replace(new))
    }
}

fn notify(waker: Option<Waker>) {
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn closed_input() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "native upload input is closed")
}

impl Input {
    fn new(capacity: usize) -> Arc<Self> {
        assert!(capacity > 0, "native upload input capacity must be nonzero");
        Arc::new(Self {
            capacity,
            state: Mutex::new(InputState::default()),
        })
    }

    fn poll_write(&self, ctx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut incoming = None;
        loop {
            let mut state = self.state.lock();
            if state.aborted || state.eof || state.reader_gone {
                return Poll::Ready(Err(closed_input()));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let count = buf.len().min(self.capacity - state.bytes.len());
            if count != 0 {
                let Some(accepted) = state.accepted.checked_add(count as u64) else {
                    return Poll::Ready(Err(io::Error::other("upload byte counter exhausted")));
                };
                if let Err(error) = state.bytes.try_reserve(count) {
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                state.bytes.extend(buf[..count].iter().copied());
                state.accepted = accepted;
                state.high_water = state.high_water.max(state.bytes.len());
                let wake = state.reader_waker.take();
                let retired = state.writer_waker.take();
                drop(state);
                notify(wake);
                drop(retired);
                return Poll::Ready(Ok(count));
            }
            if let Some(retired) = register(&mut state.writer_waker, &mut incoming, ctx.waker()) {
                drop(state);
                drop(retired);
                return Poll::Pending;
            }
            drop(state);
            incoming = Some(ctx.waker().clone());
        }
    }

    fn poll_flush(&self, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut incoming = None;
        loop {
            let mut state = self.state.lock();
            if state.aborted || state.reader_gone {
                return Poll::Ready(Err(closed_input()));
            }
            if state.spooled == state.accepted {
                let retired = state.writer_waker.take();
                drop(state);
                drop(retired);
                return Poll::Ready(Ok(()));
            }
            if let Some(retired) = register(&mut state.writer_waker, &mut incoming, ctx.waker()) {
                drop(state);
                drop(retired);
                return Poll::Pending;
            }
            drop(state);
            incoming = Some(ctx.waker().clone());
        }
    }

    // Return wake ownership so abort can publish the task's cancellation before
    // invoking any user-controlled wake callback.
    fn stop(&self, abort: bool) -> Option<Waker> {
        let mut state = self.state.lock();
        if abort {
            state.aborted = true;
            state.bytes.clear();
        } else {
            state.eof = true;
        }
        state.reader_waker.take()
    }
}

impl SpoolObserver for Input {
    fn on_spooled(&self, bytes: u64) {
        let wake = {
            let mut state = self.state.lock();
            debug_assert!(bytes >= state.spooled && bytes <= state.accepted);
            state.spooled = bytes;
            state.writer_waker.take()
        };
        notify(wake);
    }
}

struct InputReader(Arc<Input>);

impl AsyncRead for InputReader {
    fn poll_read(
        self: Pin<&mut Self>,
        ctx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut incoming = None;
        loop {
            let mut state = self.0.state.lock();
            if state.aborted {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "native upload producer aborted",
                )));
            }
            let count = buf.remaining().min(state.bytes.len());
            if count != 0 {
                let (first, second) = state.bytes.as_slices();
                let first_len = count.min(first.len());
                buf.put_slice(&first[..first_len]);
                buf.put_slice(&second[..count - first_len]);
                drop(state.bytes.drain(..count));
                let wake = state.writer_waker.take();
                let retired = state.reader_waker.take();
                drop(state);
                notify(wake);
                drop(retired);
                return Poll::Ready(Ok(()));
            }
            if state.eof {
                let retired = state.reader_waker.take();
                drop(state);
                drop(retired);
                return Poll::Ready(Ok(()));
            }
            if let Some(retired) = register(&mut state.reader_waker, &mut incoming, ctx.waker()) {
                drop(state);
                drop(retired);
                return Poll::Pending;
            }
            drop(state);
            incoming = Some(ctx.waker().clone());
        }
    }
}

impl Drop for InputReader {
    fn drop(&mut self) {
        let (wake, retired) = {
            let mut state = self.0.state.lock();
            state.reader_gone = true;
            state.bytes.clear();
            (state.writer_waker.take(), state.reader_waker.take())
        };
        notify(wake);
        drop(retired);
    }
}

/// Writable, bounded input plus the scope-owned upload worker that consumes it.
///
/// Successful writes acknowledge only the accepted prefix. A pending write
/// accepts nothing; dropping that write future cannot lose hidden read-ahead.
/// The queue holds at most `buffer_capacity()` unread bytes, in addition to the
/// uploader's separately bounded spool buffer and native transport buffers.
///
/// `flush` waits for actual completed local spool writes. `shutdown`/`finish`
/// closes input and waits for the canonical worker join, verified peer receipt,
/// and spool cleanup. Repeated finish calls retain the same terminal evidence.
/// Dropping this handle requests cancellation, never successful EOF; its owning
/// region still must drain the worker. No network retry is automatic.
#[derive(Debug)]
#[must_use = "finish or cancel_and_wait the upload; dropping requests cancellation, not delivery"]
pub struct NativeUploadWriter {
    input: Arc<Input>,
    worker: TaskHandle<()>,
    completed: Arc<Mutex<Option<NativeUploadReport>>>,
    terminal: Option<NativeUploadWriterTerminal>,
    late_report: Option<NativeUploadReport>,
}

impl NativeTransferClient {
    /// Open bounded writable input and admit its uploader into `scope`.
    ///
    /// Capacity is reserved before the pipe or runtime request is allocated.
    /// The pipe byte capacity is the stricter native chunk size and 64 KiB.
    /// The worker receives its own child `Cx`, spools the producer's bytes, and
    /// starts the real native transfer only after explicit EOF. The configured
    /// source idle timeout also applies while the producer has nothing to write.
    ///
    /// # Errors
    /// Refuses invalid upload options, missing capabilities/TLS, exhausted
    /// transfer capacity, and immediate runtime admission failure. Deferred
    /// admission or transfer failures remain available through `finish`.
    pub fn open_writer<P: Policy>(
        &self,
        cx: &Cx,
        scope: &Scope<'_, P>,
        remote: SocketAddr,
        options: NativeUploadOptions,
    ) -> Result<NativeUploadWriter, NativeUploadError> {
        validate_upload(cx, &options)?;
        let admission = self.admit_sender()?;
        let input = Input::new(self.shared.config.chunk_size.min(MAX_UPLOAD_BUFFER));
        let reader = InputReader(Arc::clone(&input));
        let observer: Arc<dyn SpoolObserver> = input.clone();
        NativeUploadWriter::spawn_worker(cx, scope, input, move |child| async move {
            Self::upload_admitted(&child, remote, options, reader, admission, Some(observer)).await
        })
        .map_err(Into::into)
    }
}

impl NativeUploadWriter {
    fn spawn_worker<P, F, Fut>(
        cx: &Cx,
        scope: &Scope<'_, P>,
        input: Arc<Input>,
        upload: F,
    ) -> Result<Self, NativeTransferError>
    where
        P: Policy,
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = NativeUploadReport> + Send + 'static,
    {
        let completed = Arc::new(Mutex::new(None));
        let worker_completed = Arc::clone(&completed);
        let worker = cx
            .spawn_in(scope, move |child| {
                let future: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
                    let report = upload(child).await;
                    // Cleanup can finish after an unacknowledged cancellation.
                    // Retain its report outside TaskHandle's value classification:
                    // a cancelled join must not erase an already-known peer commit.
                    *worker_completed.lock() = Some(report);
                });
                future
            })
            .map_err(NativeTransferError::Spawn)?;
        Ok(Self {
            input,
            worker,
            completed,
            terminal: None,
            late_report: None,
        })
    }

    /// Maximum unread producer bytes in the queue (not the full transport RSS).
    #[must_use]
    pub fn buffer_capacity(&self) -> usize {
        self.input.capacity
    }

    /// Current unread producer bytes. This is not a delivery/completion signal.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.input.state.lock().bytes.len()
    }

    /// Peak unread bytes retained in this pipe.
    #[must_use]
    pub fn buffer_high_water(&self) -> usize {
        self.input.state.lock().high_water
    }

    /// Total bytes accepted from successful write calls.
    #[must_use]
    pub fn accepted_bytes(&self) -> u64 {
        self.input.state.lock().accepted
    }

    /// Bytes acknowledged by completed local spool writes, not a peer receipt.
    #[must_use]
    pub fn spooled_bytes(&self) -> u64 {
        self.input.state.lock().spooled
    }

    /// Inspect retained terminal facts, collecting a ready join without blocking.
    /// This never consumes a report or interprets queue emptiness as completion.
    #[must_use]
    pub fn terminal(&mut self) -> Option<&NativeUploadWriterTerminal> {
        if self.terminal.is_none() {
            match self.worker.try_join() {
                Ok(None) => {}
                Ok(Some(())) => self.settle(Ok(())),
                Err(error) => self.settle(Err(error)),
            }
        }
        self.terminal.as_ref()
    }

    /// Inspect the upload report independently of the canonical worker result.
    ///
    /// Collects a ready join without blocking. On a successful join this borrows
    /// the same report exposed by [`Self::terminal`] and [`Self::finish`]. If late
    /// cancellation rejects the returned task value, the join remains cancelled
    /// and this still exposes the actual upload outcome and cleanup diagnostics.
    /// A known peer commit is not undone by that cancellation; inspect both facts
    /// before deciding whether another attempt is appropriate.
    ///
    /// A report is available only after the worker retires and only if the upload
    /// returned one, including completion of its cleanup attempt. Admission failure,
    /// panic or a hard drop before that point can leave no report. This accessor
    /// neither claims crash durability nor reconstructs a lost network receipt.
    /// Repeated calls do not consume or change the retained evidence.
    #[must_use]
    pub fn retained_report(&mut self) -> Option<&NativeUploadReport> {
        let _ = self.terminal();
        match self.terminal.as_ref() {
            Some(Ok(report)) => Some(report),
            Some(Err(_)) => self.late_report.as_ref(),
            None => None,
        }
    }

    /// Stop accepting input and await the complete retained upload result.
    ///
    /// Dropping this wait leaves the writer, EOF, and worker ownership intact.
    /// A later call resumes waiting for the same canonical join.
    pub async fn finish(&mut self) -> &NativeUploadWriterTerminal {
        notify(self.input.stop(false));
        poll_fn(|ctx| self.poll_terminal(ctx)).await;
        self.terminal.as_ref().expect("joined native upload")
    }

    /// Request cancellation and await the worker, including its spool cleanup.
    ///
    /// Cancellation is cooperative. This wait does not abandon an in-flight OS
    /// write and cannot bound an OS operation or user poll that never returns.
    /// A transfer already underway may have published remotely; inspect the
    /// [`Self::retained_report`] outcome even after a join error, and reconcile
    /// before retrying.
    pub async fn cancel_and_wait(&mut self, reason: CancelReason) -> &NativeUploadWriterTerminal {
        if self.terminal().is_none() {
            // Publish attribution before another worker can observe input abort.
            self.worker.abort_with_reason(reason);
            notify(self.input.stop(true));
        }
        poll_fn(|ctx| self.poll_terminal(ctx)).await;
        self.terminal.as_ref().expect("joined native upload")
    }

    fn settle(&mut self, join: Result<(), JoinError>) {
        let report = self.completed.lock().take();
        self.terminal = Some(match join {
            Ok(()) => Ok(report.expect("native upload worker returned without a report")),
            Err(error) => {
                self.late_report = report;
                Err(error)
            }
        });
        let retired = self.input.state.lock().writer_waker.take();
        drop(retired);
    }

    fn poll_terminal(&mut self, ctx: &mut Context<'_>) -> Poll<()> {
        if self.terminal.is_some() {
            return Poll::Ready(());
        }
        match self.worker.poll_join(ctx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.settle(result);
                Poll::Ready(())
            }
        }
    }

    fn terminal_io_result(&self) -> io::Result<()> {
        match self.terminal.as_ref().expect("terminal join observed") {
            Err(JoinError::Cancelled(reason)) => Err(io::Error::new(
                io::ErrorKind::Interrupted,
                format!("upload worker cancelled: {reason}"),
            )),
            Err(error) => Err(io::Error::other(format!("upload worker failed: {error}"))),
            Ok(report) => {
                if let Err(error) = &report.outcome {
                    let kind = match error {
                        NativeUploadError::Cancelled { .. } => io::ErrorKind::Interrupted,
                        NativeUploadError::SourceTimeout => io::ErrorKind::TimedOut,
                        NativeUploadError::TooLarge { .. } => io::ErrorKind::InvalidInput,
                        NativeUploadError::Io(error) => error.kind(),
                        _ => io::ErrorKind::Other,
                    };
                    return Err(io::Error::new(kind, error.to_string()));
                }
                if let Some(cleanup) = &report.cleanup_error {
                    return Err(io::Error::new(
                        cleanup.error.kind(),
                        format!(
                            "peer receipt retained, but local upload cleanup failed: {}",
                            cleanup.error,
                        ),
                    ));
                }
                Ok(())
            }
        }
    }
}

impl AsyncWrite for NativeUploadWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        ctx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Also register for deferred admission/worker failure, not only queue
        // space: the consumer may fail before ever polling its input reader.
        if self.poll_terminal(ctx).is_ready() {
            return Poll::Ready(self.terminal_io_result().and_then(|()| Err(closed_input())));
        }
        self.input.poll_write(ctx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.poll_terminal(ctx).is_ready() {
            return Poll::Ready(self.terminal_io_result());
        }
        self.input.poll_flush(ctx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
        notify(self.input.stop(false));
        match self.poll_terminal(ctx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => Poll::Ready(self.terminal_io_result()),
        }
    }
}

impl Drop for NativeUploadWriter {
    fn drop(&mut self) {
        if self.terminal.is_none() && !self.worker.is_finished() {
            self.worker
                .abort_with_reason(CancelReason::user("native upload writer dropped"));
        }
        notify(self.input.stop(true));
        let retired = self.input.state.lock().writer_waker.take();
        drop(retired);
    }
}

#[cfg(test)]
#[path = "writer_inline_tests.rs"]
mod tests;
