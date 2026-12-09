//! Bounded pipe capture composed with the region-owned process close barrier.

use super::{
    CallerCancellation, OwnedChild, OwnedProcessConfig, OwnedProcessError, OwnedProcessReport,
};
use crate::cx::Cx;
use crate::io::AsyncWrite;
use crate::process::bounded_output::{ReadProgress, read_bounded};
use crate::process::{
    CapturedOutputStream, ChildStderr, ChildStdout, Command, OutputCaptureLimits, Stdio,
};
use crate::time::{Sleep, TimerDriverHandle};
use crate::types::CancelReason;
use std::future::{Future, poll_fn};
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

/// Bounded captured bytes and the direct child's completed ownership barrier.
///
/// A successful capture reads every still-owned output pipe through EOF. In
/// an [`OwnedOutputError`], these bytes are bounded prefixes: cleanup keeps
/// reading while the direct child terminates, then closes remaining pipes
/// when reap and region close complete. An inherited pipe in a surviving
/// descendant therefore cannot hold an error result open indefinitely.
#[derive(Debug)]
pub struct OwnedOutput {
    /// Actual reaped status, controller outcome, and region completion.
    pub process: OwnedProcessReport,
    /// Standard output bytes, within the configured limit.
    pub stdout: Vec<u8>,
    /// Standard error bytes, within the independently configured limit.
    pub stderr: Vec<u8>,
}

/// Failure of region-owned bounded capture.
///
/// Capture failures contain an actual reap/region-close report. An admission
/// or cleanup failure instead returns [`Self::Process`], without inventing
/// that evidence. The first capture failure is preserved during cleanup.
#[derive(Debug)]
#[non_exhaustive]
pub enum OwnedOutputError {
    /// Process admission, signaling, reaping, or region observation failed.
    Process(OwnedProcessError),
    /// The first excess byte triggered termination; prefixes remain bounded.
    LimitExceeded {
        /// First output stream observed beyond its limit.
        stream: CapturedOutputStream,
        /// Independent limits used for this capture.
        limits: OutputCaptureLimits,
        /// Prefixes and confirmed process completion after cleanup.
        output: Box<OwnedOutput>,
    },
    /// Caller cancellation was acknowledged and the process was drained.
    Cancelled {
        /// Exact observed caller cancellation reason.
        reason: CancelReason,
        /// Prefixes and confirmed process completion after cleanup.
        output: Box<OwnedOutput>,
    },
    /// A pipe read, write, or bounded-buffer allocation failed.
    Io {
        /// Original I/O error; cleanup does not replace it on success.
        error: io::Error,
        /// Prefixes and confirmed process completion after cleanup.
        output: Box<OwnedOutput>,
    },
}

impl OwnedOutputError {
    /// Confirmed completion and prefixes, when process cleanup succeeded.
    #[must_use]
    pub fn output(&self) -> Option<&OwnedOutput> {
        match self {
            Self::Process(_) => None,
            Self::LimitExceeded { output, .. }
            | Self::Cancelled { output, .. }
            | Self::Io { output, .. } => Some(output),
        }
    }
}

impl std::fmt::Display for OwnedOutputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Process(error) => std::fmt::Display::fmt(error, f),
            Self::LimitExceeded { stream, limits, .. } => {
                write!(f, "owned process {stream:?} exceeded capture limits {limits:?}")
            }
            Self::Cancelled { reason, .. } => {
                write!(f, "owned process capture cancelled: {reason:?}")
            }
            Self::Io { error, .. } => write!(f, "owned process capture: {error}"),
        }
    }
}

impl std::error::Error for OwnedOutputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Process(error) => Some(error),
            Self::Io { error, .. } => Some(error),
            Self::LimitExceeded { .. } | Self::Cancelled { .. } => None,
        }
    }
}

impl From<OwnedProcessError> for OwnedOutputError {
    fn from(error: OwnedProcessError) -> Self {
        Self::Process(error)
    }
}

/// Completed owned-process streaming and its acknowledged byte counts.
///
/// On success, every captured output pipe reached EOF, every byte was accepted
/// by its sink, and both captured sinks completed `poll_flush`. Flush follows
/// the sink's contract; it does not prove fsync, durable storage, remote
/// delivery, or publication of an object. Borrowed sinks are never shut down.
///
/// On error these counts describe acknowledged prefixes. A sink may start an
/// internal effect before returning `Pending`; cancellation cannot undo that
/// effect, and unacknowledged writes are not counted. Sink effects and their
/// cleanup remain governed by the sink's own ownership/cancellation contract.
#[derive(Debug)]
pub struct OwnedOutputTransfer {
    /// Actual direct-child reap and completed process-region ownership.
    pub process: OwnedProcessReport,
    /// Bytes accepted by the child's stdin pipe, not proven consumed by it.
    pub stdin_bytes: u64,
    /// Bytes whose stdout sink writes returned a successful count.
    pub stdout_bytes: u64,
    /// Bytes whose stderr sink writes returned a successful count.
    pub stderr_bytes: u64,
}

/// Failure of bounded-memory streaming to caller-owned output sinks.
///
/// The first cancellation or I/O failure stops further sink polling. Child
/// output is then discarded in bounded chunks until actual reap and region
/// close finish. A permanently pending sink cannot hold this cleanup open.
#[derive(Debug)]
#[non_exhaustive]
pub enum OwnedOutputTransferError {
    /// Admission or process cleanup failed; no successful reap is invented.
    Process(OwnedProcessError),
    /// Cancellation was acknowledged before publishing the drained result.
    Cancelled {
        /// Exact observed cancellation reason.
        reason: CancelReason,
        /// Acknowledged prefixes and completed process cleanup.
        transfer: Box<OwnedOutputTransfer>,
    },
    /// A pipe operation or sink write/flush failed.
    Io {
        /// Original error, including a rejected sink write count.
        error: io::Error,
        /// Acknowledged prefixes and completed process cleanup.
        transfer: Box<OwnedOutputTransfer>,
    },
}

impl OwnedOutputTransferError {
    /// Returns confirmed process completion and acknowledged byte counts.
    #[must_use]
    pub fn transfer(&self) -> Option<&OwnedOutputTransfer> {
        match self {
            Self::Process(_) => None,
            Self::Cancelled { transfer, .. } | Self::Io { transfer, .. } => Some(transfer),
        }
    }
}

impl std::fmt::Display for OwnedOutputTransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Process(error) => std::fmt::Display::fmt(error, f),
            Self::Cancelled { reason, .. } => {
                write!(f, "owned process output transfer cancelled: {reason:?}")
            }
            Self::Io { error, .. } => write!(f, "owned process output transfer: {error}"),
        }
    }
}

impl std::error::Error for OwnedOutputTransferError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Process(error) => Some(error),
            Self::Io { error, .. } => Some(error),
            Self::Cancelled { .. } => None,
        }
    }
}

impl From<OwnedProcessError> for OwnedOutputTransferError {
    fn from(error: OwnedProcessError) -> Self {
        Self::Process(error)
    }
}

impl Command {
    /// Runs an owned child and streams both outputs into borrowed sinks.
    ///
    /// A command clone uses null stdin and piped stdout/stderr. Each output
    /// has a fixed 4 KiB staging buffer; a pending sink backpressures only its
    /// pipe while the other directions continue. Sink storage is outside that
    /// memory bound. There is no total-output limit or implicit timeout; use
    /// sink quotas and the context's cancellation/deadline as appropriate.
    ///
    /// Success includes EOF, successful sink flushes, actual direct-child
    /// reap, and region close. See [`OwnedOutputTransfer`] for the limits of
    /// flush and acknowledged byte counts. This command remains reusable.
    ///
    /// # Errors
    /// Reports admission/cleanup failure, or the first capture/sink error or
    /// cancellation after draining the owned child. Sinks are not polled
    /// during failure cleanup and are never shut down.
    pub async fn output_owned_to<O, E>(
        &self,
        cx: &Cx,
        stdout: &mut O,
        stderr: &mut E,
        config: OwnedProcessConfig,
    ) -> Result<OwnedOutputTransfer, OwnedOutputTransferError>
    where
        O: AsyncWrite + Unpin + ?Sized,
        E: AsyncWrite + Unpin + ?Sized,
    {
        let mut command = self.clone();
        command.stdin(Stdio::Null).stdout(Stdio::Pipe).stderr(Stdio::Pipe);
        command
            .spawn_owned(cx, config)
            .await?
            .wait_with_output_to(cx, stdout, stderr)
            .await
    }

    /// Pumps borrowed stdin while streaming both outputs into borrowed sinks.
    ///
    /// All three directions make bounded progress in each pass. Input is not
    /// copied, and a full output pipe cannot prevent the other output or stdin
    /// from being serviced. Broken pipe ends input without failing transfer;
    /// the returned stdin count measures acceptance, not child consumption.
    ///
    /// # Errors
    /// Has the flush, cancellation, cleanup, memory-bound, and sink-ownership
    /// semantics of [`Self::output_owned_to`].
    pub async fn communicate_owned_to<O, E>(
        &self,
        cx: &Cx,
        input: &[u8],
        stdout: &mut O,
        stderr: &mut E,
        config: OwnedProcessConfig,
    ) -> Result<OwnedOutputTransfer, OwnedOutputTransferError>
    where
        O: AsyncWrite + Unpin + ?Sized,
        E: AsyncWrite + Unpin + ?Sized,
    {
        let mut command = self.clone();
        command.stdin(Stdio::Pipe).stdout(Stdio::Pipe).stderr(Stdio::Pipe);
        command
            .spawn_owned(cx, config)
            .await?
            .communicate_to(cx, input, stdout, stderr)
            .await
    }

    /// Runs a region-owned child and captures independently bounded outputs.
    ///
    /// A command clone uses null stdin and piped stdout/stderr; this command
    /// remains reusable. No OS process starts before runtime admission. The
    /// operation uses no blocking-pool worker and has no implicit execution
    /// timeout; use the supplied context's cancellation/deadline.
    ///
    /// # Errors
    /// Reports admission/cleanup failure or bounded capture failure after
    /// TERM/grace/KILL, actual direct-child reap, and region closure.
    pub async fn output_owned_bounded(
        &self,
        cx: &Cx,
        config: OwnedProcessConfig,
        limits: OutputCaptureLimits,
    ) -> Result<OwnedOutput, OwnedOutputError> {
        let mut command = self.clone();
        command.stdin(Stdio::Null).stdout(Stdio::Pipe).stderr(Stdio::Pipe);
        command
            .spawn_owned(cx, config)
            .await?
            .wait_with_output_bounded(cx, limits)
            .await
    }

    /// Feeds borrowed input while concurrently capturing both bounded outputs.
    ///
    /// All three pipes advance in bounded chunks, so output produced before
    /// the child reads stdin cannot deadlock a write-all-before-read sequence.
    /// Input is not copied. Broken pipe ends input without failing capture;
    /// success does not prove every supplied byte was consumed by the child.
    ///
    /// # Errors
    /// Has the admission, output-limit, cancellation and cleanup semantics of
    /// [`Self::output_owned_bounded`], including actual reap before a capture
    /// failure is reported.
    pub async fn communicate_owned_bounded(
        &self,
        cx: &Cx,
        input: &[u8],
        config: OwnedProcessConfig,
        limits: OutputCaptureLimits,
    ) -> Result<OwnedOutput, OwnedOutputError> {
        let mut command = self.clone();
        command.stdin(Stdio::Pipe).stdout(Stdio::Pipe).stderr(Stdio::Pipe);
        command
            .spawn_owned(cx, config)
            .await?
            .communicate_bounded(cx, input, limits)
            .await
    }
}

impl OwnedChild {
    /// Consumes this owner and streams its still-owned outputs to sinks.
    ///
    /// Ownership moves into the returned future before its first poll, so
    /// even an unpolled dropped future requests the existing region-owned
    /// TERM/grace/KILL and reap. Dropping the future closes its pipes and
    /// abandons staged bytes; ancestor close still waits for process cleanup.
    ///
    /// Untaken stdin closes on first poll. A taken output handle is outside
    /// this operation: its corresponding sink is neither written nor flushed.
    /// Each captured output uses at most 4 KiB of staging, independently of
    /// output size. A blocked sink does not block progress on the other pipe.
    ///
    /// Success requires output EOF, sink flushes, and real reap/region close.
    /// Cancellation or I/O failure stops sink polling, drops staged bytes,
    /// and drains/discards pipes while completing process cleanup. The
    /// process barrier does not drain effects internal to a borrowed sink;
    /// see [`OwnedOutputTransfer`] before reusing an interrupted sink.
    ///
    /// # Errors
    /// Returns typed cancellation/I/O failure with acknowledged counts after
    /// process cleanup, or a process error without a fabricated reap report.
    pub fn wait_with_output_to<'a, O, E>(
        self,
        cx: &'a Cx,
        stdout: &'a mut O,
        stderr: &'a mut E,
    ) -> impl Future<Output = Result<OwnedOutputTransfer, OwnedOutputTransferError>> + 'a
    where
        O: AsyncWrite + Unpin + ?Sized + 'a,
        E: AsyncWrite + Unpin + ?Sized + 'a,
    {
        transfer(self, cx, &[], stdout, stderr)
    }

    /// Feeds borrowed input while transferring both still-owned outputs.
    ///
    /// Nonempty input requires an owned open stdin pipe. Each pass advances
    /// input and both outputs by at most 4 KiB each. Input closes when fully
    /// accepted, and broken pipe discards the unaccepted suffix. All output,
    /// flush, drop, and cancellation semantics match [`Self::wait_with_output_to`].
    ///
    /// # Errors
    /// Reports missing stdin or pipe/sink failure after actual process cleanup.
    pub fn communicate_to<'a, O, E>(
        self,
        cx: &'a Cx,
        input: &'a [u8],
        stdout: &'a mut O,
        stderr: &'a mut E,
    ) -> impl Future<Output = Result<OwnedOutputTransfer, OwnedOutputTransferError>> + 'a
    where
        O: AsyncWrite + Unpin + ?Sized + 'a,
        E: AsyncWrite + Unpin + ?Sized + 'a,
    {
        transfer(self, cx, input, stdout, stderr)
    }

    /// Consumes this owner and captures its still-owned output pipes.
    ///
    /// Ownership moves into the returned future before its first poll. Even
    /// dropping an unpolled future requests region-owned termination/reap.
    /// Dropping capture abandons its bytes and closes its pipes; it does not
    /// transfer the process to the legacy global reaper. There is no promise
    /// to retain output after the observation itself has been dropped.
    ///
    /// Untaken stdin closes on first poll. Output handles already taken by
    /// the caller are outside this capture's ownership and bounds. A normal
    /// result requires EOF on each captured pipe and actual process reap.
    ///
    /// Cancellation, overflow and I/O errors stop stdin, request the existing
    /// TERM/grace/KILL finalizer, and continue bounded output draining while
    /// waiting for reap and region close. Bytes beyond a full limit are
    /// discarded during cleanup. Error results carry prefixes, not a full
    /// final-output promise; remaining pipes close when the barrier finishes.
    ///
    /// # Errors
    /// Returns [`OwnedOutputError`] after cleanup, or a process error when no
    /// confirmed cleanup result is available.
    pub fn wait_with_output_bounded(
        self,
        cx: &Cx,
        limits: OutputCaptureLimits,
    ) -> impl Future<Output = Result<OwnedOutput, OwnedOutputError>> + '_ {
        capture(self, cx, &[], limits)
    }

    /// Consumes this owner and pumps borrowed input and both bounded outputs.
    ///
    /// Nonempty input requires a still-owned open stdin pipe; otherwise the
    /// child is terminated and reaped before an I/O error is returned. Empty
    /// input closes stdin. Broken pipe discards unconsumed input and keeps
    /// collecting output and status. All other ownership, drop, cancellation,
    /// and prefix semantics match [`Self::wait_with_output_bounded`].
    ///
    /// # Errors
    /// Reports capture failure after actual reap/close, or process cleanup
    /// failure without fabricating a completion report.
    pub fn communicate_bounded<'a>(
        self,
        cx: &'a Cx,
        input: &'a [u8],
        limits: OutputCaptureLimits,
    ) -> impl Future<Output = Result<OwnedOutput, OwnedOutputError>> + 'a {
        capture(self, cx, input, limits)
    }
}

enum CaptureStop {
    Cancelled(CancelReason),
    Overflow(CapturedOutputStream),
    Io(io::Error),
}

impl CaptureStop {
    fn into_error(self, output: OwnedOutput, limits: OutputCaptureLimits) -> OwnedOutputError {
        let output = Box::new(output);
        match self {
            Self::Cancelled(reason) => OwnedOutputError::Cancelled { reason, output },
            Self::Overflow(stream) => OwnedOutputError::LimitExceeded { stream, limits, output },
            Self::Io(error) => OwnedOutputError::Io { error, output },
        }
    }
}

struct CapturePipes {
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    stdout_bytes: Vec<u8>,
    stderr_bytes: Vec<u8>,
    limits: OutputCaptureLimits,
}

impl CapturePipes {
    fn pump(&mut self, draining: bool) -> Result<bool, CaptureStop> {
        let mut progressed = false;
        if let Some(pipe) = self.stdout.as_mut() {
            match read_capture(
                &mut pipe.inner,
                &mut self.stdout_bytes,
                self.limits.stdout_bytes,
                draining,
            ) {
                Ok(ReadProgress::Pending) => {}
                Ok(ReadProgress::Data) => progressed = true,
                Ok(ReadProgress::Eof) => {
                    self.stdout = None;
                    progressed = true;
                }
                Ok(ReadProgress::Overflow) => {
                    return Err(CaptureStop::Overflow(CapturedOutputStream::Stdout));
                }
                Err(error) => {
                    self.stdout = None;
                    if !draining {
                        return Err(CaptureStop::Io(error));
                    }
                    progressed = true;
                }
            }
        }
        if let Some(pipe) = self.stderr.as_mut() {
            match read_capture(
                &mut pipe.inner,
                &mut self.stderr_bytes,
                self.limits.stderr_bytes,
                draining,
            ) {
                Ok(ReadProgress::Pending) => {}
                Ok(ReadProgress::Data) => progressed = true,
                Ok(ReadProgress::Eof) => {
                    self.stderr = None;
                    progressed = true;
                }
                Ok(ReadProgress::Overflow) => {
                    return Err(CaptureStop::Overflow(CapturedOutputStream::Stderr));
                }
                Err(error) => {
                    self.stderr = None;
                    if !draining {
                        return Err(CaptureStop::Io(error));
                    }
                    progressed = true;
                }
            }
        }
        Ok(progressed)
    }

    fn finish(mut self, process: OwnedProcessReport) -> OwnedOutput {
        // In an error path these pipes may still be held open by surviving
        // descendants. Their EOF is not an additional completion barrier.
        drop(self.stdout.take());
        drop(self.stderr.take());
        OwnedOutput {
            process,
            stdout: self.stdout_bytes,
            stderr: self.stderr_bytes,
        }
    }
}

fn read_capture(
    reader: &mut impl Read,
    bytes: &mut Vec<u8>,
    limit: usize,
    draining: bool,
) -> io::Result<ReadProgress> {
    if !draining || bytes.len() < limit {
        return read_bounded(reader, bytes, limit);
    }
    // Once failure is known, discard in full bounded chunks instead of
    // probing a full stream one byte at a time throughout its TERM grace.
    let mut discard = [0_u8; 4096];
    match reader.read(&mut discard) {
        Ok(0) => Ok(ReadProgress::Eof),
        Ok(_) => Ok(ReadProgress::Data),
        Err(error)
            if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) =>
        {
            Ok(ReadProgress::Pending)
        }
        Err(error) => Err(error),
    }
}

type JoinResult = Result<OwnedProcessReport, OwnedProcessError>;

async fn wait_join_or_delay<F>(
    mut joining: Pin<&mut F>,
    timer: &TimerDriverHandle,
    delay: Duration,
) -> Option<JoinResult>
where
    F: Future<Output = JoinResult>,
{
    let mut sleep = std::pin::pin!(Sleep::with_timer_driver(timer.now() + delay, timer.clone()));
    poll_fn(|task| {
        if let Poll::Ready(result) = joining.as_mut().poll(task) {
            return Poll::Ready(Some(result));
        }
        sleep.as_mut().poll_deadline(task).map(|()| None)
    })
    .await
}

#[allow(clippy::too_many_lines)] // Keep pipe ownership, first failure and final reap in one path.
async fn capture(
    mut owner: OwnedChild,
    cx: &Cx,
    mut input: &[u8],
    limits: OutputCaptureLimits,
) -> Result<OwnedOutput, OwnedOutputError> {
    let timer = owner.timer.clone();
    let mut stdin = owner.take_stdin();
    let mut pipes = CapturePipes {
        stdout: owner.take_stdout(),
        stderr: owner.take_stderr(),
        stdout_bytes: Vec::new(),
        stderr_bytes: Vec::new(),
        limits,
    };
    if input.is_empty() {
        stdin = None;
    }
    let mut caller = CallerCancellation::new(cx);
    let mut backoff_ms = 1_u64;
    let stop = loop {
        if let Some(reason) = poll_fn(|task| Poll::Ready(caller.observe(task))).await {
            break Some(CaptureStop::Cancelled(reason));
        }
        if !input.is_empty() && stdin.as_ref().is_none_or(|pipe| pipe.inner.is_none()) {
            break Some(CaptureStop::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "nonempty owned-process input requires an owned open stdin pipe",
            )));
        }
        if stdin.is_none() && pipes.stdout.is_none() && pipes.stderr.is_none() {
            break None;
        }
        let mut progressed = match pipes.pump(false) {
            Ok(progressed) => progressed,
            Err(stop) => break Some(stop),
        };
        if let Some(pipe) = stdin.as_mut() {
            match pipe
                .inner
                .as_mut()
                .expect("nonempty input checked the open pipe")
                .write(&input[..input.len().min(4096)])
            {
                Ok(0) => {
                    break Some(CaptureStop::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "owned process stdin accepted no bytes",
                    )));
                }
                Ok(written) => {
                    input = &input[written..];
                    progressed = true;
                    if input.is_empty() {
                        stdin = None;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                    input = &[];
                    stdin = None;
                    progressed = true;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => break Some(CaptureStop::Io(error)),
            }
        }
        if progressed {
            backoff_ms = 1;
            crate::runtime::yield_now().await;
        } else {
            let deadline = timer.now() + Duration::from_millis(backoff_ms);
            let mut delay = std::pin::pin!(Sleep::with_timer_driver(deadline, timer.clone()));
            let cancelled = poll_fn(|task| {
                if let Some(reason) = caller.observe(task) {
                    return Poll::Ready(Some(reason));
                }
                delay.as_mut().poll_deadline(task).map(|()| None)
            })
            .await;
            if let Some(reason) = cancelled {
                break Some(CaptureStop::Cancelled(reason));
            }
            backoff_ms = (backoff_ms * 2).min(50);
        }
    };
    drop(stdin);

    let Some(stop) = stop else {
        let output = pipes.finish(owner.join(cx).await?);
        return if let Some(reason) = poll_fn(|task| Poll::Ready(caller.observe(task))).await {
            Err(CaptureStop::Cancelled(reason).into_error(output, limits))
        } else {
            Ok(output)
        };
    };
    drop(caller);
    let requested = if let CaptureStop::Cancelled(reason) = &stop {
        owner.forward_caller_cancel(reason.clone())
    } else {
        owner.cancel()
    };
    requested.map_err(OwnedProcessError::Region)?;

    let mut joining = std::pin::pin!(owner.join(cx));
    loop {
        // Preserve the original stop reason. Further pipe failures just
        // retire that pipe; they cannot replace the caller's first failure.
        let progressed = pipes.pump(true).unwrap_or(false);
        if let Poll::Ready(result) =
            poll_fn(|task| Poll::Ready(joining.as_mut().poll(task))).await
        {
            let _ = pipes.pump(true);
            return Err(stop.into_error(pipes.finish(result?), limits));
        }
        if progressed {
            backoff_ms = 1;
            crate::runtime::yield_now().await;
        } else if let Some(result) = wait_join_or_delay(
            joining.as_mut(),
            &timer,
            Duration::from_millis(backoff_ms),
        )
        .await
        {
            // One final bounded read pass before retiring descendant-held
            // pipes. Error prefixes deliberately need not include all bytes.
            let _ = pipes.pump(true);
            return Err(stop.into_error(pipes.finish(result?), limits));
        } else {
            backoff_ms = (backoff_ms * 2).min(50);
        }
    }
}

const TRANSFER_CHUNK_BYTES: usize = 4096;

enum TransferReader {
    Stdout(ChildStdout),
    Stderr(ChildStderr),
}

impl TransferReader {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Stdout(pipe) => pipe.inner.read(bytes),
            Self::Stderr(pipe) => pipe.inner.read(bytes),
        }
    }
}

struct TransferPipe {
    reader: Option<TransferReader>,
    bytes: [u8; TRANSFER_CHUNK_BYTES],
    start: usize,
    end: usize,
    acknowledged: u64,
    flushed: bool,
}

impl TransferPipe {
    fn new(reader: Option<TransferReader>) -> Self {
        Self {
            flushed: reader.is_none(),
            reader,
            bytes: [0; TRANSFER_CHUNK_BYTES],
            start: 0,
            end: 0,
            acknowledged: 0,
        }
    }

    /// A pass performs at most one bounded pipe read and one sink write.
    fn pump<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        task: &mut Context<'_>,
        sink: &mut W,
    ) -> io::Result<bool> {
        if self.flushed {
            return Ok(false);
        }
        let mut progressed = false;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            if let Some(reader) = self.reader.as_mut() {
                match reader.read(&mut self.bytes) {
                    Ok(0) => {
                        self.reader = None;
                        progressed = true;
                    }
                    Ok(read) => {
                        self.end = read;
                        progressed = true;
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        if self.start < self.end {
            let remaining = &self.bytes[self.start..self.end];
            match Pin::new(&mut *sink).poll_write(task, remaining) {
                Poll::Pending => {}
                Poll::Ready(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "owned process output sink accepted no bytes",
                    ));
                }
                Poll::Ready(Ok(written)) if written <= remaining.len() => {
                    add_transfer_bytes(&mut self.acknowledged, written)?;
                    self.start += written;
                    progressed = true;
                }
                Poll::Ready(Ok(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "owned process output sink returned an invalid write count",
                    ));
                }
                Poll::Ready(Err(error)) => return Err(error),
            }
        }
        if self.reader.is_none() && self.start == self.end {
            match Pin::new(sink).poll_flush(task) {
                Poll::Pending => {}
                Poll::Ready(Ok(())) => {
                    self.flushed = true;
                    progressed = true;
                }
                Poll::Ready(Err(error)) => return Err(error),
            }
        }
        Ok(progressed)
    }

    /// Failure cleanup never polls a sink or waits for its pending work.
    fn discard(&mut self) -> bool {
        self.start = 0;
        self.end = 0;
        let Some(reader) = self.reader.as_mut() else {
            return false;
        };
        match reader.read(&mut self.bytes) {
            Ok(0) => {
                self.reader = None;
                true
            }
            Ok(_) => true,
            Err(error)
                if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) =>
            {
                false
            }
            Err(_) => {
                self.reader = None;
                true
            }
        }
    }
}

fn add_transfer_bytes(count: &mut u64, bytes: usize) -> io::Result<()> {
    let bytes = u64::try_from(bytes)
        .map_err(|_| io::Error::other("owned process transfer byte count overflow"))?;
    *count = count
        .checked_add(bytes)
        .ok_or_else(|| io::Error::other("owned process transfer byte count overflow"))?;
    Ok(())
}

struct TransferPipes {
    stdout: TransferPipe,
    stderr: TransferPipe,
    stdin_bytes: u64,
}

impl TransferPipes {
    fn discard(&mut self) -> bool {
        // Evaluate both sides even when the first one made progress.
        let stdout_progressed = self.stdout.discard();
        let stderr_progressed = self.stderr.discard();
        stdout_progressed || stderr_progressed
    }

    fn finish(self, process: OwnedProcessReport) -> OwnedOutputTransfer {
        OwnedOutputTransfer {
            process,
            stdin_bytes: self.stdin_bytes,
            stdout_bytes: self.stdout.acknowledged,
            stderr_bytes: self.stderr.acknowledged,
        }
    }
}

enum TransferStop {
    Cancelled(CancelReason),
    Io(io::Error),
}

impl TransferStop {
    fn into_error(self, transfer: OwnedOutputTransfer) -> OwnedOutputTransferError {
        let transfer = Box::new(transfer);
        match self {
            Self::Cancelled(reason) => OwnedOutputTransferError::Cancelled { reason, transfer },
            Self::Io(error) => OwnedOutputTransferError::Io { error, transfer },
        }
    }
}

enum TransferStep {
    Progress,
    Idle,
    Finished,
    Stop(TransferStop),
}

#[allow(clippy::too_many_lines)] // Keep sink backpressure, cancellation and real reap in one path.
async fn transfer<O, E>(
    mut owner: OwnedChild,
    cx: &Cx,
    mut input: &[u8],
    stdout: &mut O,
    stderr: &mut E,
) -> Result<OwnedOutputTransfer, OwnedOutputTransferError>
where
    O: AsyncWrite + Unpin + ?Sized,
    E: AsyncWrite + Unpin + ?Sized,
{
    let timer = owner.timer.clone();
    let mut stdin = owner.take_stdin();
    let mut pipes = TransferPipes {
        stdout: TransferPipe::new(owner.take_stdout().map(TransferReader::Stdout)),
        stderr: TransferPipe::new(owner.take_stderr().map(TransferReader::Stderr)),
        stdin_bytes: 0,
    };
    if input.is_empty() {
        stdin = None;
    }
    let mut caller = CallerCancellation::new(cx);
    let mut backoff_ms = 1_u64;
    let stop = loop {
        let mut delay = std::pin::pin!(Sleep::with_timer_driver(
            timer.now() + Duration::from_millis(backoff_ms),
            timer.clone(),
        ));
        let step = poll_fn(|task| {
            if let Some(reason) = caller.observe(task) {
                return Poll::Ready(TransferStep::Stop(TransferStop::Cancelled(reason)));
            }
            if !input.is_empty() && stdin.as_ref().is_none_or(|pipe| pipe.inner.is_none()) {
                return Poll::Ready(TransferStep::Stop(TransferStop::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "nonempty owned-process input requires an owned open stdin pipe",
                ))));
            }
            let mut progressed = match pipes.stdout.pump(task, stdout) {
                Ok(progressed) => progressed,
                Err(error) => return Poll::Ready(TransferStep::Stop(TransferStop::Io(error))),
            };
            match pipes.stderr.pump(task, stderr) {
                Ok(stderr_progressed) => progressed |= stderr_progressed,
                Err(error) => return Poll::Ready(TransferStep::Stop(TransferStop::Io(error))),
            }
            if let Some(pipe) = stdin.as_mut() {
                match pipe
                    .inner
                    .as_mut()
                    .expect("nonempty input checked the open pipe")
                    .write(&input[..input.len().min(TRANSFER_CHUNK_BYTES)])
                {
                    Ok(0) => {
                        return Poll::Ready(TransferStep::Stop(TransferStop::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "owned process stdin accepted no bytes",
                        ))));
                    }
                    Ok(written) => {
                        if let Err(error) = add_transfer_bytes(&mut pipes.stdin_bytes, written) {
                            return Poll::Ready(TransferStep::Stop(TransferStop::Io(error)));
                        }
                        input = &input[written..];
                        progressed = true;
                        if input.is_empty() {
                            stdin = None;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                        input = &[];
                        stdin = None;
                        progressed = true;
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(error) => return Poll::Ready(TransferStep::Stop(TransferStop::Io(error))),
                }
            }
            if stdin.is_none() && pipes.stdout.flushed && pipes.stderr.flushed {
                Poll::Ready(TransferStep::Finished)
            } else if progressed {
                Poll::Ready(TransferStep::Progress)
            } else {
                // Every wake retries both sinks before waiting on the timer,
                // so a sink wake cannot be swallowed by a pipe-poll delay.
                delay.as_mut().poll_deadline(task).map(|()| TransferStep::Idle)
            }
        })
        .await;
        match step {
            TransferStep::Finished => break None,
            TransferStep::Stop(stop) => break Some(stop),
            TransferStep::Progress => {
                backoff_ms = 1;
                crate::runtime::yield_now().await;
            }
            TransferStep::Idle => backoff_ms = (backoff_ms * 2).min(50),
        }
    };
    drop(stdin);

    let Some(stop) = stop else {
        let transfer = pipes.finish(owner.join(cx).await?);
        return if let Some(reason) = poll_fn(|task| Poll::Ready(caller.observe(task))).await {
            Err(TransferStop::Cancelled(reason).into_error(transfer))
        } else {
            Ok(transfer)
        };
    };
    drop(caller);
    let requested = if let TransferStop::Cancelled(reason) = &stop {
        owner.forward_caller_cancel(reason.clone())
    } else {
        owner.cancel()
    };
    requested.map_err(OwnedProcessError::Region)?;

    let mut joining = std::pin::pin!(owner.join(cx));
    loop {
        let progressed = pipes.discard();
        if let Poll::Ready(result) =
            poll_fn(|task| Poll::Ready(joining.as_mut().poll(task))).await
        {
            return Err(stop.into_error(pipes.finish(result?)));
        }
        if progressed {
            backoff_ms = 1;
            crate::runtime::yield_now().await;
        } else if let Some(result) = wait_join_or_delay(
            joining.as_mut(),
            &timer,
            Duration::from_millis(backoff_ms),
        )
        .await
        {
            return Err(stop.into_error(pipes.finish(result?)));
        } else {
            backoff_ms = (backoff_ms * 2).min(50);
        }
    }
}
