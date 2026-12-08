//! Bounded pipe capture composed with the region-owned process close barrier.

use super::{
    CallerCancellation, OwnedChild, OwnedProcessConfig, OwnedProcessError, OwnedProcessReport,
};
use crate::cx::Cx;
use crate::process::bounded_output::{ReadProgress, read_bounded};
use crate::process::{
    CapturedOutputStream, ChildStderr, ChildStdout, Command, OutputCaptureLimits, Stdio,
};
use crate::time::{Sleep, TimerDriverHandle};
use crate::types::CancelReason;
use std::future::{Future, poll_fn};
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::task::Poll;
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

impl Command {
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
