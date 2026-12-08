//! Bounded, owned subprocess output capture for Unix nonblocking pipes.

use super::{Child, Command, ExitStatus, Output, ProcessError, Stdio, cancel_drain_delay};
use crate::cx::Cx;
use std::future::Future;
use std::io::{self, Read, Write};
use std::time::Duration;

/// Maximum retained bytes for each captured output stream.
///
/// Limits apply independently to stdout and stderr, including zero. Reaching
/// a limit exactly is allowed; the next byte from that stream is an overflow.
/// Allocation requests grow with observed output and never request more than
/// the corresponding limit; allocator bookkeeping is outside these limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputCaptureLimits {
    /// Maximum bytes retained from standard output.
    pub stdout_bytes: usize,
    /// Maximum bytes retained from standard error.
    pub stderr_bytes: usize,
}

impl OutputCaptureLimits {
    /// Set independent stdout and stderr byte limits.
    #[must_use]
    pub const fn new(stdout_bytes: usize, stderr_bytes: usize) -> Self {
        Self {
            stdout_bytes,
            stderr_bytes,
        }
    }
}

/// The stream whose first excess byte stopped capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CapturedOutputStream {
    /// Standard output exceeded its limit.
    Stdout,
    /// Standard error exceeded its limit.
    Stderr,
}

/// A capture limit was exceeded and the direct child has been reaped.
///
/// The output contains the bounded prefixes read before overflow and the
/// actual reaped exit status. The excess byte is discarded. Bytes still in
/// either pipe when overflow is detected are not read or retained.
#[derive(Debug, Clone)]
pub struct OutputLimitExceeded {
    /// First stream observed exceeding its configured limit.
    pub stream: CapturedOutputStream,
    /// Limits used for this capture.
    pub limits: OutputCaptureLimits,
    /// Retained prefixes and actual child exit status after termination/reap.
    pub output: Output,
}

impl std::fmt::Display for OutputLimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (stream, limit) = match self.stream {
            CapturedOutputStream::Stdout => ("stdout", self.limits.stdout_bytes),
            CapturedOutputStream::Stderr => ("stderr", self.limits.stderr_bytes),
        };
        write!(
            f,
            "child {stream} exceeded its {limit}-byte capture limit; reaped status: {:?}",
            self.output.status
        )
    }
}

impl std::error::Error for OutputLimitExceeded {}

/// Failure from bounded subprocess capture.
#[derive(Debug)]
#[non_exhaustive]
pub enum BoundedOutputError {
    /// Spawn, pipe, cancellation, termination, or reap failure.
    Process(ProcessError),
    /// Output exceeded a limit; the configured target was signalled and the
    /// direct child was reaped before this error was published.
    LimitExceeded(OutputLimitExceeded),
}

impl std::fmt::Display for BoundedOutputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Process(err) => std::fmt::Display::fmt(err, f),
            Self::LimitExceeded(err) => std::fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for BoundedOutputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Process(err) => Some(err),
            Self::LimitExceeded(err) => Some(err),
        }
    }
}

impl From<ProcessError> for BoundedOutputError {
    fn from(err: ProcessError) -> Self {
        Self::Process(err)
    }
}

impl From<OutputLimitExceeded> for BoundedOutputError {
    fn from(err: OutputLimitExceeded) -> Self {
        Self::LimitExceeded(err)
    }
}

impl Command {
    /// Spawn and collect stdout/stderr with independent byte limits.
    ///
    /// As with [`Self::output_async`], stdin is temporarily null and both output
    /// streams are temporarily piped. The command's stored stdio configuration
    /// is restored even when spawning fails. A pre-cancelled context refuses
    /// before spawning.
    ///
    /// On overflow, cancellation, or a pipe error, capture closes both pipes,
    /// immediately sends SIGKILL to the configured process or managed process
    /// group, and attempts an uncancellable asynchronous reap. This additive
    /// API deliberately uses immediate termination rather than a TERM grace
    /// period. An overflow error always includes an actual reaped status;
    /// failure to terminate or reap is reported as a process error instead.
    ///
    /// Cancellation of the returned future after spawning retains its configured
    /// termination and shared-reaper ownership. Normal capture has no implicit execution
    /// timeout; use the context's cancellation/deadline for an idle process.
    ///
    /// # Errors
    ///
    /// Returns a typed limit error with reaped status on overflow, or a process
    /// error if spawning, reading, cancellation, termination, or reaping fails.
    pub async fn output_bounded_async(
        &mut self,
        cx: &Cx,
        limits: OutputCaptureLimits,
    ) -> Result<Output, BoundedOutputError> {
        cx.checkpoint()
            .map_err(|_| BoundedOutputError::Process(super::process_cancelled()))?;
        let child = self.spawn_with_temporary_stdio(Stdio::Null, Stdio::Pipe, Stdio::Pipe)?;
        child.wait_with_output_bounded_async(cx, limits).await
    }

    /// Feed a finite input while concurrently collecting bounded stdout/stderr.
    ///
    /// All three streams are temporarily piped, and the command's stored stdio
    /// configuration is restored even if spawning fails. Input is borrowed for
    /// the duration of the operation, never copied into an additional buffer.
    /// Each loop advances stdin, stdout and stderr by at most one bounded chunk,
    /// so a child that writes output before reading its input cannot fill both
    /// pipes and deadlock this operation. Stdin closes as soon as all input has
    /// been written, including when the input is empty.
    ///
    /// A child may close stdin early. Broken pipe is treated as end of input;
    /// remaining input is discarded and output/status are still collected. A
    /// successful result therefore does not prove that every input byte was
    /// consumed. Check the child's status and application response when that
    /// distinction matters.
    ///
    /// Output limits, cancellation, termination, reap and dropped-future
    /// ownership are the same as [`Self::output_bounded_async`]. A pre-cancelled
    /// context refuses before spawning. There is no implicit execution timeout.
    ///
    /// # Errors
    ///
    /// Returns a typed output-limit error after reaping the child, or a process
    /// error for spawn, non-broken-pipe I/O, cancellation or cleanup failure.
    pub async fn communicate_bounded_async(
        &mut self,
        cx: &Cx,
        input: &[u8],
        limits: OutputCaptureLimits,
    ) -> Result<Output, BoundedOutputError> {
        cx.checkpoint()
            .map_err(|_| BoundedOutputError::Process(super::process_cancelled()))?;
        let child = self.spawn_with_temporary_stdio(Stdio::Pipe, Stdio::Pipe, Stdio::Pipe)?;
        child.communicate_bounded_async(cx, input, limits).await
    }
}

impl Child {
    /// Own this child while collecting bounded stdout and stderr prefixes.
    ///
    /// This method closes stdin when first polled. Only pipe handles still
    /// owned by this child are captured; a handle previously taken by the
    /// caller is outside this operation's limits and ownership.
    ///
    /// Ownership is installed before the returned future is polled: even an
    /// unpolled future signals its configured target and transfers the direct
    /// child to the already-started shared reaper when dropped. Drop never waits
    /// for process exit or starts a helper thread. Consuming capture establishes
    /// its own termination policy regardless of the previous kill-on-drop setting.
    ///
    /// The first excess byte triggers immediate SIGKILL of the configured
    /// target, followed by asynchronous reap before a typed limit error.
    /// Cancellation and pipe errors take the same termination/reap path.
    /// A failed reap returns a process error while preserving kill/reaper
    /// ownership; it never fabricates a completed limit receipt.
    ///
    /// The direct child's PID is not reaped while either owned pipe remains
    /// open. This keeps the signal target's identity alive until the decision
    /// to terminate, including when descendants outlive their group leader.
    /// The default signal target covers only the direct process; choose a
    /// managed process-group target to terminate its group on failure.
    pub fn wait_with_output_bounded_async(
        self,
        cx: &Cx,
        limits: OutputCaptureLimits,
    ) -> impl Future<Output = Result<Output, BoundedOutputError>> + '_ {
        capture(CaptureOwner(self), cx, &[], limits)
    }

    /// Own this child while feeding input and collecting bounded output.
    ///
    /// Stdin writes and both output reads advance concurrently using the pipe
    /// handles still owned by this child. Nonempty input requires an owned,
    /// open piped stdin. An absent or previously taken stdin is an invalid-input
    /// error; the child is terminated and reaped before returning that error.
    /// Empty input simply closes any owned stdin. Taken output handles remain
    /// outside this operation's ownership and limits.
    ///
    /// Input is borrowed without another allocation. Stdin closes after the
    /// last byte, or when the child closes its read end. An early broken pipe is
    /// not an error and does not imply that all supplied input was consumed.
    /// The child's output and exit status are still collected.
    ///
    /// As with [`Self::wait_with_output_bounded_async`], termination ownership
    /// is installed before the first poll, including for an unpolled future.
    /// Cancellation, output overflow and other I/O failures close all owned
    /// pipes, signal the configured target and reap the direct child. The
    /// process identity is retained until every owned pipe is closed.
    pub fn communicate_bounded_async<'a>(
        self,
        cx: &'a Cx,
        input: &'a [u8],
        limits: OutputCaptureLimits,
    ) -> impl Future<Output = Result<Output, BoundedOutputError>> + 'a {
        capture(CaptureOwner(self), cx, input, limits)
    }
}

/// Installs termination ownership before the capture future is first polled.
/// Spawn starts the Unix shared reaper before creating the OS child, so Drop
/// can transfer ownership without waiting for exit or starting another worker.
struct CaptureOwner(Child);

impl Drop for CaptureOwner {
    fn drop(&mut self) {
        if self.0.inner.is_some() {
            let _ = self.0.kill();
        }
        // The signal was attempted while the PID is still owned. Let Child's
        // default Unix Drop reap or enqueue it, including after failed cleanup.
        self.0.kill_on_drop = false;
    }
}

pub(super) enum ReadProgress {
    Pending,
    Data,
    Eof,
    Overflow,
}

/// Read at most one small chunk so a busy stream cannot starve its sibling.
pub(super) fn read_bounded(
    reader: &mut impl Read,
    output: &mut Vec<u8>,
    limit: usize,
) -> io::Result<ReadProgress> {
    let remaining = limit.saturating_sub(output.len());
    let mut buffer = [0_u8; 4096];
    // At the exact boundary, distinguish EOF from overflow with a stack-only
    // probe. The probe byte is never retained or added to the output Vec.
    let count = remaining.clamp(1, buffer.len());
    match reader.read(&mut buffer[..count]) {
        Ok(0) => Ok(ReadProgress::Eof),
        Ok(_) if remaining == 0 => Ok(ReadProgress::Overflow),
        Ok(count) => {
            let needed = output.len() + count;
            if needed > output.capacity() {
                let target = output.capacity().saturating_mul(2).max(needed).min(limit);
                output
                    .try_reserve_exact(target - output.len())
                    .map_err(|error| io::Error::new(io::ErrorKind::OutOfMemory, error))?;
            }
            output.extend_from_slice(&buffer[..count]);
            Ok(ReadProgress::Data)
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(ReadProgress::Pending)
        }
        Err(error) => Err(error),
    }
}

enum CaptureStop {
    Complete,
    Overflow(CapturedOutputStream),
    Failed(ProcessError),
}

/// Forget a numeric signal target as soon as wait ownership is known to be lost.
fn try_wait_owned(child: &mut Child) -> Result<Option<ExitStatus>, ProcessError> {
    let result = child.try_wait();
    if matches!(
        &result,
        Err(ProcessError::Io(error)) if error.raw_os_error() == Some(libc::ECHILD)
    ) {
        // An external waiter or SIGCHLD policy already consumed this child.
        // The cached PID may be reused, so Drop must not signal it again.
        child.inner = None;
    }
    result
}

/// Signal before try_wait can release the PID/managed process-group identity.
async fn terminate_and_reap(child: &mut Child) -> Result<ExitStatus, ProcessError> {
    match child.kill() {
        Ok(()) => {}
        // A naturally exited target may have disappeared before kill. Its
        // direct child status still must be collected before reporting success.
        Err(ProcessError::Io(error)) if error.raw_os_error() == Some(libc::ESRCH) => {}
        Err(error) => return Err(error),
    }

    for _ in 0..super::REAP_AFTER_KILL_POLLS {
        match try_wait_owned(child) {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(ProcessError::Io(error)) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
        // This deadline-only delay does not shorten when the owner is cancelled.
        cancel_drain_delay(Duration::from_millis(2)).await;
    }
    Err(ProcessError::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        "bounded output capture could not reap the terminated child",
    )))
}

#[allow(clippy::too_many_lines)] // One ownership path spans pipe drain and final reap.
async fn capture(
    mut owner: CaptureOwner,
    cx: &Cx,
    mut input: &[u8],
    limits: OutputCaptureLimits,
) -> Result<Output, BoundedOutputError> {
    let child = &mut owner.0;
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    if input.is_empty() {
        stdin = None;
    }
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut backoff_ms = 1_u64;

    let stop = loop {
        if cx.checkpoint().is_err() {
            break CaptureStop::Failed(super::process_cancelled());
        }
        if !input.is_empty() && stdin.as_ref().is_none_or(|pipe| pipe.inner.is_none()) {
            break CaptureStop::Failed(ProcessError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "nonempty subprocess input requires an owned open stdin pipe",
            )));
        }
        if stdin.is_none() && stdout.is_none() && stderr.is_none() {
            break CaptureStop::Complete;
        }
        let mut progressed = false;
        if let Some(pipe) = stdout.as_mut() {
            match read_bounded(&mut pipe.inner, &mut stdout_bytes, limits.stdout_bytes) {
                Ok(ReadProgress::Pending) => {}
                Ok(ReadProgress::Data) => progressed = true,
                Ok(ReadProgress::Eof) => {
                    stdout = None;
                    progressed = true;
                }
                Ok(ReadProgress::Overflow) => {
                    break CaptureStop::Overflow(CapturedOutputStream::Stdout);
                }
                Err(error) => break CaptureStop::Failed(ProcessError::Io(error)),
            }
        }
        if let Some(pipe) = stderr.as_mut() {
            match read_bounded(&mut pipe.inner, &mut stderr_bytes, limits.stderr_bytes) {
                Ok(ReadProgress::Pending) => {}
                Ok(ReadProgress::Data) => progressed = true,
                Ok(ReadProgress::Eof) => {
                    stderr = None;
                    progressed = true;
                }
                Ok(ReadProgress::Overflow) => {
                    break CaptureStop::Overflow(CapturedOutputStream::Stderr);
                }
                Err(error) => break CaptureStop::Failed(ProcessError::Io(error)),
            }
        }
        if let Some(pipe) = stdin.as_mut() {
            let writer = pipe
                .inner
                .as_mut()
                .expect("nonempty input checked the owned stdin pipe");
            // Unix pipe writes are nonblocking. Keep the same per-pass budget
            // as each output read instead of awaiting write_all before draining.
            match writer.write(&input[..input.len().min(4096)]) {
                Ok(0) => {
                    break CaptureStop::Failed(ProcessError::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "child stdin accepted no bytes",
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
                    // Filters such as `head` intentionally stop consuming input.
                    // Preserve their diagnostic output and actual exit status.
                    input = &[];
                    stdin = None;
                    progressed = true;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => break CaptureStop::Failed(ProcessError::Io(error)),
            }
        }
        if progressed {
            backoff_ms = 1;
            crate::runtime::yield_now().await;
        } else {
            crate::time::sleep(crate::time::wall_now(), Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms * 2).min(50);
        }
    };

    // No detached reader or writer owns a pipe after the capture decision.
    drop(stdin);
    drop(stdout);
    drop(stderr);

    match stop {
        CaptureStop::Overflow(stream) => {
            let status = terminate_and_reap(child).await?;
            Err(OutputLimitExceeded {
                stream,
                limits,
                output: Output {
                    status,
                    stdout: stdout_bytes,
                    stderr: stderr_bytes,
                },
            }
            .into())
        }
        CaptureStop::Failed(error) => {
            terminate_and_reap(child).await?;
            Err(error.into())
        }
        CaptureStop::Complete => {
            // The pipes have reached EOF, but the process may still be alive.
            // Check cancellation before each reap attempt; never signal after
            // try_wait has collected the status and released process identity.
            loop {
                if cx.checkpoint().is_err() {
                    terminate_and_reap(child).await?;
                    return Err(super::process_cancelled().into());
                }
                match try_wait_owned(child) {
                    Ok(Some(status)) => {
                        return Ok(Output {
                            status,
                            stdout: stdout_bytes,
                            stderr: stderr_bytes,
                        });
                    }
                    Ok(None) => {}
                    Err(ProcessError::Io(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error.into()),
                }
                crate::time::sleep(crate::time::wall_now(), Duration::from_millis(backoff_ms))
                    .await;
                backoff_ms = (backoff_ms * 2).min(50);
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "bounded_output_tests.rs"]
mod tests;
