//! Region-owned Unix processes. The process stays in the admitted cleanup
//! owner's slot until the direct child is actually reaped.

use super::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, ProcessError};
use crate::channel::oneshot;
use crate::cx::{
    CancelWakerToken, ChildRegion, ChildRegionCompletion, ChildRegionError, ChildRegionSpec, Cx,
};
use crate::runtime::{JoinError, SpawnError, TaskHandle};
use crate::sync::pl::Mutex;
use crate::time::{Sleep, TimerDriverHandle};
use crate::types::{CancelReason, RegionId, TaskId};
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Admission and termination settings for [`Command::spawn_owned`].
#[derive(Debug, Clone)]
pub struct OwnedProcessConfig {
    /// Region admission envelope, inherited from the caller by default.
    pub region: ChildRegionSpec,
    /// Time allowed after SIGTERM before escalating to SIGKILL.
    ///
    /// This bounds the grace period, not the subsequent reap. The region
    /// keeps owning an unreaped direct child even after this time expires.
    pub terminate_grace: Duration,
}

impl OwnedProcessConfig {
    /// Inherits region admission settings with the given termination grace.
    /// A zero grace requests SIGTERM followed immediately by SIGKILL.
    #[must_use]
    pub const fn new(terminate_grace: Duration) -> Self {
        Self {
            region: ChildRegionSpec::inherit(),
            terminate_grace,
        }
    }
}

impl Default for OwnedProcessConfig {
    fn default() -> Self {
        Self::new(Duration::from_secs(2))
    }
}

/// A process could not be admitted, observed, or reaped successfully.
#[derive(Debug)]
pub enum OwnedProcessError {
    /// OS process creation, signaling, or waiting failed.
    Process(ProcessError),
    /// The runtime refused controller admission.
    Spawn(SpawnError),
    /// Owned-region admission or its close observation failed.
    Region(ChildRegionError),
    /// The controller ended without publishing a process result.
    Join(JoinError),
    /// The caller was cancelled during admission or startup. Any process
    /// that did start was drained before this cancellation was returned.
    Cancelled(CancelReason),
    /// Region close supplied no evidence that the direct child was reaped.
    /// This can occur during forced cleanup teardown; it is never success.
    MissingExitStatus,
}

impl std::fmt::Display for OwnedProcessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Process(error) => write!(f, "owned process: {error}"),
            Self::Spawn(error) => write!(f, "owned process admission: {error}"),
            Self::Region(error) => write!(f, "owned process region: {error}"),
            Self::Join(error) => write!(f, "owned process controller: {error}"),
            Self::Cancelled(reason) => write!(f, "owned process caller cancelled: {reason:?}"),
            Self::MissingExitStatus => write!(f, "owned process has no confirmed reap result"),
        }
    }
}

impl std::error::Error for OwnedProcessError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Process(error) => Some(error),
            Self::Spawn(error) => Some(error),
            Self::Region(error) => Some(error),
            Self::Join(error) => Some(error),
            Self::Cancelled(_) | Self::MissingExitStatus => None,
        }
    }
}

impl From<ProcessError> for OwnedProcessError {
    fn from(error: ProcessError) -> Self {
        Self::Process(error)
    }
}

impl From<SpawnError> for OwnedProcessError {
    fn from(error: SpawnError) -> Self {
        Self::Spawn(error)
    }
}

impl From<ChildRegionError> for OwnedProcessError {
    fn from(error: ChildRegionError) -> Self {
        Self::Region(error)
    }
}

/// The direct child's actual exit status after its owning region closed.
///
/// A successful report establishes direct-child reap, not descendant-process
/// quiescence or collection of pipe bytes. Inspect the controller and region
/// outcomes separately from the OS status.
#[derive(Debug)]
pub struct OwnedProcessReport {
    /// Exit status returned by the OS wait operation.
    pub status: ExitStatus,
    /// Cancellation or cleanup requested termination before observing exit.
    pub termination_requested: bool,
    /// The runtime controller's exact joined outcome.
    pub task_outcome: Result<(), JoinError>,
    /// Recorded region and cleanup outcomes after the close barrier.
    pub region: ChildRegionCompletion,
}

type CloseFuture =
    Pin<Box<dyn Future<Output = Result<ChildRegionCompletion, ChildRegionError>> + Send>>;

/// A direct OS child whose cancellation and reap remain region-owned.
///
/// Dropping this handle requests termination and starts region close. Its
/// already admitted finalizer retains the actual child; an ordinary handle
/// or wait drop cannot transfer that responsibility to the process-wide
/// reaper. [`Self::join`] waits for actual reap and region quiescence.
///
/// The command's configured signal target is honored while the leader is
/// still unreaped. Once it exits, no cached PID or process-group ID is used
/// to signal again. Surviving or escaped descendants are not contained by
/// this API, and callers must not independently reap the owned direct child.
///
/// Forced runtime destruction or an explicit cleanup budget that destroys
/// the finalizer can prevent orderly cleanup. A successful report still
/// requires an actual reap result. The legacy kill-on-drop fallback remains
/// a last resort in that forced-teardown case.
#[must_use = "retain the owner, or join it to observe process reap and region close"]
pub struct OwnedChild {
    id: u32,
    region_id: RegionId,
    region: Option<ChildRegion>,
    closing: Option<CloseFuture>,
    task: TaskHandle<()>,
    task_outcome: Option<Result<(), JoinError>>,
    shared: Arc<Mutex<ProcessState>>,
    timer: TimerDriverHandle,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    completed: bool,
    caller_cancel_forwarded: bool,
}

impl std::fmt::Debug for OwnedChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedChild")
            .field("id", &self.id)
            .field("region", &self.region_id)
            .field("task", &self.task.task_id())
            .field("finished", &self.is_finished())
            .finish_non_exhaustive()
    }
}

impl OwnedChild {
    /// The original OS process ID, retained after reap for diagnostics.
    /// It must not be used to signal a process after completion.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The child region that owns process monitoring and finalization.
    #[must_use]
    pub fn region_id(&self) -> RegionId {
        self.region_id
    }

    /// The admitted monitoring task's identity.
    #[must_use]
    pub fn task_id(&self) -> TaskId {
        self.task.task_id()
    }

    /// Transfers the configured stdin pipe to the caller.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    /// Transfers stdout to the caller, who must arrange concurrent draining
    /// when the child can produce enough output to fill the pipe.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.stdout.take()
    }

    /// Transfers stderr to the caller, independently of stdout.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.stderr.take()
    }

    /// Requests SIGTERM, eventual SIGKILL, and actual direct-child reap.
    /// This initiates the region's close protocol but does not wait for it.
    ///
    /// # Errors
    /// Returns an error when the runtime cannot accept the close request.
    pub fn cancel(&self) -> Result<(), ChildRegionError> {
        if let Some(region) = self.region.as_ref() {
            region.cancel(CancelReason::user("owned process cancelled"))
        } else {
            // A join has already submitted close, or fully observed it.
            Ok(())
        }
    }

    /// Whether the controller retired and no unreaped child remains in its
    /// ownership slot. Use [`Self::join`] for the result and close barrier.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.task.is_finished() && self.shared.lock().child.is_none()
    }

    /// Waits for the process, then closes its region and reports actual reap.
    ///
    /// This closes stdin if the caller has not taken it. It does not collect
    /// stdout or stderr; callers using pipes must drain them concurrently.
    /// Taking a pipe transfers its lifetime to that caller.
    ///
    /// Caller cancellation requests process termination, then continues
    /// waiting for actual reap and region close instead of returning early.
    /// Dropping a pending borrowing wait leaves the owner and result intact;
    /// it does not cancel a running process. A later join resumes the same
    /// task and region-close observation, including after an ancestor closed.
    ///
    /// # Errors
    /// Reports admission, OS, or cleanup-observation failure. A second join
    /// after a terminal result returns `JoinError::PolledAfterCompletion`.
    pub async fn join(&mut self, cx: &Cx) -> Result<OwnedProcessReport, OwnedProcessError> {
        if self.completed {
            return Err(OwnedProcessError::Join(JoinError::PolledAfterCompletion));
        }
        drop(self.stdin.take());
        let mut caller = CallerCancellation::new(cx);
        if self.task_outcome.is_none() {
            let outcome = poll_fn(|task| {
                if let Some(reason) = caller.observe(task)
                    && let Err(error) = self.forward_caller_cancel(reason)
                {
                    return Poll::Ready(Err(error));
                }
                self.task.poll_join(task).map(Ok)
            })
            .await?;
            self.task_outcome = Some(outcome);
        }
        if self.closing.is_none() {
            let region = self.region.take().expect("one owned process close");
            self.closing = Some(Box::pin(region.close_with_result()));
        }
        // Keep the consuming close future in the handle: dropping just this
        // borrowing wait must not lose its retained completion receipt.
        let region = poll_fn(|task| {
            if let Some(reason) = caller.observe(task)
                && let Err(error) = self.forward_caller_cancel(reason)
            {
                return Poll::Ready(Err(error));
            }
            self.closing
                .as_mut()
                .expect("close submitted")
                .as_mut()
                .poll(task)
        })
        .await;
        self.closing = None;
        self.completed = true;
        let region = region?;
        let task_outcome = self.task_outcome.take().expect("controller joined");
        let mut state = self.shared.lock();
        if let Some(error) = state.error.take() {
            return Err(OwnedProcessError::Process(error));
        }
        if let Some(reason) = state.cancelled_before_start.take() {
            return Err(OwnedProcessError::Cancelled(reason));
        }
        let status = match state.status {
            Some(status) => status,
            None => {
                return Err(task_outcome.err().map_or(
                    OwnedProcessError::MissingExitStatus,
                    OwnedProcessError::Join,
                ));
            }
        };
        Ok(OwnedProcessReport {
            status,
            termination_requested: state.termination_requested,
            task_outcome,
            region,
        })
    }

    fn forward_caller_cancel(&mut self, reason: CancelReason) -> Result<(), ChildRegionError> {
        if !self.caller_cancel_forwarded {
            if let Some(region) = self.region.as_ref() {
                region.cancel(reason)?;
            }
            // No retained region means the consuming close is already in
            // progress. Record success only after any enqueue succeeded.
            self.caller_cancel_forwarded = true;
        }
        Ok(())
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !self.completed {
            let _ = self.cancel();
        }
        // ChildRegion's own Drop also submits close when still retained.
        // The finalizer, not this handle, keeps the actual Child alive.
    }
}

#[derive(Default)]
struct ProcessState {
    child: Option<Child>,
    status: Option<ExitStatus>,
    error: Option<ProcessError>,
    termination_requested: bool,
    cancelled_before_start: Option<CancelReason>,
}

impl ProcessState {
    fn remember_error(&mut self, error: ProcessError) {
        if self.error.is_none() {
            self.error = Some(error);
        }
    }

    /// True only when ownership no longer permits signaling the old PID.
    fn poll_reap(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return true;
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                self.status = Some(status);
                // try_wait already consumed the OS child. Its Drop cannot
                // transfer a wait to the process-global reaper now.
                self.child = None;
                true
            }
            Ok(None) => false,
            Err(ProcessError::Io(error)) if error.raw_os_error() == Some(libc::ECHILD) => {
                // An external waiter stole the result. Never signal that
                // numeric identity again, or invent a successful status.
                child.inner = None;
                self.child = None;
                self.remember_error(ProcessError::Io(error));
                true
            }
            Err(ProcessError::Io(error)) if error.kind() == io::ErrorKind::Interrupted => false,
            Err(error) => {
                // Keep the actual child across failures. A failed wait is
                // neither a completed reap nor permission to detach cleanup.
                self.remember_error(error);
                false
            }
        }
    }

    fn signal(&mut self, signal: i32) {
        let result = self.child.as_mut().map(|child| child.signal(signal));
        if let Some(Err(error)) = result
            && !matches!(&error, ProcessError::Io(io) if io.raw_os_error() == Some(libc::ESRCH))
        {
            self.remember_error(error);
        }
    }

    fn kill_direct_child(&mut self) {
        // A process-group target can have emptied, or the leader can have
        // changed groups. The retained direct child still requires reap.
        let result = self
            .child
            .as_mut()
            .and_then(|child| child.inner.as_mut())
            .map(std::process::Child::kill);
        if let Some(Err(error)) = result
            && error.raw_os_error() != Some(libc::ESRCH)
        {
            self.remember_error(ProcessError::Io(error));
        }
    }
}

struct Started {
    id: u32,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
}

/// Each wait owns its registrations, including a separately supplied caller
/// and the native task that is actually polling it. Neither can hide the
/// other's cancellation. Clones of the same context share one registration.
struct CallerCancellation {
    caller: CancellationSource,
    owner: Option<CancellationSource>,
}

impl CallerCancellation {
    fn new(cx: &Cx) -> Self {
        let owner = Cx::current()
            .filter(|owner| !Arc::ptr_eq(&owner.inner, &cx.inner))
            .map(CancellationSource::new);
        Self {
            caller: CancellationSource::new(cx.clone()),
            owner,
        }
    }

    fn observe(&mut self, task: &mut Context<'_>) -> Option<CancelReason> {
        let caller = self.caller.observe(task);
        // Always acknowledge both sources, even when the explicit caller's
        // reason wins. The native task must retain its typed cleanup result.
        let owner = self.owner.as_mut().and_then(|owner| owner.observe(task));
        caller.or(owner)
    }
}

struct CancellationSource {
    cx: Cx,
    token: Option<CancelWakerToken>,
    deadline: Option<Sleep>,
    acknowledged: bool,
}

impl CancellationSource {
    fn new(cx: Cx) -> Self {
        let deadline = cx.budget_deadline_sleep();
        Self {
            cx,
            token: None,
            deadline,
            acknowledged: false,
        }
    }

    fn observe(&mut self, task: &mut Context<'_>) -> Option<CancelReason> {
        if self.acknowledged {
            return None;
        }
        // Register before checkpoint, retaining the registration when a
        // cancellation request is masked so mask exit can wake this wait.
        self.token = Some(self.cx.refresh_cancel_waker(self.token, task.waker()));
        if self
            .deadline
            .as_mut()
            .is_some_and(|deadline| Pin::new(deadline).poll_deadline(task).is_ready())
        {
            self.deadline = None;
        }
        // A driverless request's budget belongs to the process clock, not
        // any virtual clock owned by the native task polling this operation.
        let _clock = (!self.cx.has_timer()).then(|| Cx::set_current(Some(self.cx.clone())));
        if self.cx.checkpoint().is_err() {
            self.acknowledged = true;
            Some(
                self.cx
                    .cancel_reason()
                    .unwrap_or_else(CancelReason::shutdown),
            )
        } else {
            None
        }
    }
}

impl Drop for CancellationSource {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.cx.clear_cancel_waker(token);
        }
    }
}

impl Command {
    /// Spawns a Unix process whose full direct-child lifetime is region-owned.
    ///
    /// Requires an admitted runtime context with spawn, I/O, time, and a
    /// timer driver. The cleanup finalizer is admitted before the controller;
    /// OS creation happens only inside that admitted task. No blocking-pool
    /// worker is retained for the process lifetime.
    ///
    /// Command arguments, environment, stdio, and configured signal target
    /// are preserved. The new owner always arms kill-on-drop as a last resort
    /// for forced runtime teardown, without changing this command's settings
    /// or the legacy [`Child`] drop contract. Ordinary handle drop, ancestor
    /// close, and cancellation use admitted TERM/grace/KILL/reap cleanup.
    ///
    /// Cancellation cannot make a successful report precede actual reap.
    /// Group signaling is best effort while the direct leader is unreaped;
    /// surviving descendants are not a group-quiescence guarantee. Piped
    /// output must be drained concurrently by the caller.
    ///
    /// Dropping this future after admission still closes the owned region,
    /// including if the OS child started before its receipt was delivered.
    /// Strict spawn tokens must authorize the new child region; a token for
    /// only the caller's region is not widened by this operation.
    ///
    /// # Errors
    /// Refuses missing runtime/capabilities, pre-existing cancellation,
    /// invalid command settings, region/controller admission, and OS spawn
    /// failures. Refusals before controller execution create no OS process.
    pub async fn spawn_owned(
        &self,
        cx: &Cx,
        config: OwnedProcessConfig,
    ) -> Result<OwnedChild, OwnedProcessError> {
        let timer = preflight(cx)?;
        self.validate_process_group_configuration()?;
        self.validate_parent_death_signal()?;
        if cx.checkpoint().is_err() {
            return Err(OwnedProcessError::Cancelled(
                cx.cancel_reason().unwrap_or_else(CancelReason::shutdown),
            ));
        }
        let region = cx.open_child_region(config.region).await?;
        if cx.checkpoint().is_err() {
            let reason = cx.cancel_reason().unwrap_or_else(CancelReason::shutdown);
            region.cancel(reason.clone())?;
            let _ = region.close_with_result().await?;
            return Err(OwnedProcessError::Cancelled(reason));
        }
        preflight(region.cx())?;
        let shared = Arc::new(Mutex::new(ProcessState::default()));
        let cleanup = Arc::clone(&shared);
        let cleanup_timer = timer.clone();
        region
            .defer_async(async move {
                drain_process(cleanup, cleanup_timer, config.terminate_grace).await;
            })
            .await?;
        if cx.checkpoint().is_err() {
            let reason = cx.cancel_reason().unwrap_or_else(CancelReason::shutdown);
            region.cancel(reason.clone())?;
            let _ = region.close_with_result().await?;
            return Err(OwnedProcessError::Cancelled(reason));
        }

        let mut command = self.clone();
        command.kill_on_drop = true;
        let process = Arc::clone(&shared);
        let caller = cx.clone();
        let process_timer = timer.clone();
        let (started, mut startup) = oneshot::channel();
        let task = region.cx().spawn(move |body| async move {
            monitor_process(command, caller, body, process, process_timer, started).await;
        })?;
        let mut owner = OwnedChild {
            id: 0,
            region_id: region.region_id(),
            region: Some(region),
            closing: None,
            task,
            task_outcome: None,
            shared,
            timer,
            stdin: None,
            stdout: None,
            stderr: None,
            completed: false,
            caller_cancel_forwarded: false,
        };
        let mut caller = CallerCancellation::new(cx);
        let mut cancelled = None;
        let receipt = poll_fn(|task| {
            if let Some(reason) = caller.observe(task) {
                cancelled = Some(reason.clone());
                if let Err(error) = owner.forward_caller_cancel(reason) {
                    return Poll::Ready(Err(OwnedProcessError::Region(error)));
                }
            }
            startup.poll_recv_uninterruptible(task).map(Ok)
        })
        .await?;
        drop(startup);
        if cancelled.is_none() && cx.checkpoint().is_err() {
            let reason = cx.cancel_reason().unwrap_or_else(CancelReason::shutdown);
            owner.forward_caller_cancel(reason.clone())?;
            cancelled = Some(reason);
        }
        if let Some(reason) = cancelled {
            // Close any unpublished pipe handles before waiting for cleanup.
            drop(receipt);
            return match owner.join(cx).await {
                Ok(_)
                | Err(OwnedProcessError::Cancelled(_))
                | Err(OwnedProcessError::Join(JoinError::Cancelled(_))) => {
                    Err(OwnedProcessError::Cancelled(reason))
                }
                Err(error) => Err(error),
            };
        }
        match receipt {
            Ok(started) => {
                owner.id = started.id;
                owner.stdin = started.stdin;
                owner.stdout = started.stdout;
                owner.stderr = started.stderr;
                Ok(owner)
            }
            Err(_) => match owner.join(cx).await {
                Err(error) => Err(error),
                Ok(_) => Err(OwnedProcessError::MissingExitStatus),
            },
        }
    }
}

fn preflight(cx: &Cx) -> Result<TimerDriverHandle, OwnedProcessError> {
    let capabilities = cx.capabilities();
    if !capabilities.spawn || cx.pending_spawn_counter_handle().is_none() {
        return Err(SpawnError::RuntimeUnavailable.into());
    }
    if !capabilities.io || !capabilities.time {
        return Err(ProcessError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "owned process requires I/O and time capabilities",
        ))
        .into());
    }
    let gateway = cx
        .spawn_gateway_handle()
        .ok_or(SpawnError::RuntimeUnavailable)?;
    // Scope construction can emit tracing callbacks. Do that before holding
    // a publisher guard that runtime teardown waits to retire.
    let budget = cx.scope().budget();
    let _live = gateway
        .liveness_guard()
        .ok_or(SpawnError::RuntimeUnavailable)?;
    gateway.verify_spawn_cx(cx, cx.region_id(), budget)?;
    cx.timer_driver().ok_or_else(|| {
        ProcessError::Unsupported("owned process requires a runtime timer driver".to_owned()).into()
    })
}

async fn monitor_process(
    mut command: Command,
    caller: Cx,
    cx: Cx,
    shared: Arc<Mutex<ProcessState>>,
    timer: TimerDriverHandle,
    started: oneshot::Sender<Started>,
) {
    if caller.checkpoint().is_err() {
        shared.lock().cancelled_before_start = Some(
            caller
                .cancel_reason()
                .unwrap_or_else(CancelReason::shutdown),
        );
        return;
    }
    drop(caller);
    if cx.checkpoint().is_err() {
        shared.lock().cancelled_before_start =
            Some(cx.cancel_reason().unwrap_or_else(CancelReason::shutdown));
        return;
    }
    // Actual scheduler admission precedes this synchronous OS side effect.
    // Install the Child in the cleanup-owned slot before publishing a PID.
    let child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            shared.lock().remember_error(error);
            return;
        }
    };
    let receipt = {
        let mut state = shared.lock();
        state.child = Some(child);
        let child = state.child.as_mut().expect("process installed");
        Started {
            id: child.id().expect("new process has an OS identity"),
            stdin: child.stdin(),
            stdout: child.stdout(),
            stderr: child.stderr(),
        }
    };
    if started.send_blocking(receipt).is_err() {
        shared.lock().termination_requested = true;
        return;
    }
    let mut interval = PROCESS_POLL_INTERVAL;
    loop {
        if cx.checkpoint().is_err() {
            shared.lock().termination_requested = true;
            return;
        }
        if shared.lock().poll_reap() {
            return;
        }
        // Ordinary monitoring can wake early for controller cancellation;
        // only finalization below ignores cancellation while delaying.
        Sleep::with_timer_driver(timer.now() + interval, timer.clone()).await;
        interval = interval.saturating_mul(2).min(MAX_PROCESS_POLL_INTERVAL);
    }
}

async fn drain_process(
    shared: Arc<Mutex<ProcessState>>,
    timer: TimerDriverHandle,
    grace: Duration,
) {
    {
        let mut state = shared.lock();
        if state.poll_reap() {
            return;
        }
        state.termination_requested = true;
        if let Some(child) = state.child.as_mut() {
            drop(child.stdin.take());
        }
        state.signal(libc::SIGTERM);
    }
    let deadline = timer.now() + grace;
    let mut escalated = false;
    loop {
        {
            let mut state = shared.lock();
            if state.poll_reap() {
                return;
            }
            if timer.now() >= deadline {
                if !escalated {
                    state.signal(libc::SIGKILL);
                    escalated = true;
                }
                state.kill_direct_child();
            }
        }
        // No finite reap-attempt limit: returning with a live Child would
        // move ownership to its legacy Drop reaper and falsify region close.
        process_delay(&timer, PROCESS_POLL_INTERVAL).await;
    }
}

async fn process_delay(timer: &TimerDriverHandle, duration: Duration) {
    let mut delay = std::pin::pin!(Sleep::with_timer_driver(timer.now() + duration, timer.clone()));
    poll_fn(|task| delay.as_mut().poll_deadline(task)).await;
}

mod output;
pub use output::{OwnedOutput, OwnedOutputError, OwnedOutputTransfer, OwnedOutputTransferError};
