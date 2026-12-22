//! Region-owned Unix processes. The process stays in the admitted cleanup
//! owner's slot until the direct child is actually reaped.

use super::{
    Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, ProcessError,
    ProcessSignalTarget, attach_linux_cgroup_pid, kill_linux_cgroup, list_linux_cgroup_members,
    list_process_group_members, peek_child_exit_nowait, probe_process_group_exists, signal_pid_raw,
    signal_process_group_raw, validate_linux_cgroup_dir,
};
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
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(50);
const GROUP_SIGKILL_QUIESCE_CAP: Duration = Duration::from_secs(2);
const GROUP_ESRCH_CAP: Duration = Duration::from_secs(2);
const GROUP_ZOMBIE_SETTLE_CAP: Duration = Duration::from_millis(100);

/// Admission and termination settings for [`Command::spawn_owned`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OwnedProcessConfig {
    /// Region admission envelope, inherited from the caller by default.
    pub region: ChildRegionSpec,
    /// Time allowed after SIGTERM before escalating to SIGKILL.
    ///
    /// This bounds the grace period, not the subsequent reap. The region
    /// keeps owning an unreaped direct child even after this time expires.
    pub terminate_grace: Duration,
    /// When `true` and the command uses a managed process group (or Linux
    /// cgroup), a normal direct-child exit also terminates any surviving
    /// descendants using the same TERM/grace/KILL sequence.
    ///
    /// Defaults to `false` so processes that intentionally leave a helper or
    /// cache daemon running on normal exit keep working while survivors are
    /// reported in [`OwnedProcessReport::surviving_group_members`].
    pub terminate_group_on_exit: bool,
    /// Optional delegated Linux cgroup v2 directory for descendant containment
    /// that survives `setsid()` process-group escape.
    ///
    /// Ignored when `None`; refused with [`ProcessError::Unsupported`] on
    /// non-Linux platforms.
    pub linux_cgroup_path: Option<PathBuf>,
}

impl OwnedProcessConfig {
    /// Inherits region admission settings with the given termination grace.
    /// A zero grace requests SIGTERM followed immediately by SIGKILL.
    #[must_use]
    pub const fn new(terminate_grace: Duration) -> Self {
        Self {
            region: ChildRegionSpec::inherit(),
            terminate_grace,
            terminate_group_on_exit: false,
            linux_cgroup_path: None,
        }
    }

    /// Sets the child region admission envelope.
    #[must_use]
    pub const fn with_region(mut self, region: ChildRegionSpec) -> Self {
        self.region = region;
        self
    }

    /// Controls whether surviving managed-group members are terminated after
    /// the direct child exits normally (without cancellation).
    #[must_use]
    pub const fn with_terminate_group_on_exit(mut self, terminate: bool) -> Self {
        self.terminate_group_on_exit = terminate;
        self
    }

    /// Attaches the spawned process to a caller-supplied writable Linux
    /// cgroup v2 directory (`cgroup.procs` / `cgroup.kill`) so descendants
    /// that call `setsid()` cannot escape cleanup.
    #[must_use]
    pub fn with_linux_cgroup(mut self, path: impl Into<PathBuf>) -> Self {
        self.linux_cgroup_path = Some(path.into());
        self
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

/// The direct child's actual exit status and process-group cleanup summary
/// after its owning region closed.
///
/// A successful report establishes direct-child reap and (when a managed
/// process group or Linux cgroup was configured and terminated) process-group
/// drain before region close. Inspect the controller and region outcomes
/// separately from the OS status.
#[derive(Debug)]
#[non_exhaustive]
pub struct OwnedProcessReport {
    /// Exit status returned by the OS wait operation.
    pub status: ExitStatus,
    /// Cancellation or cleanup requested termination before observing exit.
    pub termination_requested: bool,
    /// The runtime controller's exact joined outcome.
    pub task_outcome: Result<(), JoinError>,
    /// Recorded region and cleanup outcomes after the close barrier.
    pub region: ChildRegionCompletion,
    /// Number of live members observed when `SIGKILL` escalation was issued
    /// (zero when all members exited politely within `terminate_grace` or no
    /// group termination ran).
    pub group_sigkill_count: usize,
    /// Live member PIDs observed still present in the managed process group
    /// (or cgroup) when cleanup finished — for example, intentional helpers
    /// left running after a normal exit with `terminate_group_on_exit: false`,
    /// or unkillable members still remaining after the post-`SIGKILL` wait cap.
    pub surviving_group_members: Vec<u32>,
    /// Whether a descendant could have escaped containment (for example by
    /// calling `setsid()` when only a POSIX process group or direct-child
    /// target is configured). Set to `false` only when Linux cgroup v2
    /// `cgroup.kill` containment was active and emptied `cgroup.procs`.
    pub descendant_escape_possible: bool,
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
/// When a managed process group is configured (`ProcessGroupMode::NewProcessGroup`
/// or `NewSession` with `ProcessSignalTarget::ProcessGroup`), the direct leader
/// is observed with `waitid(WNOWAIT)` and kept as an unreaped zombie until group
/// inspection/termination completes, keeping the process-group ID reserved by
/// the kernel against PID/PGID reuse. On cancellation or handle drop (or normal
/// exit with [`OwnedProcessConfig::terminate_group_on_exit`]), surviving group
/// members receive the remaining `terminate_grace` after `SIGTERM`, are
/// escalated to `SIGKILL`, and the direct child is reaped before polling
/// `kill(-pgid, 0)` for `ESRCH`. Descendants that call `setsid()` leave a POSIX
/// process group unless opt-in Linux cgroup v2 containment
/// ([`OwnedProcessConfig::with_linux_cgroup`]) is configured, and callers must
/// not independently reap the owned direct child.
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
            group_sigkill_count: state.group_sigkill_count,
            surviving_group_members: std::mem::take(&mut state.surviving_group_members),
            descendant_escape_possible: state.descendant_escape_possible,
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

struct ProcessState {
    child: Option<Child>,
    leader_pid: Option<libc::pid_t>,
    managed_pgid: Option<libc::pid_t>,
    linux_cgroup_path: Option<PathBuf>,
    cgroup_attached: bool,
    leader_exited_unreaped: bool,
    status: Option<ExitStatus>,
    error: Option<ProcessError>,
    termination_requested: bool,
    cancelled_before_start: Option<CancelReason>,
    group_sigkill_count: usize,
    surviving_group_members: Vec<u32>,
    descendant_escape_possible: bool,
}

impl Default for ProcessState {
    fn default() -> Self {
        Self {
            child: None,
            leader_pid: None,
            managed_pgid: None,
            linux_cgroup_path: None,
            cgroup_attached: false,
            leader_exited_unreaped: false,
            status: None,
            error: None,
            termination_requested: false,
            cancelled_before_start: None,
            group_sigkill_count: 0,
            surviving_group_members: Vec::new(),
            descendant_escape_possible: true,
        }
    }
}

impl ProcessState {
    fn remember_error(&mut self, error: ProcessError) {
        if self.error.is_none() {
            self.error = Some(error);
        }
    }

    fn has_group_scope(&self) -> bool {
        self.managed_pgid.is_some() || self.cgroup_attached
    }

    /// Observes leader exit via `waitid(WEXITED | WNOHANG | WNOWAIT)` without
    /// reaping it, keeping the direct child's zombie in place so its PID and
    /// process-group ID remain reserved by the kernel until group cleanup
    /// completes.
    fn poll_leader_exit_unreaped(&mut self) -> bool {
        if self.child.is_none() || self.leader_exited_unreaped {
            return true;
        }
        let Some(leader_pid) = self.leader_pid else {
            return self.poll_reap();
        };
        match peek_child_exit_nowait(leader_pid) {
            Ok(Some(status)) => {
                self.status = Some(status);
                self.leader_exited_unreaped = true;
                true
            }
            Ok(None) => false,
            Err(ProcessError::Io(error)) if error.raw_os_error() == Some(libc::ECHILD) => {
                if let Some(child) = self.child.as_mut() {
                    child.inner = None;
                }
                self.child = None;
                self.remember_error(ProcessError::Io(error));
                true
            }
            Err(ProcessError::Io(error)) if error.kind() == io::ErrorKind::Interrupted => false,
            Err(error) => {
                self.remember_error(error);
                false
            }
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
                self.leader_exited_unreaped = false;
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
                self.leader_exited_unreaped = false;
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

    /// Lists live non-leader members currently belonging to the managed
    /// process group and/or attached Linux cgroup.
    fn live_non_leader_members(&self) -> Vec<u32> {
        let mut members = Vec::new();
        if let Some(pgid) = self.managed_pgid {
            members.extend(list_process_group_members(pgid, self.leader_pid));
        }
        if self.cgroup_attached
            && let Some(path) = self.linux_cgroup_path.as_deref()
        {
            members.extend(list_linux_cgroup_members(path, self.leader_pid));
        }
        members.sort_unstable();
        members.dedup();
        members
    }

    /// Lists any live members still present in the managed process group or
    /// attached Linux cgroup after the direct leader has been reaped.
    fn live_members_after_reap(&self) -> Vec<u32> {
        let mut members = Vec::new();
        if let Some(pgid) = self.managed_pgid {
            members.extend(list_process_group_members(pgid, None));
        }
        if self.cgroup_attached
            && let Some(path) = self.linux_cgroup_path.as_deref()
        {
            members.extend(list_linux_cgroup_members(path, None));
        }
        members.sort_unstable();
        members.dedup();
        members
    }

    fn signal(&mut self, signal: i32) {
        let result = self.child.as_mut().map(|child| child.signal(signal));
        if let Some(Err(error)) = result
            && !matches!(&error, ProcessError::Io(io) if io.raw_os_error() == Some(libc::ESRCH))
        {
            // On macOS, signaling a zombie-only process group returns EPERM.
            #[cfg(target_os = "macos")]
            if self.leader_exited_unreaped
                && matches!(&error, ProcessError::Io(io) if io.raw_os_error() == Some(libc::EPERM))
                && self.live_non_leader_members().is_empty()
            {
                return;
            }
            self.remember_error(error);
        }
    }

    fn signal_managed_group(&mut self, signal: i32) {
        if let Some(pgid) = self.managed_pgid {
            if let Err(error) = signal_process_group_raw(pgid, signal)
                && !matches!(&error, ProcessError::Io(io) if io.raw_os_error() == Some(libc::ESRCH))
            {
                #[cfg(target_os = "macos")]
                if self.leader_exited_unreaped
                    && matches!(&error, ProcessError::Io(io) if io.raw_os_error() == Some(libc::EPERM))
                    && self.live_non_leader_members().is_empty()
                {
                    return;
                }
                self.remember_error(error);
            }
        }
        // In cgroup mode, also deliver SIGTERM to any members that escaped the
        // process group via `setsid()`.
        if signal != libc::SIGKILL
            && self.cgroup_attached
            && let Some(path) = self.linux_cgroup_path.as_deref()
        {
            for pid in list_linux_cgroup_members(path, self.leader_pid) {
                if let Ok(raw) = libc::pid_t::try_from(pid) {
                    let _ = signal_pid_raw(raw, signal);
                }
            }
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
    /// When a managed process group (`ProcessGroupMode::NewProcessGroup` or
    /// `NewSession` with `ProcessSignalTarget::ProcessGroup`) is configured,
    /// the direct leader stays an unreaped zombie via `waitid(WNOWAIT)` until
    /// group cleanup finishes so its group ID cannot be reused while signaling.
    /// On cancellation or drop (or normal exit when
    /// [`OwnedProcessConfig::terminate_group_on_exit`] is `true`), live group
    /// members receive `SIGTERM`, the remaining `terminate_grace`, and `SIGKILL`
    /// before the leader is reaped and `kill(-pgid, 0)` is polled for `ESRCH`.
    /// Descendants that call `setsid()` leave a POSIX process group unless
    /// [`OwnedProcessConfig::with_linux_cgroup`] is enabled on Linux. Piped
    /// output must be drained concurrently by the caller.
    ///
    /// Note: macOS `waitid`/`proc_listpids` paths are cross-compiled; live
    /// execution coverage is tracked per platform receipt.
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
        if let Some(cgroup_path) = config.linux_cgroup_path.as_deref() {
            validate_linux_cgroup_dir(cgroup_path)?;
        }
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
        let shared = Arc::new(Mutex::new(ProcessState {
            linux_cgroup_path: config.linux_cgroup_path,
            ..ProcessState::default()
        }));
        let cleanup = Arc::clone(&shared);
        let cleanup_timer = timer.clone();
        let terminate_grace = config.terminate_grace;
        let terminate_group_on_exit = config.terminate_group_on_exit;
        region
            .defer_async(async move {
                drain_process(
                    cleanup,
                    cleanup_timer,
                    terminate_grace,
                    terminate_group_on_exit,
                )
                .await;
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
                | Err(
                    OwnedProcessError::Cancelled(_)
                    | OwnedProcessError::Join(JoinError::Cancelled(_)),
                ) => Err(OwnedProcessError::Cancelled(reason)),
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
        let pid_u32 = child.id().expect("new process has an OS identity");
        let leader_pid = libc::pid_t::try_from(pid_u32).ok();
        let managed_pgid = (child.configured_signal_target() == ProcessSignalTarget::ProcessGroup)
            .then(|| child.process_group_id())
            .flatten();
        if let (Some(path), Some(pid)) = (state.linux_cgroup_path.clone(), leader_pid) {
            match attach_linux_cgroup_pid(&path, pid) {
                Ok(()) => state.cgroup_attached = true,
                Err(error) => {
                    state.remember_error(error);
                    state.termination_requested = true;
                }
            }
        }
        state.leader_pid = leader_pid;
        state.managed_pgid = managed_pgid;
        state.child = Some(child);
        let child = state.child.as_mut().expect("process installed");
        Started {
            id: pid_u32,
            stdin: child.stdin(),
            stdout: child.stdout(),
            stderr: child.stderr(),
        }
    };
    if shared.lock().error.is_some() {
        drop(receipt);
        return;
    }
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
        let exited = {
            let mut state = shared.lock();
            if state.has_group_scope() {
                // Keep the leader as an unreaped zombie so its pgid stays
                // reserved until `drain_process` inspects or drains the group.
                state.poll_leader_exit_unreaped()
            } else {
                state.poll_reap()
            }
        };
        if exited {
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
    terminate_group_on_exit: bool,
) {
    let normal_exit_without_group_kill = {
        let mut state = shared.lock();
        if state.child.is_none() {
            return;
        }
        if !state.has_group_scope() {
            if state.poll_reap() {
                return;
            }
            state.termination_requested = true;
            if let Some(child) = state.child.as_mut() {
                drop(child.stdin.take());
            }
            state.signal(libc::SIGTERM);
            false
        } else {
            let leader_exited = state.poll_leader_exit_unreaped();
            if state.child.is_none() {
                // External waiter stole the child (ECHILD) or spawn failed.
                return;
            }
            let normal_exit = !state.termination_requested && leader_exited;
            if normal_exit && !terminate_group_on_exit {
                // Observe survivors while the zombie leader still reserves the
                // process-group ID, leaving intentional helpers running.
                state.surviving_group_members = state.live_non_leader_members();
                state.descendant_escape_possible = !state.cgroup_attached;
                true
            } else {
                if !normal_exit {
                    state.termination_requested = true;
                }
                if let Some(child) = state.child.as_mut() {
                    drop(child.stdin.take());
                }
                let leader_alive = !state.leader_exited_unreaped;
                let has_other_members = !state.live_non_leader_members().is_empty();
                if leader_alive || has_other_members {
                    state.signal_managed_group(libc::SIGTERM);
                    if leader_alive && state.managed_pgid.is_none() {
                        state.signal(libc::SIGTERM);
                    }
                }
                false
            }
        }
    };

    if normal_exit_without_group_kill {
        reap_leader_until_done(&shared, &timer, false).await;
        return;
    }

    // Phase 1: Grace period — wait for leader exit (without reaping when a
    // managed group/cgroup is active) and for every other member to exit
    // politely on SIGTERM.
    let deadline = timer.now() + grace;
    let mut needs_sigkill = false;
    loop {
        let done = {
            let mut state = shared.lock();
            if !state.has_group_scope() {
                state.poll_reap()
            } else {
                let leader_exited = state.poll_leader_exit_unreaped();
                if state.child.is_none() {
                    true
                } else {
                    leader_exited && state.live_non_leader_members().is_empty()
                }
            }
        };
        if done {
            break;
        }
        if timer.now() >= deadline {
            needs_sigkill = true;
            break;
        }
        process_delay(&timer, PROCESS_POLL_INTERVAL).await;
    }

    // Phase 2: SIGKILL escalation while the leader is still alive or held as
    // an unreaped zombie so its process-group ID cannot be reused.
    let mut cgroup_kill_used = false;
    if needs_sigkill {
        let (has_group_scope, cgroup_path) = {
            let mut state = shared.lock();
            if state.has_group_scope() {
                let leader_exited = state.poll_leader_exit_unreaped();
                let leader_alive = !leader_exited && state.child.is_some();
                let other_members = state.live_non_leader_members();
                let count = other_members.len() + usize::from(leader_alive);
                state.group_sigkill_count = count;
                if count > 0 {
                    state.signal_managed_group(libc::SIGKILL);
                    if leader_alive {
                        state.kill_direct_child();
                    }
                }
                let cgroup_path = state
                    .cgroup_attached
                    .then(|| state.linux_cgroup_path.clone())
                    .flatten();
                (true, cgroup_path)
            } else {
                if !state.poll_reap() {
                    state.group_sigkill_count = 1;
                    state.signal(libc::SIGKILL);
                    state.kill_direct_child();
                }
                (false, None)
            }
        };

        if let Some(path) = cgroup_path.as_deref() {
            match kill_linux_cgroup(path) {
                Ok(used_cgroup_kill) => cgroup_kill_used = used_cgroup_kill,
                Err(error) => shared.lock().remember_error(error),
            }
        }

        if has_group_scope {
            // Wait (bounded) for non-leader members to disappear while the
            // zombie leader still reserves the process-group ID.
            let quiesce_deadline = timer.now() + GROUP_SIGKILL_QUIESCE_CAP;
            loop {
                let remaining = {
                    let mut state = shared.lock();
                    let _ = state.poll_leader_exit_unreaped();
                    let remaining = state.live_non_leader_members();
                    if !remaining.is_empty() {
                        state.signal_managed_group(libc::SIGKILL);
                    }
                    remaining
                };
                if remaining.is_empty() {
                    break;
                }
                if let Some(path) = cgroup_path.as_deref() {
                    let _ = kill_linux_cgroup(path);
                }
                if timer.now() >= quiesce_deadline {
                    break;
                }
                process_delay(&timer, PROCESS_POLL_INTERVAL).await;
            }
        }
    }

    // Phase 3: Reap the direct leader (never return with an unreaped Child).
    reap_leader_until_done(&shared, &timer, needs_sigkill).await;

    // Phase 4: Poll `kill(-pgid, 0)` for `ESRCH` with a bounded cap and record
    // any still-live survivors and whether escape remained possible.
    let (managed_pgid, cgroup_attached) = {
        let state = shared.lock();
        (state.managed_pgid, state.cgroup_attached)
    };
    if let Some(pgid) = managed_pgid {
        let esrch_deadline = timer.now() + GROUP_ESRCH_CAP;
        let mut live_empty_since = None;
        loop {
            match probe_process_group_exists(pgid) {
                Ok(false) => break,
                Ok(true) => {
                    let live = shared.lock().live_members_after_reap();
                    if live.is_empty() {
                        let start = *live_empty_since.get_or_insert_with(|| timer.now());
                        if timer.now() >= start + GROUP_ZOMBIE_SETTLE_CAP {
                            break;
                        }
                    } else {
                        live_empty_since = None;
                    }
                }
                Err(error) => {
                    shared.lock().remember_error(error);
                    break;
                }
            }
            if timer.now() >= esrch_deadline {
                break;
            }
            process_delay(&timer, PROCESS_POLL_INTERVAL).await;
        }
    }

    let mut state = shared.lock();
    state.surviving_group_members = state.live_members_after_reap();
    state.descendant_escape_possible =
        !(cgroup_attached && cgroup_kill_used && state.surviving_group_members.is_empty());
}

async fn reap_leader_until_done(
    shared: &Arc<Mutex<ProcessState>>,
    timer: &TimerDriverHandle,
    escalated: bool,
) {
    loop {
        {
            let mut state = shared.lock();
            if state.poll_reap() {
                return;
            }
            if escalated {
                state.kill_direct_child();
            }
        }
        // No finite reap-attempt limit: returning with a live Child would
        // move ownership to its legacy Drop reaper and falsify region close.
        process_delay(timer, PROCESS_POLL_INTERVAL).await;
    }
}

async fn process_delay(timer: &TimerDriverHandle, duration: Duration) {
    let mut delay = std::pin::pin!(Sleep::with_timer_driver(
        timer.now() + duration,
        timer.clone()
    ));
    poll_fn(|task| delay.as_mut().poll_deadline(task)).await;
}

mod output;
pub use output::{OwnedOutput, OwnedOutputError, OwnedOutputTransfer, OwnedOutputTransferError};
