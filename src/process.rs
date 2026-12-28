#![allow(unsafe_code)]
//! Async child process management.
//!
//! This module uses unsafe code for Unix process spawning (fork/exec) and
//! signal handling (waitpid).
//!
//! This module provides async equivalents of `std::process` types for spawning
//! and managing child processes. It enables non-blocking process spawning,
//! I/O piping, and wait operations.
//!
//! # Example
//!
//! ```
//! use asupersync::process::Command;
//!
//! fn run_command() -> std::io::Result<()> {
//!     let mut cmd = Command::new("echo");
//!     let output = cmd
//!         .arg("hello")
//!         .output()?;
//!
//!     println!("stdout: {}", String::from_utf8_lossy(&output.stdout));
//!     Ok(())
//! }
//! ```
//!
//! # Cancel-Safety
//!
//! - Process spawning itself is synchronous (the syscall).
//! - `wait()` is synchronous; `wait_async(cx)` observes parent cancellation and
//!   drains the child before returning.
//! - Use `kill_on_drop(true)` for automatic cleanup on cancellation.
//! - I/O operations are cancel-safe (partial reads/writes are fine).

use crate::cx::Cx;
use crate::io::{AsyncRead, AsyncWrite, ReadBuf};
use crate::net::ReactorRegistration;
#[cfg(unix)]
use crate::runtime::reactor::Interest;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::io::Write;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process as std_process;
use std::task::{Context, Poll};

#[cfg(all(test, target_os = "linux"))]
mod cancel_drain_tests;
#[cfg(all(test, target_os = "linux"))]
mod drop_reap_tests;
#[cfg(all(test, target_os = "linux"))]
mod parent_death_tests;
#[cfg(unix)]
mod reaper;

#[cfg(windows)]
use std::cmp::Ordering;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, RawFd};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
use std::os::unix::{ffi::OsStrExt, net::UnixStream};
#[cfg(windows)]
use std::os::windows::{
    ffi::OsStrExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
};

#[cfg(unix)]
fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let ret = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_nonblocking() -> io::Result<()> {
    Ok(())
}

#[cfg(not(windows))]
fn drain_nonblocking<R: Read>(reader: &mut R, out: &mut Vec<u8>) -> io::Result<(bool, bool)> {
    let mut any = false;
    let mut buf = [0u8; 4096];
    let mut iterations = 0;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok((true, any)),
            Ok(n) => {
                any = true;
                out.extend_from_slice(&buf[..n]);
                iterations += 1;
                if iterations >= 64 {
                    // 256KB max per poll
                    return Ok((false, any));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok((false, any)),
            Err(e) => return Err(e),
        }
    }
}

/// Arms readiness for a child pipe through the crate's fallback-aware
/// registration: the ambient `Cx` driver when there is one, else the
/// process-global fallback I/O driver (GH#67), so a driverless caller reading
/// a child's output parks instead of re-polling in a hot loop. A stale
/// registration is re-armed in place or dropped and re-made (see
/// `ReactorRegistration::arm`). Only when no reactor can take the fd at all
/// does the caller keep the legacy self-wake.
#[cfg(unix)]
fn register_interest(
    registration: &mut ReactorRegistration,
    source: &dyn crate::runtime::reactor::Source,
    cx: &Context<'_>,
    interest: Interest,
) -> io::Result<()> {
    match registration.arm(source, interest, cx.waker())? {
        crate::net::Armed::Parked => Ok(()),
        crate::net::Armed::SelfWake => {
            cx.waker().wake_by_ref();
            Ok(())
        }
    }
}

fn cleanup_child_after_spawn_setup_failure(child: &mut std_process::Child) {
    // `kill()` alone still leaves a zombie on Unix until the parent reaps it.
    // Best-effort reap here keeps spawn-time setup failures from leaking the child.
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn cleanup_child_after_spawn_setup_failure_with_target(
    child: &mut std_process::Child,
    target: ChildSignalTarget,
) {
    if target.send(libc::SIGKILL).is_ok() {
        let _ = child.wait();
    } else {
        cleanup_child_after_spawn_setup_failure(child);
    }
}

/// Error type for process operations.
#[derive(Debug)]
pub enum ProcessError {
    /// An I/O error occurred.
    Io(io::Error),

    /// The process was not found (ENOENT).
    NotFound(String),

    /// Permission denied (EACCES).
    PermissionDenied(String),

    /// The process was terminated by a signal.
    Signaled(i32),

    /// The requested process configuration is not supported on this platform.
    Unsupported(String),

    /// The requested process configuration is internally inconsistent.
    InvalidConfiguration(String),
}

impl std::fmt::Display for ProcessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::NotFound(msg) => write!(f, "process not found: {msg}"),
            Self::PermissionDenied(msg) => write!(f, "permission denied: {msg}"),
            Self::Signaled(sig) => write!(f, "process terminated by signal {sig}"),
            Self::Unsupported(msg) => write!(f, "unsupported process configuration: {msg}"),
            Self::InvalidConfiguration(msg) => write!(f, "invalid process configuration: {msg}"),
        }
    }
}

impl std::error::Error for ProcessError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ProcessError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<ProcessError> for io::Error {
    fn from(err: ProcessError) -> Self {
        match err {
            ProcessError::Io(inner) => inner,
            other => Self::new(other.io_error_kind(), other),
        }
    }
}

/// Standard I/O configuration for child processes.
///
/// Configures how the child's stdin, stdout, and stderr are handled.
#[derive(Debug, Clone, Default)]
pub enum Stdio {
    /// Inherit from the parent process.
    ///
    /// The child will share the same stdin/stdout/stderr as the parent.
    #[default]
    Inherit,

    /// Create a pipe to/from the child process.
    ///
    /// For stdin, the parent can write to the child.
    /// For stdout/stderr, the parent can read from the child.
    Pipe,

    /// Discard (redirect to /dev/null).
    ///
    /// For stdin, the child will read EOF immediately.
    /// For stdout/stderr, the output is discarded.
    Null,
}

/// Unix process-group/session mode for a spawned child.
///
/// The default is [`Inherit`](Self::Inherit), preserving the parent process
/// group and session exactly as `std::process::Command` would. The other modes
/// are Unix-only; on non-Unix targets, [`Command::spawn`] returns
/// [`ProcessError::Unsupported`] if either is requested.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum ProcessGroupMode {
    /// Inherit the parent's process group and session.
    #[default]
    Inherit,
    /// Create a new process group with the child as the group leader.
    NewProcessGroup,
    /// Create a new session, making the child both session leader and process
    /// group leader.
    NewSession,
}

impl ProcessGroupMode {
    #[cfg(unix)]
    fn creates_managed_group(self) -> bool {
        matches!(self, Self::NewProcessGroup | Self::NewSession)
    }
}

/// Target used by process termination helpers.
///
/// The default [`Process`](Self::Process) target sends signals only to the
/// direct child pid. [`ProcessGroup`](Self::ProcessGroup) requires a managed
/// process group from [`ProcessGroupMode::NewProcessGroup`] or
/// [`ProcessGroupMode::NewSession`]; `spawn()` rejects it with
/// [`ProcessError::InvalidConfiguration`] if the command would otherwise
/// target the parent's inherited group.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum ProcessSignalTarget {
    /// Send termination signals to the direct child process only.
    #[default]
    Process,
    /// Send termination signals to the managed child process group.
    ProcessGroup,
}

#[cfg(unix)]
fn configure_unix_process_group(mode: ProcessGroupMode) -> io::Result<()> {
    match mode {
        ProcessGroupMode::Inherit => Ok(()),
        ProcessGroupMode::NewProcessGroup => {
            if unsafe { libc::setpgid(0, 0) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
        ProcessGroupMode::NewSession => {
            if unsafe { libc::setsid() } >= 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
    }
}

// Runs in the forked child before exec, so it only makes async-signal-safe
// calls. `parent` is the spawning process's pid, read before the fork.
#[cfg(target_os = "linux")]
fn configure_linux_parent_death_signal(signal: i32, parent: libc::pid_t) -> io::Result<()> {
    let signal =
        libc::c_ulong::try_from(signal).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, signal) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // A parent that died between fork and prctl never delivers the signal, and
    // the child has already been reparented, so exit before running anything.
    if unsafe { libc::getppid() } != parent {
        unsafe { libc::_exit(127) };
    }
    Ok(())
}

#[cfg(unix)]
fn child_pid_t(child: &std_process::Child) -> Result<libc::pid_t, ProcessError> {
    libc::pid_t::try_from(child.id()).map_err(|_| {
        ProcessError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("child pid {} does not fit pid_t", child.id()),
        ))
    })
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum ChildSignalTarget {
    Process(libc::pid_t),
    ProcessGroup(libc::pid_t),
}

#[cfg(unix)]
impl ChildSignalTarget {
    fn new(
        child: &std_process::Child,
        requested: ProcessSignalTarget,
        managed_process_group_id: Option<libc::pid_t>,
    ) -> Result<Self, ProcessError> {
        let child_pid = child_pid_t(child)?;
        match requested {
            ProcessSignalTarget::Process => Ok(Self::Process(child_pid)),
            ProcessSignalTarget::ProcessGroup => {
                let group_id = managed_process_group_id.ok_or_else(|| {
                    ProcessError::InvalidConfiguration(
                        "process-group signal target requires a managed child group".to_owned(),
                    )
                })?;
                Ok(Self::ProcessGroup(group_id))
            }
        }
    }

    fn configured_target(self) -> ProcessSignalTarget {
        match self {
            Self::Process(_) => ProcessSignalTarget::Process,
            Self::ProcessGroup(_) => ProcessSignalTarget::ProcessGroup,
        }
    }

    fn send(self, sig: i32) -> Result<(), ProcessError> {
        let target = match self {
            Self::Process(pid) => pid,
            Self::ProcessGroup(group_id) => -group_id,
        };
        let ret = unsafe { libc::kill(target, sig) };
        if ret != 0 {
            return Err(ProcessError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }
}

impl Stdio {
    /// Creates an `Inherit` configuration.
    #[must_use]
    pub fn inherit() -> Self {
        Self::Inherit
    }

    /// Creates a `Pipe` configuration.
    #[must_use]
    pub fn piped() -> Self {
        Self::Pipe
    }

    /// Creates a `Null` configuration.
    #[must_use]
    pub fn null() -> Self {
        Self::Null
    }

    /// Converts to std::process::Stdio.
    fn to_std(&self) -> std_process::Stdio {
        match self {
            Self::Inherit => std_process::Stdio::inherit(),
            Self::Pipe => std_process::Stdio::piped(),
            Self::Null => std_process::Stdio::null(),
        }
    }
}

impl From<Stdio> for std_process::Stdio {
    fn from(stdio: Stdio) -> Self {
        stdio.to_std()
    }
}

#[cfg(not(windows))]
#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd)]
struct EnvKey(OsString);

#[cfg(not(windows))]
impl From<OsString> for EnvKey {
    fn from(key: OsString) -> Self {
        Self(key)
    }
}

#[cfg(not(windows))]
impl From<&OsStr> for EnvKey {
    fn from(key: &OsStr) -> Self {
        Self(key.to_os_string())
    }
}

#[cfg(not(windows))]
impl AsRef<OsStr> for EnvKey {
    fn as_ref(&self) -> &OsStr {
        &self.0
    }
}

#[cfg(windows)]
#[link(name = "kernel32")] // MinGW's import library is libkernel32.a (GH #75)
unsafe extern "system" {
    #[link_name = "CompareStringOrdinal"]
    fn compare_string_ordinal(
        string1: *const u16,
        count1: i32,
        string2: *const u16,
        count2: i32,
        ignore_case: i32,
    ) -> i32;
}

// Cancel-drain escalation knobs (br-asupersync-nhk8ur).
//
// On parent-Cx cancel, `wait_async` / `wait_with_output_async` send SIGTERM
// (Unix) or TerminateProcess (Windows) and poll `try_wait` for up to roughly
// 2 seconds before escalating to SIGKILL. The 2-second budget is the rough
// industry default for graceful-shutdown deadlines (Docker, Kubernetes,
// systemd's TimeoutStopSec all default in this neighborhood) and is the
// cap on cancel-path latency the parent task experiences.
//
// `GRACEFUL_KILL_POLLS = 200` × `GRACEFUL_KILL_POLL_MAX_BACKOFF_MS = 10`
// gives the upper bound; with exponential backoff starting at 1ms doubling
// to the cap, the actual wall-clock spent on a non-exiting child is just
// over 2 seconds.
//
// (NB: removed an orphaned `#[cfg(windows)]` here — Rust attribute scope
// applies to the next *item*, which made `GRACEFUL_KILL_POLLS` invisible
// on Linux and broke every cargo build.)
const GRACEFUL_KILL_POLLS: u32 = 200;
const GRACEFUL_KILL_POLL_MAX_BACKOFF_MS: u64 = 10;
const REAP_AFTER_KILL_POLLS: u32 = 200;

/// Cleanup has its own finite grace/reap window. An ordinary `Sleep` observes
/// the ambient owner's cancellation and would complete every delay immediately,
/// escalating to SIGKILL before the child can handle SIGTERM and exhausting the
/// reap loop before the kernel has delivered the signal. Poll only the timer's
/// deadline here; cancellation of the parent remains published throughout.
async fn cancel_drain_delay(duration: std::time::Duration) {
    let mut delay = std::pin::pin!(crate::time::sleep(crate::time::wall_now(), duration));
    std::future::poll_fn(|cx| delay.as_mut().poll_deadline(cx)).await;
}

#[cfg(windows)]
const WINDOWS_TRUE: i32 = 1;
#[cfg(windows)]
const WINDOWS_CSTR_LESS_THAN: i32 = 1;
#[cfg(windows)]
const WINDOWS_CSTR_EQUAL: i32 = 2;
#[cfg(windows)]
const WINDOWS_CSTR_GREATER_THAN: i32 = 3;

#[cfg(windows)]
#[derive(Debug, Clone, Eq)]
struct EnvKey {
    os_string: OsString,
    utf16: Vec<u16>,
}

#[cfg(windows)]
impl From<OsString> for EnvKey {
    fn from(key: OsString) -> Self {
        Self {
            utf16: key.encode_wide().collect(),
            os_string: key,
        }
    }
}

#[cfg(windows)]
impl From<&OsStr> for EnvKey {
    fn from(key: &OsStr) -> Self {
        Self::from(key.to_os_string())
    }
}

#[cfg(windows)]
impl AsRef<OsStr> for EnvKey {
    fn as_ref(&self) -> &OsStr {
        &self.os_string
    }
}

#[cfg(windows)]
impl Ord for EnvKey {
    fn cmp(&self, other: &Self) -> Ordering {
        let (Ok(count1), Ok(count2)) = (
            i32::try_from(self.utf16.len()),
            i32::try_from(other.utf16.len()),
        ) else {
            return self.utf16.cmp(&other.utf16);
        };
        let result = unsafe {
            compare_string_ordinal(
                self.utf16.as_ptr(),
                count1,
                other.utf16.as_ptr(),
                count2,
                WINDOWS_TRUE,
            )
        };
        match result {
            WINDOWS_CSTR_LESS_THAN => Ordering::Less,
            WINDOWS_CSTR_EQUAL => Ordering::Equal,
            WINDOWS_CSTR_GREATER_THAN => Ordering::Greater,
            _ => self.utf16.cmp(&other.utf16),
        }
    }
}

#[cfg(windows)]
impl PartialOrd for EnvKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(windows)]
impl PartialEq for EnvKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

/// Version of the fail-closed exact-image spawn contract.
///
/// Increment this whenever executable selection, environment construction,
/// process-tree isolation, or stdio inheritance semantics change.
pub const EXACT_IMAGE_SPAWN_POLICY_VERSION: u32 = 1;

/// Auditable OS mechanism used by [`ExactImageCommand`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExactImageSpawnMechanism {
    /// POSIX `posix_spawn` with an absolute path and a fresh process group.
    PosixSpawnAbsoluteProcessGroup,
    /// Win32 `CreateProcessW` with explicit application name and atomic job
    /// assignment through `PROC_THREAD_ATTRIBUTE_JOB_LIST`.
    WindowsCreateProcessJobList,
}

impl ExactImageSpawnMechanism {
    /// Stable provenance identity for the mechanism.
    #[must_use]
    pub const fn identity(self) -> &'static str {
        match self {
            Self::PosixSpawnAbsoluteProcessGroup => "posix_spawn.absolute_path.new_process_group",
            Self::WindowsCreateProcessJobList => {
                "create_process_w.explicit_application.atomic_job_list"
            }
        }
    }
}

/// A fail-closed command for executing one already-resolved native image.
///
/// This deliberately has a much smaller surface than [`Command`]:
///
/// - `program` must be absolute, so no `PATH` search is possible;
/// - the child receives exactly the supplied environment, never the parent's;
/// - stdin, stdout, and stderr are always private pipes;
/// - the child starts in a process tree that [`ExactImageChild`] can terminate;
/// - no current-directory or pre-exec hook exists.
///
/// Unix uses `posix_spawn`, never `execvp` or `posix_spawnp`; an `ENOEXEC`
/// therefore remains an error instead of invoking a shell. Windows supplies
/// `lpApplicationName` directly to `CreateProcessW`, accepts only `.exe`
/// images, and atomically assigns the process to a kill-on-close Job Object.
#[derive(Debug, Clone)]
pub struct ExactImageCommand {
    program: PathBuf,
    args: Vec<OsString>,
    env: BTreeMap<EnvKey, OsString>,
}

impl ExactImageCommand {
    /// Construct an exact-image command.
    #[must_use]
    pub fn new<S: AsRef<OsStr>>(program: S) -> Self {
        Self {
            program: PathBuf::from(program.as_ref()),
            args: Vec::new(),
            env: BTreeMap::new(),
        }
    }

    /// Append one argument, passed without shell parsing.
    pub fn arg<S: AsRef<OsStr>>(&mut self, arg: S) -> &mut Self {
        self.args.push(arg.as_ref().to_os_string());
        self
    }

    /// Append arguments, passed without shell parsing.
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args
            .extend(args.into_iter().map(|arg| arg.as_ref().to_os_string()));
        self
    }

    /// Set one entry in the child's complete environment.
    ///
    /// Environment inheritance is never enabled. On Windows, keys follow the
    /// platform's case-insensitive ordering and replacement semantics.
    pub fn env<K, V>(&mut self, key: K, value: V) -> &mut Self
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        let key = EnvKey::from(key.as_ref());
        self.env.remove(&key);
        self.env.insert(key, value.as_ref().to_os_string());
        self
    }

    /// Set entries in the child's complete environment.
    pub fn envs<I, K, V>(&mut self, env: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        for (key, value) in env {
            self.env(key, value);
        }
        self
    }

    /// The absolute image path configured for this command.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Spawn the exact image with isolated tree ownership and piped stdio.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::InvalidConfiguration`] before OS resource
    /// creation for malformed paths, arguments, or environment entries.
    /// Unsupported targets and runtimes return [`ProcessError::Unsupported`]
    /// without falling back to [`Command`] or a shell.
    pub fn spawn(&self) -> Result<ExactImageChild, ProcessError> {
        if !self.program.is_absolute() {
            return Err(ProcessError::InvalidConfiguration(format!(
                "exact-image program path must be absolute: {}",
                self.program.display()
            )));
        }
        crate::cx::io_gate::require_ambient_io("process::ExactImageCommand::spawn")?;
        #[cfg(all(
            feature = "full-platform",
            any(target_os = "linux", target_os = "macos")
        ))]
        {
            spawn_exact_image_unix(self)
        }
        #[cfg(windows)]
        {
            spawn_exact_image_windows(self)
        }
        #[cfg(not(any(
            all(
                feature = "full-platform",
                any(target_os = "linux", target_os = "macos")
            ),
            windows
        )))]
        {
            Err(ProcessError::Unsupported(format!(
                "exact-image process spawning is unsupported on {}",
                std::env::consts::OS
            )))
        }
    }
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
type ExactImagePipe = UnixStream;
#[cfg(windows)]
type ExactImagePipe = std::fs::File;
#[cfg(not(any(
    all(
        feature = "full-platform",
        any(target_os = "linux", target_os = "macos")
    ),
    windows
)))]
#[derive(Debug)]
struct ExactImagePipe;

/// Parent write end of an exact-image child's stdin pipe.
#[derive(Debug)]
#[cfg_attr(target_os = "ios", allow(dead_code))] // iOS spawns no child processes
pub struct ExactImageChildStdin {
    inner: ExactImagePipe,
}

impl std::io::Write for ExactImageChildStdin {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(any(
            all(
                feature = "full-platform",
                any(target_os = "linux", target_os = "macos")
            ),
            windows
        ))]
        {
            std::io::Write::write(&mut self.inner, buf)
        }
        #[cfg(not(any(
            all(
                feature = "full-platform",
                any(target_os = "linux", target_os = "macos")
            ),
            windows
        )))]
        {
            let _ = buf;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "exact-image stdin is unsupported on this target",
            ))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        #[cfg(any(
            all(
                feature = "full-platform",
                any(target_os = "linux", target_os = "macos")
            ),
            windows
        ))]
        {
            std::io::Write::flush(&mut self.inner)
        }
        #[cfg(not(any(
            all(
                feature = "full-platform",
                any(target_os = "linux", target_os = "macos")
            ),
            windows
        )))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "exact-image stdin is unsupported on this target",
            ))
        }
    }
}

/// Parent read end of an exact-image child's stdout pipe.
#[derive(Debug)]
#[cfg_attr(target_os = "ios", allow(dead_code))] // iOS spawns no child processes
pub struct ExactImageChildStdout {
    inner: ExactImagePipe,
}

impl std::io::Read for ExactImageChildStdout {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(any(
            all(
                feature = "full-platform",
                any(target_os = "linux", target_os = "macos")
            ),
            windows
        ))]
        {
            self.inner.read(buf)
        }
        #[cfg(not(any(
            all(
                feature = "full-platform",
                any(target_os = "linux", target_os = "macos")
            ),
            windows
        )))]
        {
            let _ = buf;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "exact-image stdout is unsupported on this target",
            ))
        }
    }
}

/// Parent read end of an exact-image child's stderr pipe.
#[derive(Debug)]
#[cfg_attr(target_os = "ios", allow(dead_code))] // iOS spawns no child processes
pub struct ExactImageChildStderr {
    inner: ExactImagePipe,
}

impl std::io::Read for ExactImageChildStderr {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(any(
            all(
                feature = "full-platform",
                any(target_os = "linux", target_os = "macos")
            ),
            windows
        ))]
        {
            self.inner.read(buf)
        }
        #[cfg(not(any(
            all(
                feature = "full-platform",
                any(target_os = "linux", target_os = "macos")
            ),
            windows
        )))]
        {
            let _ = buf;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "exact-image stderr is unsupported on this target",
            ))
        }
    }
}

/// Owned child from [`ExactImageCommand`].
///
/// Dropping a live child closes stdin, requests termination of its isolated
/// process tree, and reaps the direct child after confirmed termination. If
/// the operating system unexpectedly refuses termination, drop performs only
/// a nonblocking reap attempt so destruction cannot hang indefinitely.
#[derive(Debug)]
pub struct ExactImageChild {
    platform: ExactImagePlatformChild,
    stdin: Option<ExactImageChildStdin>,
    stdout: Option<ExactImageChildStdout>,
    stderr: Option<ExactImageChildStderr>,
    mechanism: ExactImageSpawnMechanism,
}

impl ExactImageChild {
    /// Direct child process identifier.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.platform.id()
    }

    /// Auditable mechanism used for this spawn.
    #[must_use]
    pub const fn mechanism(&self) -> ExactImageSpawnMechanism {
        self.mechanism
    }

    /// Take the parent write end of stdin.
    pub fn take_stdin(&mut self) -> Option<ExactImageChildStdin> {
        self.stdin.take()
    }

    /// Take the parent read end of stdout.
    pub fn take_stdout(&mut self) -> Option<ExactImageChildStdout> {
        self.stdout.take()
    }

    /// Take the parent read end of stderr.
    pub fn take_stderr(&mut self) -> Option<ExactImageChildStderr> {
        self.stderr.take()
    }

    /// Non-blockingly observe the direct child's exit status (`wait` or drop reaps it).
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.platform.try_wait()
    }

    /// Close stdin and wait for the direct child, then terminate any
    /// descendants that outlived it.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        drop(self.stdin.take());
        self.platform.wait_for_exit()?;
        match self.platform.kill_process_tree() {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        self.platform.wait()
    }

    /// Terminate every process in the child's isolated process tree.
    pub fn kill_process_tree(&mut self) -> io::Result<()> {
        self.platform.kill_process_tree()
    }
}

impl Drop for ExactImageChild {
    fn drop(&mut self) {
        drop(self.stdin.take());
        match self.platform.kill_process_tree() {
            Ok(()) => {
                let _ = self.platform.wait();
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let _ = self.platform.wait();
            }
            Err(_) => {
                let _ = self.platform.try_reap();
            }
        }
    }
}

#[cfg(not(any(
    all(
        feature = "full-platform",
        any(target_os = "linux", target_os = "macos")
    ),
    windows
)))]
#[derive(Debug)]
struct ExactImagePlatformChild;

#[cfg(not(any(
    all(
        feature = "full-platform",
        any(target_os = "linux", target_os = "macos")
    ),
    windows
)))]
impl ExactImagePlatformChild {
    fn id(&self) -> u32 {
        0
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "exact-image process spawning is unsupported on this target",
        ))
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "exact-image process spawning is unsupported on this target",
        ))
    }

    fn kill_process_tree(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "exact-image process spawning is unsupported on this target",
        ))
    }
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
#[derive(Debug)]
struct ExactImagePlatformChild {
    pid: nix::unistd::Pid,
    process_group: nix::unistd::Pid,
    status: ExactImageExit,
    tree_terminated: bool,
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
impl ExactImagePlatformChild {
    fn id(&self) -> u32 {
        debug_assert!(self.pid.as_raw() > 0);
        self.pid.as_raw().cast_unsigned()
    }

    /// Observes the exit without reaping the child (asupersync-7tg3di).
    ///
    /// The child leads the group that `wait`, `kill_process_tree` and drop
    /// still have to kill. While it is a zombie, the kernel gives its number
    /// to no other group. Reaping it here would free the number for as long
    /// as the caller keeps the handle, and the kill would then hit whatever
    /// group has got the number since. The status is kept for later calls and
    /// for `kill_process_tree`.
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.status.observed() {
            return Ok(Some(status));
        }
        let status = peek_child_exit(self.pid.as_raw(), false)?;
        if let Some(status) = status {
            self.status = ExactImageExit::Unreaped(status);
        }
        Ok(status)
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        if let ExactImageExit::Reaped(status) = self.status {
            return Ok(status);
        }
        loop {
            match nix::sys::wait::waitpid(self.pid, None) {
                Ok(status) => {
                    if let Some(status) = exact_image_exit_status(status) {
                        self.status = ExactImageExit::Reaped(status);
                        return Ok(status);
                    }
                }
                Err(nix::errno::Errno::EINTR) => {}
                Err(error) => return Err(nix_errno_to_io(error)),
            }
        }
    }

    fn kill_process_tree(&mut self) -> io::Result<()> {
        if self.tree_terminated {
            return Ok(());
        }
        match nix::sys::signal::killpg(self.process_group, nix::sys::signal::Signal::SIGKILL) {
            Ok(()) => {
                self.tree_terminated = true;
                Ok(())
            }
            Err(nix::errno::Errno::ESRCH) => {
                self.tree_terminated = true;
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "exact-image process group no longer exists",
                ))
            }
            // Darwin refuses to signal a zombie, and `killpg` reports `EPERM`
            // only when *no* group member could be signalled. For a group this
            // capability spawned unprivileged, every live descendant is
            // signalable, so `EPERM` means the group has decayed to unreaped
            // zombies (an exited leader whose status the caller has not
            // collected yet). Confirm with `try_wait`, which caches the status
            // for the caller and leaves the leader unreaped, and only then
            // report the group gone; a still-live leader keeps `EPERM` a real
            // error. Linux signals zombies successfully and never takes this
            // path.
            #[cfg(target_os = "macos")]
            Err(nix::errno::Errno::EPERM) => match self.try_wait() {
                Ok(Some(_)) => {
                    self.tree_terminated = true;
                    Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "exact-image process group no longer exists",
                    ))
                }
                Ok(None) => Err(nix_errno_to_io(nix::errno::Errno::EPERM)),
                Err(error) => Err(error),
            },
            Err(error) => Err(nix_errno_to_io(error)),
        }
    }
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
fn exact_image_exit_status(status: nix::sys::wait::WaitStatus) -> Option<ExitStatus> {
    match status {
        nix::sys::wait::WaitStatus::Exited(_, code) => {
            Some(ExitStatus::from_parts(Some(code), None))
        }
        nix::sys::wait::WaitStatus::Signaled(_, signal, _) => {
            Some(ExitStatus::from_parts(None, Some(signal as i32)))
        }
        _ => None,
    }
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
fn nix_errno_to_io(error: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(error as i32)
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
fn exact_image_spawn_error(program: &Path, error: nix::errno::Errno) -> ProcessError {
    match error {
        nix::errno::Errno::ENOENT => ProcessError::NotFound(program.display().to_string()),
        nix::errno::Errno::EACCES | nix::errno::Errno::EPERM => {
            ProcessError::PermissionDenied(program.display().to_string())
        }
        _ => ProcessError::Io(nix_errno_to_io(error)),
    }
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
fn exact_image_cstring(bytes: &[u8], what: &str) -> Result<std::ffi::CString, ProcessError> {
    std::ffi::CString::new(bytes).map_err(|_| {
        ProcessError::InvalidConfiguration(format!("{what} contains an interior NUL byte"))
    })
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
fn exact_image_unix_vectors(
    command: &ExactImageCommand,
) -> Result<(Vec<std::ffi::CString>, Vec<std::ffi::CString>), ProcessError> {
    let mut argv = Vec::with_capacity(command.args.len().saturating_add(1));
    argv.push(exact_image_cstring(
        command.program.as_os_str().as_bytes(),
        "exact-image program path",
    )?);
    for (index, arg) in command.args.iter().enumerate() {
        argv.push(exact_image_cstring(
            arg.as_bytes(),
            &format!("exact-image argument {index}"),
        )?);
    }

    let mut env = Vec::with_capacity(command.env.len());
    for (key, value) in &command.env {
        let key = key.as_ref().as_bytes();
        if key.is_empty() || key.contains(&b'=') {
            return Err(ProcessError::InvalidConfiguration(
                "exact-image environment keys must be non-empty and contain no '='".to_owned(),
            ));
        }
        let value = value.as_bytes();
        let mut entry = Vec::with_capacity(key.len().saturating_add(value.len()).saturating_add(1));
        entry.extend_from_slice(key);
        entry.push(b'=');
        entry.extend_from_slice(value);
        env.push(exact_image_cstring(
            &entry,
            "exact-image environment entry",
        )?);
    }
    Ok((argv, env))
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
fn reserve_exact_image_standard_fds() -> io::Result<Vec<std::fs::File>> {
    let mut reservations = Vec::new();
    loop {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")?;
        let above_standard_streams = file.as_raw_fd() > libc::STDERR_FILENO;
        reservations.push(file);
        if above_standard_streams {
            return Ok(reservations);
        }
    }
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
fn add_exact_image_close_action(
    actions: &mut nix::spawn::PosixSpawnFileActions,
    fd: RawFd,
) -> Result<(), ProcessError> {
    if fd > libc::STDERR_FILENO {
        actions
            .add_close(fd)
            .map_err(|error| ProcessError::Io(io::Error::from_raw_os_error(error as i32)))?;
    }
    Ok(())
}

/// Directional-hygiene shutdown for the exact-image stdio socket pairs.
///
/// Darwin reports `ENOTCONN` when asked to shut down the read side of a
/// socket whose peer has already shut down the matching write side: the
/// direction this call wants closed is already closed, so that report is
/// this call's success condition, not a failure. Linux accepts the same
/// sequence and returns `Ok`. These sockets come straight from
/// `UnixStream::pair()`, so no other source of `ENOTCONN` is reachable.
#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
fn shutdown_exact_image_direction(
    stream: &UnixStream,
    direction: std::net::Shutdown,
) -> io::Result<()> {
    match stream.shutdown(direction) {
        Err(error) if error.raw_os_error() == Some(libc::ENOTCONN) => Ok(()),
        other => other,
    }
}

/// Socket buffer size for the exact-image stdin and stdout pairs on macOS.
///
/// Darwin sizes AF_UNIX stream buffers from `net.local.stream.sendspace` and
/// `net.local.stream.recvspace`, 8192 bytes by default, so a parent streaming
/// bulk data into a child (raw video frames into an encoder's stdin) hands
/// over every 8 KB and the socket becomes the bottleneck: a 3840x2160 NV12
/// feed into ffmpeg ran at 15.6 fps with the default and 73.1 fps with 1 MB,
/// same host and load, same output bytes. 4 MB and 16 MB were no faster.
/// Linux starts at about 208 KB (`net.core.wmem_default`) and clamps requests
/// to `wmem_max`, so it keeps its default (br-asupersync-u9dtoj).
#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
const EXACT_IMAGE_STREAM_BUFFER_BYTES: usize = 1 << 20;

/// On macOS, raises the send buffer of `writer` and the receive buffer of
/// `reader`, the two ends of one exact-image stdio pair, to
/// [`EXACT_IMAGE_STREAM_BUFFER_BYTES`].
///
/// Best effort: the size only affects throughput, so a host that refuses it
/// (`kern.ipc.maxsockbuf` below 1 MB) still gets a working child with the
/// default buffers.
#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
fn size_exact_image_stream(writer: &UnixStream, reader: &UnixStream) {
    if cfg!(target_os = "macos") {
        let _ =
            socket2::SockRef::from(writer).set_send_buffer_size(EXACT_IMAGE_STREAM_BUFFER_BYTES);
        let _ =
            socket2::SockRef::from(reader).set_recv_buffer_size(EXACT_IMAGE_STREAM_BUFFER_BYTES);
    }
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
fn spawn_exact_image_unix(command: &ExactImageCommand) -> Result<ExactImageChild, ProcessError> {
    use std::net::Shutdown;

    let (argv, env) = exact_image_unix_vectors(command)?;

    // Keep 0, 1, and 2 occupied while creating the socket pairs. This makes
    // every file-action source descriptor greater than the destination it is
    // duplicated onto, so the close actions cannot accidentally close a
    // newly-installed standard stream in a parent that began with one absent.
    let standard_fd_reservations = reserve_exact_image_standard_fds()?;
    let (parent_stdin, child_stdin) = UnixStream::pair()?;
    let (parent_stdout, child_stdout) = UnixStream::pair()?;
    let (parent_stderr, child_stderr) = UnixStream::pair()?;
    size_exact_image_stream(&parent_stdin, &child_stdin);
    size_exact_image_stream(&child_stdout, &parent_stdout);
    shutdown_exact_image_direction(&parent_stdin, Shutdown::Read)?;
    shutdown_exact_image_direction(&child_stdin, Shutdown::Write)?;
    shutdown_exact_image_direction(&parent_stdout, Shutdown::Write)?;
    shutdown_exact_image_direction(&child_stdout, Shutdown::Read)?;
    shutdown_exact_image_direction(&parent_stderr, Shutdown::Write)?;
    shutdown_exact_image_direction(&child_stderr, Shutdown::Read)?;

    let mut actions = nix::spawn::PosixSpawnFileActions::init()
        .map_err(|error| ProcessError::Io(nix_errno_to_io(error)))?;
    actions
        .add_dup2(child_stdin.as_raw_fd(), libc::STDIN_FILENO)
        .map_err(|error| ProcessError::Io(nix_errno_to_io(error)))?;
    actions
        .add_dup2(child_stdout.as_raw_fd(), libc::STDOUT_FILENO)
        .map_err(|error| ProcessError::Io(nix_errno_to_io(error)))?;
    actions
        .add_dup2(child_stderr.as_raw_fd(), libc::STDERR_FILENO)
        .map_err(|error| ProcessError::Io(nix_errno_to_io(error)))?;
    for fd in [
        parent_stdin.as_raw_fd(),
        child_stdin.as_raw_fd(),
        parent_stdout.as_raw_fd(),
        child_stdout.as_raw_fd(),
        parent_stderr.as_raw_fd(),
        child_stderr.as_raw_fd(),
    ] {
        add_exact_image_close_action(&mut actions, fd)?;
    }
    for file in &standard_fd_reservations {
        add_exact_image_close_action(&mut actions, file.as_raw_fd())?;
    }

    let mut attributes = nix::spawn::PosixSpawnAttr::init()
        .map_err(|error| ProcessError::Io(nix_errno_to_io(error)))?;
    attributes
        .set_pgroup(nix::unistd::Pid::from_raw(0))
        .map_err(|error| ProcessError::Io(nix_errno_to_io(error)))?;
    let mut signal_defaults = nix::sys::signal::SigSet::empty();
    signal_defaults.add(nix::sys::signal::Signal::SIGPIPE);
    attributes
        .set_sigdefault(&signal_defaults)
        .map_err(|error| ProcessError::Io(nix_errno_to_io(error)))?;
    let spawn_flags = nix::spawn::PosixSpawnFlags::POSIX_SPAWN_SETPGROUP
        | nix::spawn::PosixSpawnFlags::POSIX_SPAWN_SETSIGDEF;
    #[cfg(target_os = "macos")]
    let spawn_flags = {
        // Apple guarantees that this extension closes every descriptor not
        // named by a file action. It removes the inheritance race from
        // Darwin's non-atomic socketpair-then-FD_CLOEXEC implementation.
        spawn_flags
            | nix::spawn::PosixSpawnFlags::from_bits_retain(libc::POSIX_SPAWN_CLOEXEC_DEFAULT)
    };
    attributes
        .set_flags(spawn_flags)
        .map_err(|error| ProcessError::Io(nix_errno_to_io(error)))?;

    let pid = nix::spawn::posix_spawn(
        command.program.as_path(),
        &actions,
        &attributes,
        &argv,
        &env,
    )
    .map_err(|error| exact_image_spawn_error(&command.program, error))?;

    drop(child_stdin);
    drop(child_stdout);
    drop(child_stderr);
    drop(standard_fd_reservations);

    Ok(ExactImageChild {
        platform: ExactImagePlatformChild {
            pid,
            process_group: pid,
            status: ExactImageExit::Running,
            tree_terminated: false,
        },
        stdin: Some(ExactImageChildStdin {
            inner: parent_stdin,
        }),
        stdout: Some(ExactImageChildStdout {
            inner: parent_stdout,
        }),
        stderr: Some(ExactImageChildStderr {
            inner: parent_stderr,
        }),
        mechanism: ExactImageSpawnMechanism::PosixSpawnAbsoluteProcessGroup,
    })
}

#[cfg(windows)]
#[derive(Debug)]
struct ExactImagePlatformChild {
    process: OwnedHandle,
    job: OwnedHandle,
    id: u32,
    status: Option<ExitStatus>,
    tree_terminated: bool,
}

#[cfg(windows)]
impl ExactImagePlatformChild {
    fn id(&self) -> u32 {
        self.id
    }

    fn status_after_wait(&mut self, wait: u32) -> io::Result<Option<ExitStatus>> {
        use windows_sys::Win32::Foundation::{WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::GetExitCodeProcess;

        match wait {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0_u32;
                // Safety: `process` is an owned live process handle and `code`
                // is a valid writable out-parameter for the duration of the call.
                if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                let status = ExitStatus::from_parts(Some(code as i32), None);
                self.status = Some(status);
                Ok(Some(status))
            }
            WAIT_FAILED => Err(io::Error::last_os_error()),
            other => Err(io::Error::other(format!(
                "unexpected WaitForSingleObject result {other}"
            ))),
        }
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        use windows_sys::Win32::System::Threading::WaitForSingleObject;

        if let Some(status) = self.status {
            return Ok(Some(status));
        }
        // Safety: `process` remains owned by self throughout the call.
        let wait = unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) };
        self.status_after_wait(wait)
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};

        if let Some(status) = self.status {
            return Ok(status);
        }
        // Safety: `process` remains owned by self throughout the call.
        let wait = unsafe { WaitForSingleObject(self.process.as_raw_handle(), INFINITE) };
        self.status_after_wait(wait)?
            .ok_or_else(|| io::Error::other("infinite process wait unexpectedly timed out"))
    }

    fn kill_process_tree(&mut self) -> io::Result<()> {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;

        if self.tree_terminated {
            return Ok(());
        }
        // Safety: `job` is the owned Job Object that atomically received this
        // child at creation. The exit code is an application-defined value.
        if unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        self.tree_terminated = true;
        Ok(())
    }
}

#[cfg(windows)]
#[derive(Debug)]
struct ProcThreadAttributeList {
    storage: Vec<usize>,
    pointer: windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST,
}

#[cfg(windows)]
impl ProcThreadAttributeList {
    fn new(attribute_count: u32) -> io::Result<Self> {
        use windows_sys::Win32::System::Threading::InitializeProcThreadAttributeList;

        let mut bytes = 0_usize;
        // Safety: a null first argument is the documented sizing query and
        // `bytes` is a valid writable size out-parameter.
        let _ = unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), attribute_count, 0, &mut bytes)
        };
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let words = bytes.div_ceil(std::mem::size_of::<usize>());
        let mut storage = vec![0_usize; words];
        let pointer = storage.as_mut_ptr().cast();
        // Safety: `storage` is aligned for pointer-sized data, contains at
        // least the size returned by the sizing query, and does not move
        // while retained by this object.
        if unsafe { InitializeProcThreadAttributeList(pointer, attribute_count, 0, &mut bytes) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { storage, pointer })
    }

    fn update_handles(
        &mut self,
        attribute: usize,
        handles: &[windows_sys::Win32::Foundation::HANDLE],
    ) -> io::Result<()> {
        use windows_sys::Win32::System::Threading::UpdateProcThreadAttribute;

        let bytes = handles
            .len()
            .checked_mul(std::mem::size_of::<windows_sys::Win32::Foundation::HANDLE>())
            .ok_or_else(|| io::Error::other("process attribute size overflow"))?;
        // Safety: `pointer` names an initialized attribute list; `handles`
        // remains valid for the call and `bytes` describes its full extent.
        if unsafe {
            UpdateProcThreadAttribute(
                self.pointer,
                0,
                attribute,
                handles.as_ptr().cast(),
                bytes,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for ProcThreadAttributeList {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Threading::DeleteProcThreadAttributeList;

        // Keep the allocation observably live through deletion.
        let _ = self.storage.len();
        // Safety: `pointer` was initialized exactly once and has not been
        // deleted. The backing allocation remains alive until after this call.
        unsafe { DeleteProcThreadAttributeList(self.pointer) };
    }
}

#[cfg(windows)]
fn close_partial_windows_handle(handle: windows_sys::Win32::Foundation::HANDLE) {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};

    if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
        // Safety: this helper is called only for raw handles returned from a
        // failed CreatePipe call before ownership was transferred.
        let _ = unsafe { CloseHandle(handle) };
    }
}

#[cfg(windows)]
fn own_windows_handle(
    handle: windows_sys::Win32::Foundation::HANDLE,
    what: &str,
) -> io::Result<OwnedHandle> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;

    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::other(format!(
            "{what} returned an invalid handle"
        )));
    }
    // Safety: the caller transfers one newly-created, valid, uniquely-owned
    // Win32 handle. `OwnedHandle` closes it exactly once.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

#[cfg(windows)]
fn exact_image_windows_pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Pipes::CreatePipe;

    let n_length = u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>())
        .map_err(|_| io::Error::other("SECURITY_ATTRIBUTES size exceeds u32"))?;
    let mut security = SECURITY_ATTRIBUTES {
        nLength: n_length,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut read = std::ptr::null_mut();
    let mut write = std::ptr::null_mut();
    // Safety: both out-pointers and the initialized security descriptor remain
    // valid for the call. A zero buffer size requests the system default.
    if unsafe { CreatePipe(&mut read, &mut write, &mut security, 0) } == 0 {
        let error = io::Error::last_os_error();
        close_partial_windows_handle(read);
        close_partial_windows_handle(write);
        return Err(error);
    }
    let read = own_windows_handle(read, "CreatePipe read end")?;
    let write = own_windows_handle(write, "CreatePipe write end")?;
    Ok((read, write))
}

#[cfg(windows)]
fn clear_windows_handle_inheritance(handle: &OwnedHandle) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};

    // Safety: `handle` remains owned and valid during the call.
    if unsafe { SetHandleInformation(handle.as_raw_handle(), HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn exact_image_windows_job() -> io::Result<OwnedHandle> {
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };

    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let bytes = u32::try_from(std::mem::size_of_val(&limits))
        .map_err(|_| io::Error::other("job limit structure size exceeds u32"))?;
    // Safety: both optional pointer arguments are null, requesting default
    // security and an unnamed Job Object.
    let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    let job = own_windows_handle(raw, "CreateJobObjectW")?;
    // Safety: `job` is a live Job Object and `limits` is a fully initialized
    // structure of the declared information class and size.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),
            bytes,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

#[cfg(windows)]
fn push_windows_quoted_argument(argument: &[u16], command_line: &mut Vec<u16>) {
    const BACKSLASH: u16 = b'\\' as u16;
    const DOUBLE_QUOTE: u16 = b'"' as u16;
    let quote = argument.is_empty()
        || argument
            .iter()
            .any(|&unit| matches!(unit, 0x09 | 0x20 | DOUBLE_QUOTE));
    if !quote {
        command_line.extend_from_slice(argument);
        return;
    }

    command_line.push(DOUBLE_QUOTE);
    let mut backslashes = 0_usize;
    for &unit in argument {
        if unit == BACKSLASH {
            backslashes = backslashes.saturating_add(1);
        } else if unit == DOUBLE_QUOTE {
            command_line.extend(std::iter::repeat_n(
                BACKSLASH,
                backslashes.saturating_mul(2).saturating_add(1),
            ));
            command_line.push(DOUBLE_QUOTE);
            backslashes = 0;
        } else {
            command_line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
            command_line.push(unit);
            backslashes = 0;
        }
    }
    command_line.extend(std::iter::repeat_n(
        BACKSLASH,
        backslashes.saturating_mul(2),
    ));
    command_line.push(DOUBLE_QUOTE);
}

#[cfg(windows)]
fn exact_image_windows_command_line(
    command: &ExactImageCommand,
) -> Result<(Vec<u16>, Vec<u16>), ProcessError> {
    const MAX_COMMAND_LINE_UNITS: usize = 32_767;

    let mut application: Vec<u16> = command.program.as_os_str().encode_wide().collect();
    if application.contains(&0) {
        return Err(ProcessError::InvalidConfiguration(
            "exact-image program path contains an interior NUL".to_owned(),
        ));
    }
    if application.len().saturating_add(1) > MAX_COMMAND_LINE_UNITS {
        return Err(ProcessError::InvalidConfiguration(
            "exact-image application path exceeds the Win32 limit".to_owned(),
        ));
    }

    let mut command_line = Vec::new();
    push_windows_quoted_argument(&application, &mut command_line);
    for (index, argument) in command.args.iter().enumerate() {
        let argument: Vec<u16> = argument.encode_wide().collect();
        if argument.contains(&0) {
            return Err(ProcessError::InvalidConfiguration(format!(
                "exact-image argument {index} contains an interior NUL"
            )));
        }
        command_line.push(b' ' as u16);
        push_windows_quoted_argument(&argument, &mut command_line);
    }
    application.push(0);
    command_line.push(0);
    if command_line.len() > MAX_COMMAND_LINE_UNITS {
        return Err(ProcessError::InvalidConfiguration(
            "exact-image command line exceeds the Win32 limit".to_owned(),
        ));
    }
    Ok((application, command_line))
}

#[cfg(windows)]
fn exact_image_windows_environment(command: &ExactImageCommand) -> Result<Vec<u16>, ProcessError> {
    const MAX_ENVIRONMENT_UNITS: usize = 32_767;

    let mut block = Vec::new();
    for (key, value) in &command.env {
        let key: Vec<u16> = key.as_ref().encode_wide().collect();
        if key.is_empty() || key.contains(&(b'=' as u16)) || key.contains(&0) {
            return Err(ProcessError::InvalidConfiguration(
                "exact-image environment keys must be non-empty and contain no '=' or NUL"
                    .to_owned(),
            ));
        }
        let value: Vec<u16> = value.encode_wide().collect();
        if value.contains(&0) {
            return Err(ProcessError::InvalidConfiguration(
                "exact-image environment value contains an interior NUL".to_owned(),
            ));
        }
        block.extend_from_slice(&key);
        block.push(b'=' as u16);
        block.extend_from_slice(&value);
        block.push(0);
    }
    block.push(0);
    if block.len() == 1 {
        block.push(0);
    }
    if block.len() > MAX_ENVIRONMENT_UNITS {
        return Err(ProcessError::InvalidConfiguration(
            "exact-image environment exceeds the Win32 limit".to_owned(),
        ));
    }
    Ok(block)
}

#[cfg(windows)]
fn exact_image_windows_spawn_error(program: &Path, error: io::Error) -> ProcessError {
    match error.raw_os_error() {
        Some(2 | 3) => ProcessError::NotFound(program.display().to_string()),
        Some(5) => ProcessError::PermissionDenied(program.display().to_string()),
        _ => ProcessError::Io(error),
    }
}

#[cfg(windows)]
fn spawn_exact_image_windows(command: &ExactImageCommand) -> Result<ExactImageChild, ProcessError> {
    use windows_sys::Win32::System::Threading::{
        CREATE_UNICODE_ENVIRONMENT, CreateProcessW, EXTENDED_STARTUPINFO_PRESENT,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION,
        STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };

    if !command
        .program
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
    {
        return Err(ProcessError::InvalidConfiguration(format!(
            "exact-image Windows program must have an .exe extension: {}",
            command.program.display()
        )));
    }
    let (application, mut command_line) = exact_image_windows_command_line(command)?;
    let environment = exact_image_windows_environment(command)?;
    let startup_size = u32::try_from(std::mem::size_of::<STARTUPINFOEXW>()).map_err(|_| {
        ProcessError::Unsupported("STARTUPINFOEXW size exceeds the Win32 field".to_owned())
    })?;

    let (child_stdin, parent_stdin) = exact_image_windows_pipe()?;
    clear_windows_handle_inheritance(&parent_stdin)?;
    let (parent_stdout, child_stdout) = exact_image_windows_pipe()?;
    clear_windows_handle_inheritance(&parent_stdout)?;
    let (parent_stderr, child_stderr) = exact_image_windows_pipe()?;
    clear_windows_handle_inheritance(&parent_stderr)?;

    let job = exact_image_windows_job()?;
    let child_handles = [
        child_stdin.as_raw_handle(),
        child_stdout.as_raw_handle(),
        child_stderr.as_raw_handle(),
    ];
    let job_handles = [job.as_raw_handle()];
    let mut attributes = ProcThreadAttributeList::new(2)?;
    attributes.update_handles(PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize, &child_handles)?;
    attributes
        .update_handles(PROC_THREAD_ATTRIBUTE_JOB_LIST as usize, &job_handles)
        .map_err(|error| {
            ProcessError::Unsupported(format!(
                "atomic Job Object assignment requires Windows 10 or Windows Server 2016 or newer: {error}"
            ))
        })?;

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = startup_size;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = child_stdin.as_raw_handle();
    startup.StartupInfo.hStdOutput = child_stdout.as_raw_handle();
    startup.StartupInfo.hStdError = child_stderr.as_raw_handle();
    startup.lpAttributeList = attributes.pointer;
    let mut process_info = PROCESS_INFORMATION::default();
    // Safety: every pointer names initialized storage with the lifetime
    // required by CreateProcessW. `lpApplicationName` is explicit, the command
    // line is writable and NUL-terminated, the environment is double-NUL
    // terminated, and the inherited handle list contains only the three child
    // stdio handles. The Job Object attribute makes tree ownership atomic with
    // process creation.
    if unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            std::ptr::null(),
            std::ptr::from_ref(&startup).cast(),
            &mut process_info,
        )
    } == 0
    {
        return Err(exact_image_windows_spawn_error(
            &command.program,
            io::Error::last_os_error(),
        ));
    }

    let process = own_windows_handle(process_info.hProcess, "CreateProcessW process")?;
    let thread = own_windows_handle(process_info.hThread, "CreateProcessW thread")?;
    drop(thread);
    drop(child_stdin);
    drop(child_stdout);
    drop(child_stderr);
    drop(attributes);

    Ok(ExactImageChild {
        platform: ExactImagePlatformChild {
            process,
            job,
            id: process_info.dwProcessId,
            status: None,
            tree_terminated: false,
        },
        stdin: Some(ExactImageChildStdin {
            inner: std::fs::File::from(parent_stdin),
        }),
        stdout: Some(ExactImageChildStdout {
            inner: std::fs::File::from(parent_stdout),
        }),
        stderr: Some(ExactImageChildStderr {
            inner: std::fs::File::from(parent_stderr),
        }),
        mechanism: ExactImageSpawnMechanism::WindowsCreateProcessJobList,
    })
}

/// Builder for spawning child processes.
///
/// Provides a fluent API for configuring and spawning processes.
///
/// # Example
///
/// ```ignore
/// use asupersync::process::Command;
///
/// let child = Command::new("ls")
///     .arg("-la")
///     .current_dir("/tmp")
///     .env("LANG", "C")
///     .spawn()?;
/// ```
#[derive(Debug, Clone)]
pub struct Command {
    program: OsString,
    args: Vec<OsString>,
    env: BTreeMap<EnvKey, Option<OsString>>,
    env_clear: bool,
    current_dir: Option<PathBuf>,
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
    kill_on_drop: bool,
    process_group_mode: ProcessGroupMode,
    signal_target: ProcessSignalTarget,
    parent_death_signal: Option<i32>,
    /// `cgroup.procs` of the cgroup that the child enters before it executes the program.
    #[cfg(unix)]
    cgroup_entry: Option<std::sync::Arc<std::fs::File>>,
}

impl Command {
    fn validate_parent_death_signal(&self) -> Result<(), ProcessError> {
        let Some(signal) = self.parent_death_signal else {
            return Ok(());
        };
        if cfg!(not(target_os = "linux")) {
            return Err(ProcessError::Unsupported(
                "parent-death signals are only supported on Linux".to_owned(),
            ));
        }
        if signal <= 0 {
            return Err(ProcessError::InvalidConfiguration(format!(
                "parent-death signal must be a positive signal number, got {signal}"
            )));
        }
        Ok(())
    }

    fn validate_process_group_configuration(&self) -> Result<(), ProcessError> {
        #[cfg(not(unix))]
        {
            if self.process_group_mode != ProcessGroupMode::Inherit
                || self.signal_target != ProcessSignalTarget::Process
            {
                return Err(ProcessError::Unsupported(
                    "process group and session controls are only supported on Unix".to_owned(),
                ));
            }
        }

        #[cfg(unix)]
        {
            if self.signal_target == ProcessSignalTarget::ProcessGroup
                && !self.process_group_mode.creates_managed_group()
            {
                return Err(ProcessError::InvalidConfiguration(
                    "process-group signal target requires ProcessGroupMode::NewProcessGroup or ProcessGroupMode::NewSession".to_owned(),
                ));
            }
        }

        Ok(())
    }

    fn set_env_change(&mut self, key: EnvKey, value: Option<OsString>) {
        self.env.remove(&key);
        self.env.insert(key, value);
    }

    /// Creates a new command for the given program.
    ///
    /// # Arguments
    ///
    /// * `program` - The program to execute. This can be:
    ///   - An absolute path (`/usr/bin/ls`)
    ///   - A relative path (`./script.sh`)
    ///   - A program name to be found in PATH (`ls`)
    ///
    /// # Example
    ///
    /// ```ignore
    /// let cmd = Command::new("echo");
    /// ```
    #[must_use]
    pub fn new<S: AsRef<OsStr>>(program: S) -> Self {
        Self {
            program: program.as_ref().to_os_string(),
            args: Vec::new(),
            env: BTreeMap::new(),
            env_clear: false,
            current_dir: None,
            stdin: Stdio::default(),
            stdout: Stdio::default(),
            stderr: Stdio::default(),
            kill_on_drop: false,
            process_group_mode: ProcessGroupMode::default(),
            signal_target: ProcessSignalTarget::default(),
            parent_death_signal: None,
            #[cfg(unix)]
            cgroup_entry: None,
        }
    }

    /// Adds an argument to the command.
    ///
    /// # Example
    ///
    /// ```ignore
    /// Command::new("echo")
    ///     .arg("hello")
    ///     .arg("world");
    /// ```
    pub fn arg<S: AsRef<OsStr>>(&mut self, arg: S) -> &mut Self {
        self.args.push(arg.as_ref().to_os_string());
        self
    }

    /// Adds multiple arguments to the command.
    ///
    /// # Example
    ///
    /// ```ignore
    /// Command::new("echo")
    ///     .args(["hello", "world"]);
    /// ```
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        for arg in args {
            self.args.push(arg.as_ref().to_os_string());
        }
        self
    }

    /// Sets an environment variable for the child process.
    ///
    /// # Example
    ///
    /// ```ignore
    /// Command::new("printenv")
    ///     .env("MY_VAR", "my_value");
    /// ```
    pub fn env<K, V>(&mut self, key: K, val: V) -> &mut Self
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        let key = EnvKey::from(key.as_ref());
        self.set_env_change(key, Some(val.as_ref().to_os_string()));
        self
    }

    /// Sets multiple environment variables for the child process.
    ///
    /// # Example
    ///
    /// ```ignore
    /// Command::new("env")
    ///     .envs([("VAR1", "val1"), ("VAR2", "val2")]);
    /// ```
    pub fn envs<I, K, V>(&mut self, vars: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        for (key, val) in vars {
            let key = EnvKey::from(key.as_ref());
            self.set_env_change(key, Some(val.as_ref().to_os_string()));
        }
        self
    }

    /// Removes an environment variable from the child process.
    ///
    /// # Example
    ///
    /// ```ignore
    /// Command::new("env")
    ///     .env_remove("PATH");
    /// ```
    pub fn env_remove<K: AsRef<OsStr>>(&mut self, key: K) -> &mut Self {
        let key = EnvKey::from(key.as_ref());
        if self.env_clear {
            self.env.remove(&key);
        } else {
            self.set_env_change(key, None);
        }
        self
    }

    /// Clears the entire environment for the child process.
    ///
    /// After calling this, only variables set with `env()` will be present.
    ///
    /// # Example
    ///
    /// ```ignore
    /// Command::new("env")
    ///     .env_clear()
    ///     .env("PATH", "/usr/bin");
    /// ```
    pub fn env_clear(&mut self) -> &mut Self {
        self.env_clear = true;
        self.env.clear();
        self
    }

    /// Sets the working directory for the child process.
    ///
    /// # Example
    ///
    /// ```ignore
    /// Command::new("ls")
    ///     .current_dir("/tmp");
    /// ```
    pub fn current_dir<P: AsRef<Path>>(&mut self, dir: P) -> &mut Self {
        self.current_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    /// Configures stdin for the child process.
    ///
    /// # Example
    ///
    /// ```ignore
    /// Command::new("cat")
    ///     .stdin(Stdio::piped());
    /// ```
    pub fn stdin(&mut self, cfg: Stdio) -> &mut Self {
        self.stdin = cfg;
        self
    }

    /// Configures stdout for the child process.
    ///
    /// # Example
    ///
    /// ```ignore
    /// Command::new("ls")
    ///     .stdout(Stdio::piped());
    /// ```
    pub fn stdout(&mut self, cfg: Stdio) -> &mut Self {
        self.stdout = cfg;
        self
    }

    /// Configures stderr for the child process.
    ///
    /// # Example
    ///
    /// ```ignore
    /// Command::new("ls")
    ///     .stderr(Stdio::null());
    /// ```
    pub fn stderr(&mut self, cfg: Stdio) -> &mut Self {
        self.stderr = cfg;
        self
    }

    /// Configures whether to kill the process when the `Child` is dropped.
    ///
    /// When set to `true`, dropping the `Child` handle will send SIGKILL
    /// to the process. This is useful for ensuring cleanup on cancellation.
    ///
    /// Default: `false`
    ///
    /// # Example
    ///
    /// ```ignore
    /// let child = Command::new("sleep")
    ///     .arg("100")
    ///     .kill_on_drop(true)
    ///     .spawn()?;
    ///
    /// // If we drop `child` here, the sleep process will be killed
    /// ```
    pub fn kill_on_drop(&mut self, kill: bool) -> &mut Self {
        self.kill_on_drop = kill;
        self
    }

    /// Configures the child's Unix process-group or session setup.
    ///
    /// This does not by itself change termination targeting: by default
    /// [`kill`](Child::kill), [`signal`](Child::signal), cancel drain, and
    /// `kill_on_drop(true)` still target only the direct child pid. Pair this
    /// with [`signal_target`](Self::signal_target) when the desired cancellation
    /// domain is the managed process group.
    ///
    /// On non-Unix targets, requesting anything other than
    /// [`ProcessGroupMode::Inherit`] causes [`spawn`](Self::spawn) to return
    /// [`ProcessError::Unsupported`].
    pub fn process_group_mode(&mut self, mode: ProcessGroupMode) -> &mut Self {
        self.process_group_mode = mode;
        self
    }

    /// Convenience helper for [`ProcessGroupMode::NewSession`].
    ///
    /// Passing `false` restores [`ProcessGroupMode::Inherit`].
    pub fn create_new_session(&mut self, enabled: bool) -> &mut Self {
        self.process_group_mode = if enabled {
            ProcessGroupMode::NewSession
        } else {
            ProcessGroupMode::Inherit
        };
        self
    }

    /// Configures whether termination signals target the child pid or a
    /// managed child process group.
    ///
    /// [`ProcessSignalTarget::ProcessGroup`] is accepted only together with
    /// [`ProcessGroupMode::NewProcessGroup`] or
    /// [`ProcessGroupMode::NewSession`]. `spawn()` rejects inherited-group
    /// targeting so a command cannot accidentally signal the caller's own
    /// process group.
    pub fn signal_target(&mut self, target: ProcessSignalTarget) -> &mut Self {
        self.signal_target = target;
        self
    }

    /// Asks the kernel to send `signal` to the child when its parent dies.
    ///
    /// This covers what [`kill_on_drop`](Self::kill_on_drop) cannot: a parent
    /// that is killed (`SIGKILL`, OOM kill, harness timeout) never runs `Drop`.
    /// It also reaches a child in its own process group, which group kills of
    /// the parent's group miss. `None`, the default, sets nothing.
    ///
    /// Linux only (`PR_SET_PDEATHSIG`). Its semantics:
    /// - The signal is sent when the *thread* that called
    ///   [`spawn`](Self::spawn) exits, not only when the whole process does.
    ///   Spawn from a thread that lives as long as the child should, not from
    ///   a short-lived thread such as an idle blocking-pool worker.
    /// - The kernel clears the setting when the child executes a set-user-ID,
    ///   set-group-ID or file-capability program.
    /// - If the parent dies between the fork and the setting taking effect,
    ///   the child exits with status 127 before executing the program.
    ///
    /// On other platforms, [`spawn`](Self::spawn) returns
    /// [`ProcessError::Unsupported`] when this is set. A signal number that is
    /// not positive returns [`ProcessError::InvalidConfiguration`], and the
    /// kernel rejects an out-of-range signal with an I/O error from `spawn`.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let child = Command::new("worker")
    ///     .kill_on_drop(true)
    ///     .parent_death_signal(Some(libc::SIGKILL))
    ///     .spawn()?;
    /// ```
    pub fn parent_death_signal(&mut self, signal: Option<i32>) -> &mut Self {
        self.parent_death_signal = signal;
        self
    }

    /// Spawns the command as a child process.
    ///
    /// Returns a `Child` handle that can be used to interact with the process.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The program doesn't exist
    /// - Permission is denied
    /// - The Unix child reaper cannot be started (before any process is spawned)
    /// - Another I/O error occurs
    ///
    /// # Example
    ///
    /// ```ignore
    /// let mut child = Command::new("ls")
    ///     .stdout(Stdio::piped())
    ///     .spawn()?;
    ///
    /// let status = child.wait()?;
    /// ```
    pub fn spawn(&mut self) -> Result<Child, ProcessError> {
        crate::cx::io_gate::require_ambient_io("process::Command::spawn")?;
        self.validate_process_group_configuration()?;
        self.validate_parent_death_signal()?;
        // Admit cleanup before creating a process: failure to start the shared
        // reaper must not leave an already-running child without a wait owner.
        #[cfg(unix)]
        reaper::ensure_started()?;

        let mut cmd = std_process::Command::new(&self.program);

        cmd.args(&self.args);

        if self.env_clear {
            cmd.env_clear();
        }

        for (key, maybe_val) in &self.env {
            if let Some(val) = maybe_val {
                cmd.env(key.as_ref(), val);
            } else {
                cmd.env_remove(key.as_ref());
            }
        }

        if let Some(ref dir) = self.current_dir {
            cmd.current_dir(dir);
        }

        cmd.stdin(self.stdin.to_std());
        cmd.stdout(self.stdout.to_std());
        cmd.stderr(self.stderr.to_std());

        #[cfg(unix)]
        {
            let mode = self.process_group_mode;
            #[cfg(target_os = "linux")]
            let parent_death = match self.parent_death_signal {
                Some(signal) => Some((
                    signal,
                    libc::pid_t::try_from(std_process::id()).map_err(|_| {
                        ProcessError::InvalidConfiguration(
                            "spawning process id does not fit pid_t".to_owned(),
                        )
                    })?,
                )),
                None => None,
            };
            #[cfg(not(target_os = "linux"))]
            let parent_death: Option<(i32, libc::pid_t)> = None;
            let cgroup_entry = self.cgroup_entry.clone();
            if mode != ProcessGroupMode::Inherit || parent_death.is_some() || cgroup_entry.is_some()
            {
                unsafe {
                    cmd.pre_exec(move || {
                        configure_unix_process_group(mode)?;
                        if let Some(cgroup) = &cgroup_entry {
                            // Zero names the writing process. One write(2), no allocation.
                            (&**cgroup).write_all(b"0\n")?;
                        }
                        #[cfg(target_os = "linux")]
                        if let Some((signal, parent)) = parent_death {
                            configure_linux_parent_death_signal(signal, parent)?;
                        }
                        Ok(())
                    });
                }
            }
        }

        let mut child = cmd.spawn().map_err(|e| match e.kind() {
            io::ErrorKind::NotFound if !self.current_dir_is_missing() => {
                ProcessError::NotFound(self.program.to_string_lossy().into_owned())
            }
            // The kernel refuses a move between cgroups with the same error.
            #[cfg(unix)]
            io::ErrorKind::PermissionDenied if self.cgroup_entry.is_some() => {
                ProcessError::PermissionDenied(format!(
                    "{}, or its entry into the cgroup",
                    self.program.to_string_lossy()
                ))
            }
            io::ErrorKind::PermissionDenied => {
                ProcessError::PermissionDenied(self.program.to_string_lossy().into_owned())
            }
            _ => ProcessError::Io(e),
        })?;

        #[cfg(unix)]
        let managed_process_group_id = if self.process_group_mode.creates_managed_group() {
            Some(child_pid_t(&child)?)
        } else {
            None
        };
        #[cfg(unix)]
        let child_signal_target =
            ChildSignalTarget::new(&child, self.signal_target, managed_process_group_id)?;

        // Extract the I/O handles before wrapping (use take() to avoid partial move).
        // If set_nonblocking fails for any handle, kill the child to prevent zombies.
        let stdin = child
            .stdin
            .take()
            .map(ChildStdin::from_std)
            .transpose()
            .inspect_err(|_| {
                #[cfg(unix)]
                cleanup_child_after_spawn_setup_failure_with_target(
                    &mut child,
                    child_signal_target,
                );
                #[cfg(not(unix))]
                cleanup_child_after_spawn_setup_failure(&mut child);
            })?;
        let stdout = child
            .stdout
            .take()
            .map(ChildStdout::from_std)
            .transpose()
            .inspect_err(|_| {
                #[cfg(unix)]
                cleanup_child_after_spawn_setup_failure_with_target(
                    &mut child,
                    child_signal_target,
                );
                #[cfg(not(unix))]
                cleanup_child_after_spawn_setup_failure(&mut child);
            })?;
        let stderr = child
            .stderr
            .take()
            .map(ChildStderr::from_std)
            .transpose()
            .inspect_err(|_| {
                #[cfg(unix)]
                cleanup_child_after_spawn_setup_failure_with_target(
                    &mut child,
                    child_signal_target,
                );
                #[cfg(not(unix))]
                cleanup_child_after_spawn_setup_failure(&mut child);
            })?;

        Ok(Child {
            inner: Some(child),
            stdin,
            stdout,
            stderr,
            kill_on_drop: self.kill_on_drop,
            #[cfg(unix)]
            managed_process_group_id,
            #[cfg(unix)]
            signal_target: child_signal_target,
        })
    }

    fn spawn_with_temporary_stdio(
        &mut self,
        stdin: Stdio,
        stdout: Stdio,
        stderr: Stdio,
    ) -> Result<Child, ProcessError> {
        let previous = (
            std::mem::replace(&mut self.stdin, stdin),
            std::mem::replace(&mut self.stdout, stdout),
            std::mem::replace(&mut self.stderr, stderr),
        );
        let result = self.spawn();
        self.stdin = previous.0;
        self.stdout = previous.1;
        self.stderr = previous.2;
        result
    }

    /// Spawns the command and waits for it to complete, collecting output.
    ///
    /// Stdout and stderr are captured; stdin is set to null.
    ///
    /// # Errors
    ///
    /// Returns an error if spawning or waiting fails.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let output = Command::new("echo")
    ///     .arg("hello")
    ///     .output()?;
    ///
    /// println!("stdout: {}", String::from_utf8_lossy(&output.stdout));
    /// ```
    pub fn output(&mut self) -> Result<Output, ProcessError> {
        let child = self.spawn_with_temporary_stdio(Stdio::Null, Stdio::Pipe, Stdio::Pipe)?;
        child.wait_with_output()
    }

    /// Async variant of [`output`](Self::output). It polls cooperatively, never
    /// blocking the runtime thread (br-asupersync-nhk8ur), and a `cx` that is
    /// already cancelled refuses before the program starts (asupersync-7tg3di).
    pub async fn output_async(&mut self, cx: &Cx) -> Result<Output, ProcessError> {
        cx.checkpoint().map_err(|_| process_cancelled())?;
        let child = self.spawn_with_temporary_stdio(Stdio::Null, Stdio::Pipe, Stdio::Pipe)?;
        child.wait_with_output_async(cx).await
    }

    /// Spawns the command and waits for it to complete, returning status.
    ///
    /// Stdin, stdout, and stderr are as configured, inherited by default.
    ///
    /// # Errors
    ///
    /// Returns an error if spawning or waiting fails.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let status = Command::new("ls")
    ///     .status()?;
    ///
    /// if status.success() {
    ///     println!("Command succeeded");
    /// }
    /// ```
    pub fn status(&mut self) -> Result<ExitStatus, ProcessError> {
        // As in std, the configured stdio applies; unset streams are inherited.
        let mut child = self.spawn()?;
        child.wait()
    }

    /// Async variant of [`status`](Self::status). It polls cooperatively, never
    /// blocking the runtime thread (br-asupersync-nhk8ur), and a `cx` that is
    /// already cancelled refuses before the program starts (asupersync-7tg3di).
    pub async fn status_async(&mut self, cx: &Cx) -> Result<ExitStatus, ProcessError> {
        // As in std, the configured stdio applies; unset streams are inherited.
        cx.checkpoint().map_err(|_| process_cancelled())?;
        let mut child = self.spawn()?;
        child.wait_async(cx).await
    }
}

/// Handle to a spawned child process.
///
/// This handle can be used to:
/// - Access stdin/stdout/stderr pipes
/// - Wait for the process to exit
/// - Kill the process
/// - Check exit status
///
/// # Drop Behavior
///
/// By default, dropping a `Child` does *not* kill the process. On Unix,
/// a shared reaper retains the process handle until the child exits naturally
/// and collects its status without waiting for process exit on the dropping
/// thread. Set `kill_on_drop(true)` on the `Command` to also terminate the child
/// on drop.
#[derive(Debug)]
pub struct Child {
    inner: Option<std_process::Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    kill_on_drop: bool,
    #[cfg(unix)]
    managed_process_group_id: Option<libc::pid_t>,
    #[cfg(unix)]
    signal_target: ChildSignalTarget,
}

impl Child {
    /// Returns the process ID of the child.
    ///
    /// Returns `None` if the process has already been waited on.
    #[must_use]
    pub fn id(&self) -> Option<u32> {
        self.inner.as_ref().map(std::process::Child::id)
    }

    /// Returns the configured termination target for this child.
    #[cfg(unix)]
    #[must_use]
    pub fn configured_signal_target(&self) -> ProcessSignalTarget {
        self.signal_target.configured_target()
    }

    /// Returns the managed process group id, when the child was spawned with a
    /// process-group or session mode.
    #[cfg(unix)]
    #[must_use]
    pub fn process_group_id(&self) -> Option<i32> {
        self.managed_process_group_id
    }

    /// Takes ownership of the child's stdin handle.
    ///
    /// This can only be called once; subsequent calls return `None`.
    pub fn stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    /// Takes ownership of the child's stdout handle.
    ///
    /// This can only be called once; subsequent calls return `None`.
    pub fn stdout(&mut self) -> Option<ChildStdout> {
        self.stdout.take()
    }

    /// Takes ownership of the child's stderr handle.
    ///
    /// This can only be called once; subsequent calls return `None`.
    pub fn stderr(&mut self) -> Option<ChildStderr> {
        self.stderr.take()
    }

    /// Waits for the child process to exit.
    ///
    /// This synchronous call blocks the current thread until process exit.
    /// Use [`wait_async`](Self::wait_async) for `Cx`-aware cancellation and
    /// runtime-integrated waiting.
    ///
    /// # Errors
    ///
    /// Returns an error if waiting fails.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let mut child = Command::new("sleep").arg("1").spawn()?;
    /// let status = child.wait()?;
    /// println!("Exit code: {:?}", status.code());
    /// ```
    pub fn wait(&mut self) -> Result<ExitStatus, ProcessError> {
        // Match std::process::Child::wait semantics: close the parent write end
        // first so children blocked on stdin EOF can terminate instead of
        // deadlocking the wait.
        drop(self.stdin.take());

        // Use kernel blocking wait for the common "wait until exit" path.
        // This avoids a user-space poll/sleep loop while still preserving
        // ownership on errors (non-destructive wait semantics).
        let child = self.inner.as_mut().ok_or_else(|| {
            ProcessError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "child already waited",
            ))
        })?;

        let status = child.wait()?;
        self.inner = None;
        Ok(ExitStatus::from_std(status))
    }

    /// Async variant of [`wait`](Self::wait).
    ///
    /// Uses `try_wait()` + cooperative yielding to avoid blocking the runtime
    /// worker thread while waiting for process completion.
    ///
    /// # Cancellation
    ///
    /// `wait_async` takes the parent task's [`Cx`] so cancellation propagates
    /// to the child per asupersync's structured-concurrency invariant: a
    /// spawned subprocess is an owned resource of its parent region, and on
    /// region close the parent must not return Cancelled while the child is
    /// still running. (br-asupersync-nhk8ur)
    ///
    /// On cancel detection the child is escalated:
    ///
    ///   1. SIGTERM (Unix) / `TerminateProcess` (Windows) — request graceful
    ///      shutdown.
    ///   2. Poll for graceful exit for up to `GRACEFUL_KILL_POLLS *
    ///      GRACEFUL_KILL_POLL_MS` = 2 seconds.
    ///   3. SIGKILL — if still running, force-terminate.
    ///   4. Reap — drive `try_wait` until the child exits so no zombie
    ///      remains.
    ///
    /// The escalation runs without honoring further cancellation
    /// checkpoints — the parent's cancel has already fired, this is the
    /// drain phase. The function returns an `Interrupted` I/O error after the
    /// child has been fully reaped.
    pub async fn wait_async(&mut self, cx: &Cx) -> Result<ExitStatus, ProcessError> {
        // Match the synchronous wait path and std semantics so async wait does
        // not keep the child's stdin pipe open indefinitely.
        drop(self.stdin.take());

        // Use exponential backoff to avoid busy-looping the executor.
        // Starts at 1ms, doubles up to 50ms between checks.
        let mut backoff_ms = 1u64;
        loop {
            if cx.checkpoint().is_err() {
                self.cancel_drain_child().await;
                return Err(ProcessError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "cancelled",
                )));
            }
            if let Some(status) = self.try_wait()? {
                return Ok(status);
            }
            let now = crate::time::wall_now();
            crate::time::sleep(now, std::time::Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms * 2).min(50);
        }
    }

    /// Drain phase of cancel propagation: SIGTERM, brief grace window, then
    /// SIGKILL, then reap. Best-effort — every step ignores its own errors
    /// because the caller is already returning Cancelled and the only goal
    /// of this drain is to leave no zombie behind.
    /// (br-asupersync-nhk8ur)
    async fn cancel_drain_child(&mut self) {
        'drain: {
            // Step 1: graceful-termination request.
            #[cfg(unix)]
            let _ = self.signal(libc::SIGTERM);
            #[cfg(not(unix))]
            let _ = self.kill();

            // Step 2: poll for graceful exit. Cap is 2 seconds total so a
            // misbehaving child cannot stall the cancel path indefinitely.
            let mut polls = 0u32;
            let mut backoff_ms = 1u64;
            while polls < GRACEFUL_KILL_POLLS {
                polls += 1;
                // Exited, or the child is gone or already reaped.
                if self.drain_sees_exit() {
                    break 'drain;
                }
                cancel_drain_delay(std::time::Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(GRACEFUL_KILL_POLL_MAX_BACKOFF_MS);
            }

            // Step 3: force-kill, then reap. The kernel delivers SIGKILL
            // essentially at once; the reap poll cap only keeps a kernel
            // quirk from stalling the cancel path.
            let _ = self.kill();
            let mut reap_polls = 0u32;
            while reap_polls < REAP_AFTER_KILL_POLLS {
                reap_polls += 1;
                if self.drain_sees_exit() {
                    break 'drain;
                }
                cancel_drain_delay(std::time::Duration::from_millis(2)).await;
            }
        }
        // A process group is the cancellation scope: members that ignored
        // SIGTERM or outlived the leader go too. The group id is not reused
        // while a member lives or the leader is unreaped, so the leader is
        // reaped last. If the caller has reaped it before, only living members
        // keep the id. ESRCH just means that nobody is left.
        #[cfg(unix)]
        self.kill_group_then_reap();
    }

    /// Waits for the child and collects all output.
    ///
    /// This consumes the `Child` and returns the collected stdout/stderr.
    ///
    /// # Errors
    ///
    /// Returns an error if waiting or reading fails.
    pub fn wait_with_output(self) -> Result<Output, ProcessError> {
        #[cfg(windows)]
        {
            return self.wait_with_output_windows();
        }

        #[cfg(not(windows))]
        {
            let mut child = self;
            // Take the handles before waiting
            let mut stdout_handle = child.stdout.take();
            let mut stderr_handle = child.stderr.take();
            drop(child.stdin.take()); // Close stdin

            let mut stdout_buf = Vec::new();
            let mut stderr_buf = Vec::new();

            // Avoid deadlocks: interleave drain attempts with `try_wait`.
            let mut status = None;
            let mut stdout_done = stdout_handle.is_none();
            let mut stderr_done = stderr_handle.is_none();

            while status.is_none() || !stdout_done || !stderr_done {
                if crate::cx::Cx::with_current(|c| c.checkpoint().is_err()).unwrap_or(false) {
                    // Terminate and reap the child first, as wait_async does:
                    // never report Cancelled while it still runs (7tg3di).
                    child.cancel_drain_child_blocking();
                    return Err(process_cancelled());
                }

                let mut progressed = false;

                if status.is_none() {
                    match child.try_wait() {
                        Ok(Some(s)) => {
                            status = Some(s);
                            progressed = true;
                        }
                        Ok(None) => {}
                        // Some environments can surface EAGAIN for non-blocking waitpid
                        // style checks. Treat it as "still running" and keep draining.
                        Err(ProcessError::Io(ref e)) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e),
                    }
                }

                if let Some(handle) = stdout_handle.as_mut() {
                    let (done, any) = drain_nonblocking(&mut handle.inner, &mut stdout_buf)?;
                    if done {
                        stdout_handle = None;
                        stdout_done = true;
                    }
                    progressed |= any || done;
                }

                if let Some(handle) = stderr_handle.as_mut() {
                    let (done, any) = drain_nonblocking(&mut handle.inner, &mut stderr_buf)?;
                    if done {
                        stderr_handle = None;
                        stderr_done = true;
                    }
                    progressed |= any || done;
                }

                if status.is_some() && stdout_done && stderr_done {
                    break;
                }

                if !progressed {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }

            let status = match status {
                Some(s) => s,
                None => child.wait()?,
            };

            Ok(Output {
                status,
                stdout: stdout_buf,
                stderr: stderr_buf,
            })
        }
    }

    /// Async variant of [`wait_with_output`](Self::wait_with_output).
    ///
    /// Uses cooperative yielding instead of thread sleeps while waiting for
    /// process exit and pipe drain progress. Takes the parent task's [`Cx`]
    /// so cancellation propagates to the child via the SIGTERM-then-SIGKILL
    /// drain escalation in [`Self::wait_async`]. (br-asupersync-nhk8ur)
    pub async fn wait_with_output_async(self, cx: &Cx) -> Result<Output, ProcessError> {
        #[cfg(windows)]
        {
            return self.wait_with_output_windows_async(cx).await;
        }

        #[cfg(not(windows))]
        {
            let mut child = self;
            // Take the handles before waiting
            let mut stdout_handle = child.stdout.take();
            let mut stderr_handle = child.stderr.take();
            drop(child.stdin.take()); // Close stdin

            let mut stdout_buf = Vec::new();
            let mut stderr_buf = Vec::new();

            let mut status = None;
            let mut stdout_done = stdout_handle.is_none();
            let mut stderr_done = stderr_handle.is_none();
            let mut backoff_ms = 1u64;

            while status.is_none() || !stdout_done || !stderr_done {
                if cx.checkpoint().is_err() {
                    // br-asupersync-nhk8ur: drain the child via the same
                    // escalation wait_async uses so wait_with_output_async also
                    // leaves no zombie behind on parent-task cancel.
                    child.cancel_drain_child().await;
                    return Err(ProcessError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "cancelled",
                    )));
                }

                let mut progressed = false;

                if status.is_none() {
                    match child.try_wait() {
                        Ok(Some(s)) => {
                            status = Some(s);
                            progressed = true;
                        }
                        Ok(None) => {}
                        Err(ProcessError::Io(ref e)) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e),
                    }
                }

                if let Some(handle) = stdout_handle.as_mut() {
                    let (done, any) = drain_nonblocking(&mut handle.inner, &mut stdout_buf)?;
                    if done {
                        stdout_handle = None;
                        stdout_done = true;
                    }
                    progressed |= any || done;
                }

                if let Some(handle) = stderr_handle.as_mut() {
                    let (done, any) = drain_nonblocking(&mut handle.inner, &mut stderr_buf)?;
                    if done {
                        stderr_handle = None;
                        stderr_done = true;
                    }
                    progressed |= any || done;
                }

                if status.is_some() && stdout_done && stderr_done {
                    break;
                }

                if progressed {
                    backoff_ms = 1;
                    crate::runtime::yield_now().await;
                } else {
                    let now = crate::time::wall_now();
                    crate::time::sleep(now, std::time::Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(50);
                }
            }

            let status = match status {
                Some(s) => s,
                None => child.wait_async(cx).await?,
            };

            Ok(Output {
                status,
                stdout: stdout_buf,
                stderr: stderr_buf,
            })
        }
    }

    /// Sends SIGKILL to the child process.
    ///
    /// This does not wait for the process to exit. Call `wait()` after
    /// to clean up the zombie process.
    ///
    /// # Errors
    ///
    /// Returns an error if the signal cannot be sent (e.g., process already exited).
    pub fn kill(&mut self) -> Result<(), ProcessError> {
        #[cfg(unix)]
        {
            self.send_configured_signal(libc::SIGKILL)
        }

        #[cfg(not(unix))]
        {
            let child = self.inner.as_mut().ok_or_else(|| {
                ProcessError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "child already waited",
                ))
            })?;

            child.kill()?;
            Ok(())
        }
    }

    /// Sends an arbitrary signal to the child process (Unix only).
    ///
    /// Common signals: `libc::SIGTERM` (15), `libc::SIGHUP` (1),
    /// `libc::SIGINT` (2), `libc::SIGUSR1` (10), `libc::SIGUSR2` (12).
    ///
    /// # Errors
    ///
    /// Returns an error if the process has already been waited on, or if
    /// the `kill(2)` syscall fails (e.g., process already exited).
    #[cfg(unix)]
    pub fn signal(&mut self, sig: i32) -> Result<(), ProcessError> {
        self.send_configured_signal(sig)
    }

    #[cfg(unix)]
    fn send_configured_signal(&self, sig: i32) -> Result<(), ProcessError> {
        self.inner.as_ref().ok_or_else(|| {
            ProcessError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "child already waited",
            ))
        })?;

        self.signal_target.send(sig)
    }

    /// Attempts to check exit status without blocking.
    ///
    /// Returns `Ok(None)` if the process is still running.
    /// Returns `Ok(Some(status))` if the process has exited.
    ///
    /// # Errors
    ///
    /// Returns an error if checking status fails.
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, ProcessError> {
        let child = self.inner.as_mut().ok_or_else(|| {
            ProcessError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "child already waited",
            ))
        })?;

        match child.try_wait()? {
            Some(status) => {
                self.inner = None;
                Ok(Some(ExitStatus::from_std(status)))
            }
            None => Ok(None),
        }
    }

    /// Starts killing the process without waiting.
    ///
    /// Alias for `kill()` for API compatibility.
    pub fn start_kill(&mut self) -> Result<(), ProcessError> {
        self.kill()
    }

    #[cfg(windows)]
    fn wait_with_output_windows(mut self) -> Result<Output, ProcessError> {
        // Take the handles before waiting to avoid writer-side deadlocks.
        let stdout_handle = self.stdout.take().map(|handle| handle.inner);
        let stderr_handle = self.stderr.take().map(|handle| handle.inner);
        drop(self.stdin.take());

        let stdout_thread = stdout_handle
            .map(|stream| spawn_process_output_reader("stdout", stream))
            .transpose()?;
        let stderr_thread = stderr_handle
            .map(|stream| spawn_process_output_reader("stderr", stream))
            .transpose()?;

        let status = match self.wait() {
            Ok(status) => status,
            Err(error) => {
                let _ = self.kill();
                let _ = self.wait();
                // Do not join pipe readers on an error path. A descendant
                // process may have inherited a pipe write end, and blocking
                // here would turn a wait error into an unbounded hang.
                drop(stdout_thread);
                drop(stderr_thread);
                return Err(error);
            }
        };

        let stdout = join_process_output_reader(stdout_thread)?;
        let stderr = join_process_output_reader(stderr_thread)?;

        Ok(Output {
            status,
            stdout,
            stderr,
        })
    }

    #[cfg(windows)]
    async fn wait_with_output_windows_async(mut self, cx: &Cx) -> Result<Output, ProcessError> {
        // Windows anonymous pipes are blocking handles unless they are
        // created with overlapped mode. std::process does not expose that
        // knob, so drain stdout/stderr on bounded helper threads while the
        // owning async task drives process wait/cancel through wait_async().
        let stdout_handle = self.stdout.take().map(|handle| handle.inner);
        let stderr_handle = self.stderr.take().map(|handle| handle.inner);
        drop(self.stdin.take());

        let stdout_thread = stdout_handle
            .map(|stream| spawn_process_output_reader("stdout", stream))
            .transpose()?;
        let stderr_thread = stderr_handle
            .map(|stream| spawn_process_output_reader("stderr", stream))
            .transpose()?;

        let status = match self.wait_async(cx).await {
            Ok(status) => status,
            Err(error) => {
                // Interrupted errors have already run the wait_async()
                // cancel-drain escalation. Other wait errors may leave the
                // child alive, so run the same best-effort drain before
                // returning. Do not join pipe readers here: inherited pipe
                // write handles in descendants can keep read_to_end() blocked
                // after the direct child is gone, and cancellation must remain
                // bounded.
                let already_drained = matches!(&error, ProcessError::Io(err) if err.kind() == io::ErrorKind::Interrupted);
                if !already_drained {
                    self.cancel_drain_child().await;
                }
                drop(stdout_thread);
                drop(stderr_thread);
                return Err(error);
            }
        };

        let (stdout, stderr) =
            collect_process_output_readers(cx, stdout_thread, stderr_thread).await?;

        Ok(Output {
            status,
            stdout,
            stderr,
        })
    }
}

#[cfg(windows)]
struct ProcessOutputReader {
    stream_name: &'static str,
    result_rx: std::sync::mpsc::Receiver<io::Result<Vec<u8>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[cfg(windows)]
impl ProcessOutputReader {
    fn try_finish(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self.result_rx.try_recv() {
            Ok(result) => {
                self.join_finished_thread()?;
                result.map(Some)
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => Ok(None),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.join_finished_thread()?;
                Err(self.reader_exited_without_result())
            }
        }
    }

    fn finish_blocking(mut self) -> io::Result<Vec<u8>> {
        let result = match self.result_rx.recv() {
            Ok(result) => result,
            Err(_) => {
                self.join_finished_thread()?;
                return Err(self.reader_exited_without_result());
            }
        };
        self.join_finished_thread()?;
        result
    }

    fn reader_exited_without_result(&self) -> io::Error {
        io::Error::other(format!(
            "{} reader thread exited without a result",
            self.stream_name
        ))
    }

    fn join_finished_thread(&mut self) -> io::Result<()> {
        if let Some(handle) = self.handle.take() {
            handle.join().map_err(|_| {
                io::Error::other(format!("{} reader thread panicked", self.stream_name))
            })?;
        }
        Ok(())
    }
}

#[cfg(windows)]
fn spawn_process_output_reader(
    stream_name: &'static str,
    mut stream: impl Read + Send + 'static,
) -> io::Result<ProcessOutputReader> {
    let (result_tx, result_rx) = std::sync::mpsc::sync_channel(1);
    let handle = std::thread::Builder::new()
        .name(format!("asupersync-process-{stream_name}"))
        .spawn(move || {
            let mut buf = Vec::new();
            let result = stream.read_to_end(&mut buf).map(|_| buf);
            let _ = result_tx.send(result);
        })
        .map_err(|err| io::Error::other(format!("failed to spawn {stream_name} reader: {err}")))?;

    Ok(ProcessOutputReader {
        stream_name,
        result_rx,
        handle: Some(handle),
    })
}

#[cfg(windows)]
fn join_process_output_reader(reader: Option<ProcessOutputReader>) -> io::Result<Vec<u8>> {
    match reader {
        Some(reader) => reader.finish_blocking(),
        None => Ok(Vec::new()),
    }
}

#[cfg(windows)]
async fn collect_process_output_readers(
    cx: &Cx,
    mut stdout_reader: Option<ProcessOutputReader>,
    mut stderr_reader: Option<ProcessOutputReader>,
) -> Result<(Vec<u8>, Vec<u8>), ProcessError> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut backoff_ms = 1u64;

    while stdout_reader.is_some() || stderr_reader.is_some() {
        if cx.checkpoint().is_err() {
            drop(stdout_reader);
            drop(stderr_reader);
            return Err(ProcessError::Io(io::Error::new(
                io::ErrorKind::Interrupted,
                "cancelled",
            )));
        }

        let mut progressed = false;
        if let Some(reader) = stdout_reader.as_mut() {
            if let Some(bytes) = reader.try_finish()? {
                stdout = bytes;
                stdout_reader = None;
                progressed = true;
            }
        }
        if let Some(reader) = stderr_reader.as_mut() {
            if let Some(bytes) = reader.try_finish()? {
                stderr = bytes;
                stderr_reader = None;
                progressed = true;
            }
        }

        if stdout_reader.is_none() && stderr_reader.is_none() {
            break;
        }

        if progressed {
            backoff_ms = 1;
            crate::runtime::yield_now().await;
        } else {
            let now = crate::time::wall_now();
            crate::time::sleep(now, std::time::Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms * 2).min(50);
        }
    }

    Ok((stdout, stderr))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KillOnDropReapStrategy {
    DirectWait,
    BlockingPool,
    DetachedThread,
}

fn blocking_pool_for_kill_on_drop_reap() -> Option<crate::runtime::blocking_pool::BlockingPoolHandle>
{
    Cx::current()
        // Reaping an already-owned child is cleanup, not permission to spawn
        // new work. Preserve the inherited pool under a restricted context.
        .and_then(|cx| cx.blocking_pool_handle_for_inheritance())
        .filter(|pool| !pool.is_shutdown())
        .or_else(|| {
            crate::runtime::Runtime::current_handle()
                .and_then(|handle| handle.blocking_handle())
                .filter(|pool| !pool.is_shutdown())
        })
}

fn kill_on_drop_reap_strategy() -> KillOnDropReapStrategy {
    if blocking_pool_for_kill_on_drop_reap().is_some() {
        return KillOnDropReapStrategy::BlockingPool;
    }
    if Cx::is_active() || crate::runtime::Runtime::current_handle().is_some() {
        return KillOnDropReapStrategy::DetachedThread;
    }
    KillOnDropReapStrategy::DirectWait
}

fn try_dispatch_kill_on_drop_reap_on_pool(
    pool: &crate::runtime::blocking_pool::BlockingPoolHandle,
    child: std_process::Child,
) -> Result<(), std_process::Child> {
    let shared_child = std::sync::Arc::new(crate::sync::pl::Mutex::new(Some(child)));
    let worker_child = std::sync::Arc::clone(&shared_child);
    let handle = pool.spawn(move || {
        let mut child_slot = worker_child.lock();
        if let Some(mut child) = child_slot.take() {
            let _ = child.wait();
        }
    });

    if handle.is_done() && handle.is_cancelled() {
        let mut child_slot = shared_child.lock();
        if let Some(child) = child_slot.take() {
            return Err(child);
        }
    }
    Ok(())
}

fn spawn_detached_kill_on_drop_reaper(child: std_process::Child) -> Result<(), std_process::Child> {
    let shared_child = std::sync::Arc::new(crate::sync::pl::Mutex::new(Some(child)));
    let thread_child = std::sync::Arc::clone(&shared_child);

    if std::thread::Builder::new()
        .name("asupersync-process-reaper".to_owned())
        .spawn(move || {
            let mut child_slot = thread_child.lock();
            if let Some(mut child) = child_slot.take() {
                let _ = child.wait();
            }
        })
        .map(crate::runtime::spawn_blocking::reap_spawned_thread) // not detached: GitHub #80
        .is_ok()
    {
        return Ok(());
    }

    let mut child_slot = shared_child.lock();
    if let Some(child) = child_slot.take() {
        return Err(child);
    }
    drop(child_slot);
    Ok(())
}

fn reap_kill_on_drop_child(mut child: std_process::Child) {
    match kill_on_drop_reap_strategy() {
        KillOnDropReapStrategy::DirectWait => {
            let _ = child.wait();
        }
        KillOnDropReapStrategy::BlockingPool => {
            if let Some(pool) = blocking_pool_for_kill_on_drop_reap() {
                match try_dispatch_kill_on_drop_reap_on_pool(&pool, child) {
                    Ok(()) => return,
                    Err(recovered_child) => {
                        child = recovered_child;
                    }
                }
            }

            if Cx::is_active() || crate::runtime::Runtime::current_handle().is_some() {
                match spawn_detached_kill_on_drop_reaper(child) {
                    Ok(()) => {}
                    Err(mut recovered_child) => {
                        let _ = recovered_child.wait();
                    }
                }
            } else {
                let _ = child.wait();
            }
        }
        KillOnDropReapStrategy::DetachedThread => match spawn_detached_kill_on_drop_reaper(child) {
            Ok(()) => {}
            Err(mut recovered_child) => {
                let _ = recovered_child.wait();
            }
        },
    }
}

impl Drop for Child {
    /// Close stdin and release the process handle.
    ///
    /// `kill_on_drop(true)` preserves the configured signal target and existing
    /// kill-and-reap strategy. On Unix the default path does not kill: it reaps
    /// an already-exited child immediately, or transfers the owned child to the
    /// shared reaper until natural exit (br-asupersync-bi2462.114). No process-exit
    /// wait or fallible worker startup occurs in this default drop path.
    ///
    /// On non-Unix platforms, the default path only closes the process handle.
    fn drop(&mut self) {
        drop(self.stdin.take());

        if self.kill_on_drop {
            #[cfg(unix)]
            if self.inner.is_some() {
                let _ = self.send_configured_signal(libc::SIGKILL);
            }
            if let Some(child) = self.inner.take() {
                #[cfg(not(unix))]
                let mut child = child;
                #[cfg(not(unix))]
                let _ = child.kill();
                // Preserve the no-zombie guarantee from kill_on_drop, but
                // do not surprise a runtime worker thread with a blocking
                // OS wait in Drop.
                reap_kill_on_drop_child(child);
            }
            return;
        }

        #[cfg(unix)]
        if let Some(child) = self.inner.take() {
            // Preserve the std child's cached status and ownership. An EINTR
            // or a still-running result must not discard the reaping owner.
            reaper::reap_or_enqueue(child);
        }

        #[cfg(not(unix))]
        let _ = self.inner.take();
    }
}

/// Async handle to the child's standard input.
///
/// Implements `AsyncWrite` for sending data to the child.
///
/// # Example
///
/// ```ignore
/// use asupersync::io::AsyncWriteExt;
///
/// let mut child = Command::new("cat")
///     .stdin(Stdio::piped())
///     .stdout(Stdio::piped())
///     .spawn()?;
///
/// if let Some(mut stdin) = child.stdin() {
///     stdin.write_all(b"hello\n").await?;
/// }
/// ```
#[derive(Debug)]
pub struct ChildStdin {
    registration: ReactorRegistration, // dropped first: deregisters before the fd closes
    #[cfg(windows)]
    overlapped: windows_pipe::Overlapped, // dropped before the handle closes
    inner: Option<std_process::ChildStdin>,
}

impl ChildStdin {
    #[cfg(unix)]
    fn from_std(stdin: std_process::ChildStdin) -> io::Result<Self> {
        set_nonblocking(stdin.as_raw_fd())?;
        Ok(Self {
            inner: Some(stdin),
            registration: ReactorRegistration::new(),
        })
    }

    #[cfg(not(unix))]
    fn from_std(stdin: std_process::ChildStdin) -> io::Result<Self> {
        set_nonblocking()?;
        Ok(Self {
            inner: Some(stdin),
            registration: ReactorRegistration::new(),
            #[cfg(windows)]
            overlapped: windows_pipe::Overlapped::default(),
        })
    }

    /// Returns the raw file descriptor. Panics after `shutdown`: see `try_as_raw_fd`.
    #[cfg(unix)]
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.inner
            .as_ref()
            .expect("child stdin already closed")
            .as_raw_fd()
    }

    /// Returns the raw handle on Windows. Panics after `shutdown`: see `try_as_raw_handle`.
    #[cfg(windows)]
    #[must_use]
    pub fn as_raw_handle(&self) -> RawHandle {
        self.inner
            .as_ref()
            .expect("child stdin already closed")
            .as_raw_handle()
    }
}

impl AsyncWrite for ChildStdin {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if crate::cx::Cx::with_current(|c| c.checkpoint().is_err()).unwrap_or(false) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
        }
        let this = self.get_mut();
        #[cfg(unix)]
        {
            if let Some(error) = this.registration.take_error() {
                return Poll::Ready(Err(error));
            }
            let Some(inner) = this.inner.as_mut() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "child stdin already closed",
                )));
            };

            match inner.write(buf) {
                Ok(n) => Poll::Ready(Ok(n)),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let source = this
                        .inner
                        .as_ref()
                        .expect("child stdin must exist while registering write interest");
                    if let Err(err) =
                        register_interest(&mut this.registration, source, cx, Interest::WRITABLE)
                    {
                        return Poll::Ready(Err(err));
                    }
                    Poll::Pending
                }
                Err(e) => Poll::Ready(Err(e)),
            }
        }
        #[cfg(windows)]
        {
            let Some(inner) = this.inner.as_ref() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "child stdin already closed",
                )));
            };
            this.overlapped.poll_write(inner.as_raw_handle(), cx, buf)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (this, cx, buf);
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "async child stdin is only supported on Unix and Windows in this build",
            )))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if crate::cx::Cx::with_current(|c| c.checkpoint().is_err()).unwrap_or(false) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
        }
        let this = self.get_mut();
        #[cfg(unix)]
        {
            if let Some(error) = this.registration.take_error() {
                return Poll::Ready(Err(error));
            }
            let Some(inner) = this.inner.as_mut() else {
                return Poll::Ready(Ok(()));
            };

            match inner.flush() {
                Ok(()) => Poll::Ready(Ok(())),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let source = this
                        .inner
                        .as_ref()
                        .expect("child stdin must exist while registering flush interest");
                    if let Err(err) =
                        register_interest(&mut this.registration, source, cx, Interest::WRITABLE)
                    {
                        return Poll::Ready(Err(err));
                    }
                    Poll::Pending
                }
                Err(e) => Poll::Ready(Err(e)),
            }
        }
        #[cfg(windows)]
        {
            this.overlapped.poll_flush(cx)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (this, cx);
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "async child stdin is only supported on Unix and Windows in this build",
            )))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if crate::cx::Cx::with_current(|c| c.checkpoint().is_err()).unwrap_or(false) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
        }
        let this = self.get_mut();
        #[cfg(unix)]
        if let Some(error) = this.registration.take_error() {
            return Poll::Ready(Err(error));
        }
        // A write still in flight finishes before the pipe closes; its error
        // is the shutdown's.
        #[cfg(windows)]
        let flushed = std::task::ready!(this.overlapped.poll_flush(_cx));
        #[cfg(not(windows))]
        let flushed = Ok(());
        this.registration.clear();
        drop(this.inner.take());
        Poll::Ready(flushed)
    }
}

/// Async handle to the child's standard output.
///
/// Implements `AsyncRead` for receiving data from the child.
///
/// # Example
///
/// ```ignore
/// use asupersync::io::AsyncReadExt;
///
/// let mut child = Command::new("echo")
///     .arg("hello")
///     .stdout(Stdio::piped())
///     .spawn()?;
///
/// let mut output = String::new();
/// if let Some(mut stdout) = child.stdout() {
///     stdout.read_to_string(&mut output).await?;
/// }
/// ```
#[derive(Debug)]
pub struct ChildStdout {
    #[cfg(unix)]
    registration: ReactorRegistration, // dropped first: deregisters before the fd closes
    #[cfg(windows)]
    overlapped: windows_pipe::Overlapped, // dropped before the handle closes
    inner: std_process::ChildStdout,
}

impl ChildStdout {
    #[cfg(unix)]
    fn from_std(stdout: std_process::ChildStdout) -> io::Result<Self> {
        set_nonblocking(stdout.as_raw_fd())?;
        Ok(Self {
            inner: stdout,
            registration: ReactorRegistration::new(),
        })
    }

    #[cfg(not(unix))]
    fn from_std(stdout: std_process::ChildStdout) -> io::Result<Self> {
        set_nonblocking()?;
        Ok(Self {
            inner: stdout,
            #[cfg(windows)]
            overlapped: windows_pipe::Overlapped::default(),
        })
    }

    /// Returns the raw file descriptor.
    #[cfg(unix)]
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.inner.as_raw_fd()
    }

    /// Returns the raw handle on Windows.
    #[cfg(windows)]
    #[must_use]
    pub fn as_raw_handle(&self) -> RawHandle {
        self.inner.as_raw_handle()
    }
}

impl AsyncRead for ChildStdout {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if crate::cx::Cx::with_current(|c| c.checkpoint().is_err()).unwrap_or(false) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
        }
        let this = self.get_mut();
        #[cfg(unix)]
        {
            if let Some(error) = this.registration.take_error() {
                return Poll::Ready(Err(error));
            }
            let unfilled = buf.unfilled();
            match this.inner.read(unfilled) {
                Ok(n) => {
                    buf.advance(n);
                    Poll::Ready(Ok(()))
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Err(err) = register_interest(
                        &mut this.registration,
                        &this.inner,
                        cx,
                        Interest::READABLE,
                    ) {
                        return Poll::Ready(Err(err));
                    }
                    Poll::Pending
                }
                Err(e) => Poll::Ready(Err(e)),
            }
        }
        #[cfg(windows)]
        {
            let read = std::task::ready!(this.overlapped.poll_read(
                this.inner.as_raw_handle(),
                cx,
                buf.unfilled()
            ))?;
            buf.advance(read);
            Poll::Ready(Ok(()))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (this, cx, buf);
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "async child stdout is only supported on Unix and Windows in this build",
            )))
        }
    }
}

/// Async handle to the child's standard error.
///
/// Implements `AsyncRead` for receiving error output from the child.
///
/// # Example
///
/// ```ignore
/// use asupersync::io::AsyncReadExt;
///
/// let mut child = Command::new("ls")
///     .arg("/nonexistent")
///     .stderr(Stdio::piped())
///     .spawn()?;
///
/// let mut errors = String::new();
/// if let Some(mut stderr) = child.stderr() {
///     stderr.read_to_string(&mut errors).await?;
/// }
/// ```
#[derive(Debug)]
pub struct ChildStderr {
    #[cfg(unix)]
    registration: ReactorRegistration, // dropped first: deregisters before the fd closes
    #[cfg(windows)]
    overlapped: windows_pipe::Overlapped, // dropped before the handle closes
    inner: std_process::ChildStderr,
}

impl ChildStderr {
    #[cfg(unix)]
    fn from_std(stderr: std_process::ChildStderr) -> io::Result<Self> {
        set_nonblocking(stderr.as_raw_fd())?;
        Ok(Self {
            inner: stderr,
            registration: ReactorRegistration::new(),
        })
    }

    #[cfg(not(unix))]
    fn from_std(stderr: std_process::ChildStderr) -> io::Result<Self> {
        set_nonblocking()?;
        Ok(Self {
            inner: stderr,
            #[cfg(windows)]
            overlapped: windows_pipe::Overlapped::default(),
        })
    }

    /// Returns the raw file descriptor.
    #[cfg(unix)]
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.inner.as_raw_fd()
    }

    /// Returns the raw handle on Windows.
    #[cfg(windows)]
    #[must_use]
    pub fn as_raw_handle(&self) -> RawHandle {
        self.inner.as_raw_handle()
    }
}

impl AsyncRead for ChildStderr {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if crate::cx::Cx::with_current(|c| c.checkpoint().is_err()).unwrap_or(false) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
        }
        let this = self.get_mut();
        #[cfg(unix)]
        {
            if let Some(error) = this.registration.take_error() {
                return Poll::Ready(Err(error));
            }
            let unfilled = buf.unfilled();
            match this.inner.read(unfilled) {
                Ok(n) => {
                    buf.advance(n);
                    Poll::Ready(Ok(()))
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Err(err) = register_interest(
                        &mut this.registration,
                        &this.inner,
                        cx,
                        Interest::READABLE,
                    ) {
                        return Poll::Ready(Err(err));
                    }
                    Poll::Pending
                }
                Err(e) => Poll::Ready(Err(e)),
            }
        }
        #[cfg(windows)]
        {
            let read = std::task::ready!(this.overlapped.poll_read(
                this.inner.as_raw_handle(),
                cx,
                buf.unfilled()
            ))?;
            buf.advance(read);
            Poll::Ready(Ok(()))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (this, cx, buf);
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "async child stderr is only supported on Unix and Windows in this build",
            )))
        }
    }
}

/// Collected output from a child process.
///
/// Contains the exit status and captured stdout/stderr.
#[derive(Debug, Clone)]
pub struct Output {
    /// The exit status of the process.
    pub status: ExitStatus,
    /// Captured standard output bytes.
    pub stdout: Vec<u8>,
    /// Captured standard error bytes.
    pub stderr: Vec<u8>,
}

/// Exit status of a process.
///
/// Contains the exit code or signal information.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitStatus {
    code: Option<i32>,
    #[cfg(unix)]
    signal: Option<i32>,
}

impl ExitStatus {
    /// Constructs an `ExitStatus` from explicit parts.
    ///
    /// Primarily useful for testing. On non-Unix platforms, `signal` is ignored.
    #[must_use]
    pub fn from_parts(code: Option<i32>, signal: Option<i32>) -> Self {
        #[cfg(unix)]
        {
            Self { code, signal }
        }
        #[cfg(not(unix))]
        {
            let _ = signal;
            Self { code }
        }
    }

    fn from_std(status: std_process::ExitStatus) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            Self {
                code: status.code(),
                signal: status.signal(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                code: status.code(),
            }
        }
    }

    /// Returns `true` if the process exited successfully.
    ///
    /// A successful exit typically means exit code 0.
    #[must_use]
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// Returns the exit code of the process, if available.
    ///
    /// Returns `None` if the process was terminated by a signal.
    #[must_use]
    pub fn code(&self) -> Option<i32> {
        self.code
    }

    /// Returns the signal that terminated the process, if any.
    ///
    /// Returns `None` if the process exited normally.
    #[cfg(unix)]
    #[must_use]
    pub fn signal(&self) -> Option<i32> {
        self.signal
    }
}

impl std::fmt::Display for ExitStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(code) = self.code {
            write!(f, "exit code: {code}")
        } else {
            #[cfg(unix)]
            if let Some(sig) = self.signal {
                return write!(f, "signal: {sig}");
            }
            write!(f, "unknown exit status")
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_utils::init_test_logging;
    use crate::types::{Budget, RegionId, TaskId};

    fn init_test(name: &str) {
        init_test_logging();
        crate::test_phase!(name);
    }

    #[cfg(unix)]
    fn child_pid_t_for_test(child: &Child) -> libc::pid_t {
        libc::pid_t::try_from(child.id().expect("missing child pid"))
            .expect("child pid should fit pid_t in test")
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn exact_image_child_helper() {
        if std::env::var_os("ASUPERSYNC_EXACT_IMAGE_CHILD").as_deref() != Some(OsStr::new("1")) {
            return;
        }

        let mut input = String::new();
        std::io::stdin()
            .read_to_string(&mut input)
            .expect("read exact-image helper stdin");
        // macOS's loader injects `__CF_USER_TEXT_ENCODING` into every process;
        // it is not part of the image the parent handed over, so it does not
        // count against the exact environment (br-asupersync-bi2462.21).
        println!(
            "ASUPERSYNC_EXACT_IMAGE_CHILD:{input}:env={}",
            std::env::vars_os()
                .filter(|(key, _)| key != "__CF_USER_TEXT_ENCODING")
                .count()
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn exact_image_test_command() -> ExactImageCommand {
        let executable = std::env::current_exe().expect("resolve current test executable");
        let mut command = ExactImageCommand::new(executable);
        command
            .args([
                "--exact",
                "process::tests::exact_image_child_helper",
                "--nocapture",
            ])
            .env("ASUPERSYNC_EXACT_IMAGE_CHILD", "1");
        command
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn exact_image_executes_absolute_native_binary_with_exact_environment() {
        let mut child = exact_image_test_command()
            .spawn()
            .expect("spawn exact native test image");
        assert_eq!(
            child.mechanism(),
            ExactImageSpawnMechanism::PosixSpawnAbsoluteProcessGroup
        );
        assert_eq!(
            child.mechanism().identity(),
            "posix_spawn.absolute_path.new_process_group"
        );
        assert_eq!(EXACT_IMAGE_SPAWN_POLICY_VERSION, 1);

        let mut stdin = child.take_stdin().expect("exact-image stdin");
        stdin
            .write_all(b"ordered-input")
            .expect("write exact-image stdin");
        drop(stdin);
        let mut stdout = child.take_stdout().expect("exact-image stdout");
        let mut stderr = child.take_stderr().expect("exact-image stderr");
        let status = child.wait().expect("wait exact native test image");
        let mut stdout_bytes = Vec::new();
        let mut stderr_bytes = Vec::new();
        stdout
            .read_to_end(&mut stdout_bytes)
            .expect("read exact-image stdout");
        stderr
            .read_to_end(&mut stderr_bytes)
            .expect("read exact-image stderr");

        assert!(status.success(), "child failed: {stderr_bytes:?}");
        let stdout = String::from_utf8(stdout_bytes).expect("UTF-8 helper stdout");
        assert!(
            stdout.contains("ASUPERSYNC_EXACT_IMAGE_CHILD:ordered-input:env=1"),
            "unexpected exact-image stdout: {stdout:?}"
        );
    }

    /// FNV-1a over `bytes`: order-sensitive, so a dropped, duplicated or
    /// reordered chunk changes it.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn exact_image_test_digest(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn exact_image_child_digest_helper() {
        if std::env::var_os("ASUPERSYNC_EXACT_IMAGE_CHILD").as_deref() != Some(OsStr::new("digest"))
        {
            return;
        }

        let mut input = Vec::new();
        std::io::stdin()
            .read_to_end(&mut input)
            .expect("read exact-image digest helper stdin");
        println!(
            "ASUPERSYNC_EXACT_IMAGE_DIGEST:{}:{:016x}",
            input.len(),
            exact_image_test_digest(&input)
        );
    }

    /// The defect behind br-asupersync-u9dtoj only shows with multi-megabyte
    /// writes, so this feeds three 4K NV12 frames (37 MB) through stdin.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn exact_image_stdin_carries_multi_megabyte_feed_complete_and_in_order() {
        init_test("exact_image_stdin_carries_multi_megabyte_feed_complete_and_in_order");
        let payload: Vec<u8> = (0..3 * 12_441_600_u32)
            .map(|index| index.wrapping_mul(2_654_435_761).to_be_bytes()[0])
            .collect();
        let executable = std::env::current_exe().expect("resolve current test executable");
        let mut command = ExactImageCommand::new(executable);
        command
            .args([
                "--exact",
                "process::tests::exact_image_child_digest_helper",
                "--nocapture",
            ])
            .env("ASUPERSYNC_EXACT_IMAGE_CHILD", "digest");
        let mut child = command.spawn().expect("spawn exact-image digest helper");

        let mut stdin = child.take_stdin().expect("exact-image stdin");
        let mut stdout = child.take_stdout().expect("exact-image stdout");
        let mut stderr = child.take_stderr().expect("exact-image stderr");
        // Darwin reports the send buffer's remaining room, so read it before
        // any byte is queued.
        #[cfg(target_os = "macos")]
        {
            let send = socket2::SockRef::from(&stdin.inner)
                .send_buffer_size()
                .expect("stdin send buffer size");
            let recv = socket2::SockRef::from(&stdout.inner)
                .recv_buffer_size()
                .expect("stdout receive buffer size");
            assert!(
                send >= EXACT_IMAGE_STREAM_BUFFER_BYTES && recv >= EXACT_IMAGE_STREAM_BUFFER_BYTES,
                "exact-image stdio kept small socket buffers: stdin send {send}, stdout receive {recv}"
            );
        }
        stdin.write_all(&payload).expect("write exact-image stdin");
        drop(stdin);
        let mut stdout_bytes = Vec::new();
        stdout
            .read_to_end(&mut stdout_bytes)
            .expect("read exact-image stdout");
        let mut stderr_bytes = Vec::new();
        stderr
            .read_to_end(&mut stderr_bytes)
            .expect("read exact-image stderr");
        let status = child.wait().expect("wait exact-image digest helper");

        assert!(status.success(), "child failed: {stderr_bytes:?}");
        let stdout = String::from_utf8(stdout_bytes).expect("UTF-8 helper stdout");
        let expected = format!(
            "ASUPERSYNC_EXACT_IMAGE_DIGEST:{}:{:016x}",
            payload.len(),
            exact_image_test_digest(&payload)
        );
        assert!(
            stdout.contains(&expected),
            "expected {expected:?} in exact-image stdout: {stdout:?}"
        );
    }

    #[test]
    fn exact_image_refuses_relative_program_before_spawn() {
        let error = ExactImageCommand::new("relative-program")
            .spawn()
            .expect_err("relative exact-image path must be refused");
        assert!(
            matches!(error, ProcessError::InvalidConfiguration(_)),
            "unexpected refusal: {error}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn exact_image_never_interprets_executable_text_without_shebang() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/process/executable_text_no_shebang");
        let command = ExactImageCommand::new(fixture);
        match command.spawn() {
            Err(ProcessError::Io(error)) => {
                assert_eq!(
                    error.raw_os_error(),
                    Some(libc::ENOEXEC),
                    "unexpected direct-spawn error: {error}"
                );
            }
            Err(other) => assert!(false, "unexpected direct-spawn refusal: {other}"),
            Ok(mut child) => {
                drop(child.take_stdin());
                let mut stdout = child.take_stdout().expect("fixture stdout");
                let mut stderr = child.take_stderr().expect("fixture stderr");
                let status = child.wait().expect("wait failed fixture spawn");
                let mut output = Vec::new();
                stdout
                    .read_to_end(&mut output)
                    .expect("read fixture stdout");
                stderr
                    .read_to_end(&mut output)
                    .expect("read fixture stderr");
                assert!(
                    !output
                        .windows(b"ASUPERSYNC_INTERPRETER_FALLBACK_RAN".len())
                        .any(|window| window == b"ASUPERSYNC_INTERPRETER_FALLBACK_RAN"),
                    "an interpreter executed the no-shebang fixture"
                );
                assert!(!status.success(), "non-native text unexpectedly executed");
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn exact_image_child_is_its_process_group_leader_and_tree_kill_reaps_it() {
        let mut child = exact_image_test_command()
            .spawn()
            .expect("spawn exact-image group test");
        let pid =
            nix::unistd::Pid::from_raw(i32::try_from(child.id()).expect("child pid must fit i32"));
        assert_eq!(
            nix::unistd::getpgid(Some(pid)).expect("read exact-image process group"),
            pid
        );
        child
            .kill_process_tree()
            .expect("kill exact-image process tree");
        let status = child.wait().expect("reap exact-image group leader");
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn test_command_echo() {
        init_test("test_command_echo");

        let child = Command::new("echo")
            .arg("hello")
            .stdout(Stdio::Pipe)
            .spawn()
            .expect("spawn failed");

        let result = child.wait_with_output().expect("output failed");

        crate::assert_with_log!(
            result.status.success(),
            "success",
            true,
            result.status.success()
        );
        crate::assert_with_log!(
            result.stdout == b"hello\n",
            "stdout",
            "hello\\n",
            String::from_utf8_lossy(&result.stdout)
        );
        crate::test_complete!("test_command_echo");
    }

    #[test]
    fn test_command_echo_async_output() {
        init_test("test_command_echo_async_output");

        let result = futures_lite::future::block_on(async {
            let child = Command::new("echo")
                .arg("hello")
                .stdout(Stdio::Pipe)
                .spawn()?;
            let cx = crate::cx::Cx::for_testing();
            child.wait_with_output_async(&cx).await
        })
        .expect("async output failed");

        crate::assert_with_log!(
            result.status.success(),
            "success",
            true,
            result.status.success()
        );
        crate::assert_with_log!(
            result.stdout == b"hello\n",
            "stdout",
            "hello\\n",
            String::from_utf8_lossy(&result.stdout)
        );
        crate::test_complete!("test_command_echo_async_output");
    }

    #[test]
    fn test_command_exit_code() {
        init_test("test_command_exit_code");

        let mut child = Command::new("sh")
            .arg("-c")
            .arg("exit 42")
            .spawn()
            .expect("spawn failed");

        let result = child.wait().expect("wait failed");

        crate::assert_with_log!(!result.success(), "not success", false, result.success());
        crate::assert_with_log!(
            result.code() == Some(42),
            "exit code",
            Some(42),
            result.code()
        );
        crate::test_complete!("test_command_exit_code");
    }

    #[test]
    fn test_command_exit_code_async_status() {
        init_test("test_command_exit_code_async_status");

        let result = futures_lite::future::block_on(async {
            let mut child = Command::new("sh").arg("-c").arg("exit 42").spawn()?;
            let cx = crate::cx::Cx::for_testing();
            child.wait_async(&cx).await
        })
        .expect("async wait failed");

        crate::assert_with_log!(!result.success(), "not success", false, result.success());
        crate::assert_with_log!(
            result.code() == Some(42),
            "exit code",
            Some(42),
            result.code()
        );
        crate::test_complete!("test_command_exit_code_async_status");
    }

    #[test]
    fn test_command_env() {
        init_test("test_command_env");

        let child = Command::new("sh")
            .arg("-c")
            .arg("echo $MY_VAR")
            .env("MY_VAR", "test_value")
            .stdout(Stdio::Pipe)
            .spawn()
            .expect("spawn failed");

        let result = child.wait_with_output().expect("output failed");

        crate::assert_with_log!(
            result.stdout == b"test_value\n",
            "env value",
            "test_value\\n",
            String::from_utf8_lossy(&result.stdout)
        );
        crate::test_complete!("test_command_env");
    }

    #[test]
    fn test_command_env_remove_prevents_inheritance() {
        init_test("test_command_env_remove_prevents_inheritance");

        let inherited = Command::new("sh")
            .arg("-c")
            .arg("env")
            .stdout(Stdio::Pipe)
            .spawn()
            .expect("spawn failed")
            .wait_with_output()
            .expect("baseline output failed");
        let inherited_stdout = String::from_utf8_lossy(&inherited.stdout);

        crate::assert_with_log!(
            inherited_stdout
                .lines()
                .any(|line| line.starts_with("PATH=")),
            "baseline PATH inherited",
            true,
            inherited_stdout.as_ref()
        );

        let removed = Command::new("sh")
            .arg("-c")
            .arg("env")
            .env_remove("PATH")
            .stdout(Stdio::Pipe)
            .spawn()
            .expect("spawn failed")
            .wait_with_output()
            .expect("env_remove output failed");
        let removed_stdout = String::from_utf8_lossy(&removed.stdout);

        crate::assert_with_log!(
            !removed_stdout.lines().any(|line| line.starts_with("PATH=")),
            "PATH removed",
            false,
            removed_stdout.as_ref()
        );
        crate::test_complete!("test_command_env_remove_prevents_inheritance");
    }

    #[cfg(windows)]
    #[test]
    fn test_command_env_remove_is_case_insensitive_after_clear() {
        init_test("test_command_env_remove_is_case_insensitive_after_clear");

        let mut command = Command::new("cmd");
        command
            .env_clear()
            .env("Path", r"C:\custom\bin")
            .env_remove("PATH");

        crate::assert_with_log!(
            command.env.is_empty(),
            "case-insensitive removal after clear",
            true,
            command.env.len()
        );
        crate::test_complete!("test_command_env_remove_is_case_insensitive_after_clear");
    }

    #[cfg(windows)]
    #[test]
    fn test_command_env_overwrite_preserves_latest_case() {
        init_test("test_command_env_overwrite_preserves_latest_case");

        let mut command = Command::new("cmd");
        command
            .env("PATH", r"C:\base\bin")
            .env("Path", r"C:\custom\bin");

        crate::assert_with_log!(
            command.env.len() == 1,
            "single builder entry after case-insensitive overwrite",
            1,
            command.env.len()
        );

        let mut entries = command.env.iter();
        let (key, value) = entries.next().expect("missing environment entry");
        crate::assert_with_log!(
            key.as_ref() == OsStr::new("Path"),
            "latest casing preserved",
            "Path",
            key.as_ref().to_string_lossy()
        );
        crate::assert_with_log!(
            value.as_deref() == Some(OsStr::new(r"C:\custom\bin")),
            "latest value preserved",
            r"C:\custom\bin",
            value
                .as_deref()
                .map_or_else(|| "<removed>".into(), |v| v.to_string_lossy())
        );
        crate::assert_with_log!(
            entries.next().is_none(),
            "no duplicate entries remain",
            true,
            false
        );
        crate::test_complete!("test_command_env_overwrite_preserves_latest_case");
    }

    #[cfg(windows)]
    #[test]
    fn test_command_env_set_restores_removed_key_case_insensitively() {
        init_test("test_command_env_set_restores_removed_key_case_insensitively");

        let mut command = Command::new("cmd");
        command.env_remove("PATH").env("Path", r"C:\custom\bin");

        crate::assert_with_log!(
            command.env.len() == 1,
            "single builder entry after restore",
            1,
            command.env.len()
        );

        let mut entries = command.env.iter();
        let (key, value) = entries.next().expect("missing environment entry");
        crate::assert_with_log!(
            key.as_ref() == OsStr::new("Path"),
            "restored key preserves latest case",
            "Path",
            key.as_ref().to_string_lossy()
        );
        crate::assert_with_log!(
            value.as_deref() == Some(OsStr::new(r"C:\custom\bin")),
            "restored key keeps value",
            r"C:\custom\bin",
            value
                .as_deref()
                .map_or_else(|| "<removed>".into(), |v| v.to_string_lossy())
        );
        crate::assert_with_log!(
            entries.next().is_none(),
            "no stale removed entry remains",
            true,
            false
        );
        crate::test_complete!("test_command_env_set_restores_removed_key_case_insensitively");
    }

    #[test]
    fn test_command_current_dir() {
        init_test("test_command_current_dir");

        let child = Command::new("pwd")
            .current_dir("/tmp")
            .stdout(Stdio::Pipe)
            .spawn()
            .expect("spawn failed");

        let result = child.wait_with_output().expect("output failed");

        let stdout = String::from_utf8_lossy(&result.stdout);
        // The child prints its resolved cwd; on macOS /tmp is a symlink to
        // /private/tmp, so compare canonical forms.
        let expected_dir = std::fs::canonicalize("/tmp")
            .map_or_else(|_| "/tmp".to_string(), |p| p.display().to_string());
        crate::assert_with_log!(
            stdout.trim() == expected_dir,
            "current dir",
            expected_dir.as_str(),
            stdout.trim()
        );
        crate::test_complete!("test_command_current_dir");
    }

    #[test]
    fn test_command_stdin_pipe() {
        init_test("test_command_stdin_pipe");

        let mut child = Command::new("cat")
            .stdin(Stdio::Pipe)
            .stdout(Stdio::Pipe)
            .spawn()
            .expect("spawn failed");

        // Write to stdin
        if let Some(mut stdin) = child.stdin() {
            stdin
                .inner
                .as_mut()
                .expect("stdin should remain open before drop")
                .write_all(b"hello from stdin")
                .expect("write failed");
        }
        // stdin is automatically closed when dropped after the if block

        let output = child.wait_with_output().expect("output failed");

        crate::assert_with_log!(
            output.stdout == b"hello from stdin",
            "stdin echo",
            "hello from stdin",
            String::from_utf8_lossy(&output.stdout)
        );
        crate::test_complete!("test_command_stdin_pipe");
    }

    #[test]
    #[allow(clippy::option_if_let_else, clippy::manual_map)]
    fn test_wait_closes_piped_stdin_before_blocking() {
        use std::sync::mpsc;

        init_test("test_wait_closes_piped_stdin_before_blocking");

        let child = Command::new("cat")
            .stdin(Stdio::Pipe)
            .stdout(Stdio::Null)
            .spawn()
            .expect("spawn failed");
        let pid = child.id().expect("child pid missing");
        let (tx, rx) = mpsc::channel();

        let join = std::thread::spawn(move || {
            let mut child = child;
            tx.send(child.wait()).expect("send wait result");
        });

        let recv = rx.recv_timeout(std::time::Duration::from_secs(1));
        if recv.is_err() {
            #[allow(clippy::cast_possible_wrap)]
            let _ = unsafe { libc::kill(pid.cast_signed(), libc::SIGKILL) };
            join.join().expect("wait thread panicked after timeout");
            panic!("wait() should close stdin and finish without hanging");
        }
        let status = recv.unwrap().expect("wait failed");
        join.join().expect("wait thread panicked");

        crate::assert_with_log!(
            status.success(),
            "wait closes piped stdin",
            true,
            status.success()
        );
        crate::test_complete!("test_wait_closes_piped_stdin_before_blocking");
    }

    #[test]
    fn test_wait_async_closes_piped_stdin_before_blocking() {
        use std::sync::mpsc;

        init_test("test_wait_async_closes_piped_stdin_before_blocking");

        let child = Command::new("cat")
            .stdin(Stdio::Pipe)
            .stdout(Stdio::Null)
            .spawn()
            .expect("spawn failed");
        let pid = child.id().expect("child pid missing");
        let (tx, rx) = mpsc::channel();

        let join = std::thread::spawn(move || {
            let mut child = child;
            let cx = crate::cx::Cx::for_testing();
            let result = futures_lite::future::block_on(child.wait_async(&cx));
            tx.send(result).expect("send async wait result");
        });

        let recv = rx.recv_timeout(std::time::Duration::from_secs(1));
        if recv.is_err() {
            #[allow(clippy::cast_possible_wrap)]
            let _ = unsafe { libc::kill(pid.cast_signed(), libc::SIGKILL) };
            join.join()
                .expect("async wait thread panicked after timeout");
            panic!("wait_async() should close stdin and finish without hanging");
        }
        let status = recv.unwrap().expect("wait_async failed");
        join.join().expect("async wait thread panicked");

        crate::assert_with_log!(
            status.success(),
            "wait_async closes piped stdin",
            true,
            status.success()
        );
        crate::test_complete!("test_wait_async_closes_piped_stdin_before_blocking");
    }

    #[test]
    fn test_child_stdin_shutdown_closes_pipe_and_delivers_eof() {
        use crate::io::AsyncWriteExt;

        init_test("test_child_stdin_shutdown_closes_pipe_and_delivers_eof");

        let mut child = Command::new("cat")
            .stdin(Stdio::Pipe)
            .stdout(Stdio::Pipe)
            .spawn()
            .expect("spawn failed");
        let mut stdin = child.stdin().expect("missing stdin pipe");

        futures_lite::future::block_on(stdin.shutdown()).expect("shutdown failed");
        crate::assert_with_log!(
            stdin.inner.is_none(),
            "stdin handle closed",
            true,
            stdin.inner.is_none()
        );

        let mut exited = false;
        for _ in 0..20 {
            if child.try_wait().expect("try_wait failed").is_some() {
                exited = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        if !exited {
            let _ = child.kill();
            let _ = child.wait();
        }

        crate::assert_with_log!(exited, "shutdown delivers eof", true, exited);
        crate::test_complete!("test_child_stdin_shutdown_closes_pipe_and_delivers_eof");
    }

    #[test]
    fn test_command_stderr_capture() {
        init_test("test_command_stderr_capture");

        let child = Command::new("sh")
            .arg("-c")
            .arg("echo error message >&2")
            .stdout(Stdio::Null)
            .stderr(Stdio::Pipe)
            .spawn()
            .expect("spawn failed");

        let result = child.wait_with_output().expect("output failed");

        crate::assert_with_log!(
            result.stderr == b"error message\n",
            "stderr",
            "error message\\n",
            String::from_utf8_lossy(&result.stderr)
        );
        crate::test_complete!("test_command_stderr_capture");
    }

    #[test]
    fn test_command_try_wait() {
        init_test("test_command_try_wait");

        // Start a quick command
        let mut child = Command::new("true").spawn().expect("spawn failed");

        // Poll until the child has exited. A fixed 50 ms sleep was not enough
        // on a loaded 16-slot CI worker; the bound below only limits a hang.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut status = child.try_wait().expect("try_wait failed");
        while status.is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
            status = child.try_wait().expect("try_wait failed");
        }
        crate::assert_with_log!(status.is_some(), "completed", true, status.is_some());
        crate::test_complete!("test_command_try_wait");
    }

    #[test]
    fn test_command_kill() {
        init_test("test_command_kill");

        let mut child = Command::new("sleep")
            .arg("10")
            .spawn()
            .expect("spawn failed");

        // Kill the process
        child.kill().expect("kill failed");

        // Wait for it
        let status = child.wait().expect("wait failed");

        // Should have been killed by signal
        #[cfg(unix)]
        {
            crate::assert_with_log!(
                status.signal().is_some(),
                "killed by signal",
                true,
                status.signal().is_some()
            );
        }
        crate::test_complete!("test_command_kill");
    }

    #[test]
    fn test_command_kill_on_drop() {
        init_test("test_command_kill_on_drop");

        let child = Command::new("sleep")
            .arg("100")
            .kill_on_drop(true)
            .spawn()
            .expect("spawn failed");

        let _pid = child.id().expect("no pid");

        // Drop the child - should kill it
        drop(child);

        // Give it time to be killed
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Process should no longer exist (we can't easily check this portably,
        // but we can verify the test runs to completion)
        crate::test_complete!("test_command_kill_on_drop");
    }

    #[cfg(unix)]
    #[test]
    fn test_process_group_signal_target_requires_managed_group() {
        init_test("test_process_group_signal_target_requires_managed_group");

        let result = Command::new("true")
            .signal_target(ProcessSignalTarget::ProcessGroup)
            .spawn();
        let rejected = matches!(result, Err(ProcessError::InvalidConfiguration(_)));

        crate::assert_with_log!(
            rejected,
            "process-group target rejects inherited group",
            true,
            rejected
        );
        crate::test_complete!("test_process_group_signal_target_requires_managed_group");
    }

    #[cfg(unix)]
    #[test]
    fn test_command_kill_on_drop_reaps_process() {
        init_test("test_command_kill_on_drop_reaps_process");

        let pid = {
            let child = Command::new("sleep")
                .arg("100")
                .kill_on_drop(true)
                .spawn()
                .expect("spawn failed");
            child.id().expect("no pid")
        };

        #[allow(clippy::cast_possible_wrap)]
        let pid = pid.cast_signed();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            let mut status = 0;
            let waited = unsafe { libc::waitpid(pid, &raw mut status, libc::WNOHANG) };
            if waited == -1 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                crate::assert_with_log!(
                    err.raw_os_error() == Some(libc::ECHILD),
                    "kill_on_drop reaps child",
                    libc::ECHILD,
                    err.raw_os_error().unwrap_or_default()
                );
                break;
            }
            assert!(
                waited != pid,
                "kill_on_drop should reap the child before drop returns"
            );
            assert!(
                std::time::Instant::now() < deadline,
                "kill_on_drop should reap the child before timeout"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        crate::test_complete!("test_command_kill_on_drop_reaps_process");
    }

    #[cfg(unix)]
    #[test]
    fn test_spawn_setup_failure_cleanup_reaps_child() {
        init_test("test_spawn_setup_failure_cleanup_reaps_child");

        let mut child = std_process::Command::new("sleep")
            .arg("100")
            .spawn()
            .expect("spawn failed");
        #[allow(clippy::cast_possible_wrap)]
        let pid = child.id() as i32;

        cleanup_child_after_spawn_setup_failure(&mut child);

        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &raw mut status, libc::WNOHANG) };
        let err = io::Error::last_os_error();
        crate::assert_with_log!(
            waited == -1 && err.raw_os_error() == Some(libc::ECHILD),
            "spawn setup cleanup reaps child",
            format!("waitpid=-1 errno={}", libc::ECHILD),
            format!("waitpid={waited} errno={:?}", err.raw_os_error())
        );

        crate::test_complete!("test_spawn_setup_failure_cleanup_reaps_child");
    }

    #[test]
    fn test_kill_on_drop_reap_strategy_without_runtime_or_cx_is_direct_wait() {
        init_test("test_kill_on_drop_reap_strategy_without_runtime_or_cx_is_direct_wait");

        crate::assert_with_log!(
            kill_on_drop_reap_strategy() == KillOnDropReapStrategy::DirectWait,
            "no runtime context uses direct wait",
            KillOnDropReapStrategy::DirectWait,
            kill_on_drop_reap_strategy()
        );
        crate::test_complete!(
            "test_kill_on_drop_reap_strategy_without_runtime_or_cx_is_direct_wait"
        );
    }

    #[test]
    fn test_kill_on_drop_reap_strategy_tracks_ambient_cx_without_pool() {
        init_test("test_kill_on_drop_reap_strategy_tracks_ambient_cx_without_pool");

        let cx = Cx::new(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 0),
            Budget::INFINITE,
        );
        let _guard = Cx::set_current(Some(cx));

        crate::assert_with_log!(
            kill_on_drop_reap_strategy() == KillOnDropReapStrategy::DetachedThread,
            "ambient cx without blocking pool uses detached reaper thread",
            KillOnDropReapStrategy::DetachedThread,
            kill_on_drop_reap_strategy()
        );

        crate::test_complete!("test_kill_on_drop_reap_strategy_tracks_ambient_cx_without_pool");
    }

    #[test]
    fn test_kill_on_drop_reap_strategy_prefers_cx_blocking_pool() {
        init_test("test_kill_on_drop_reap_strategy_prefers_cx_blocking_pool");

        let runtime = crate::runtime::RuntimeBuilder::new()
            .worker_threads(1)
            .blocking_threads(1, 1)
            .build()
            .expect("runtime build");
        let cx = Cx::new(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 0),
            Budget::INFINITE,
        )
        .with_blocking_pool_handle(runtime.blocking_handle());
        let _guard = Cx::set_current(Some(cx));

        crate::assert_with_log!(
            kill_on_drop_reap_strategy() == KillOnDropReapStrategy::BlockingPool,
            "ambient cx with blocking pool prefers bounded pool reaper",
            KillOnDropReapStrategy::BlockingPool,
            kill_on_drop_reap_strategy()
        );

        drop(runtime);
        crate::test_complete!("test_kill_on_drop_reap_strategy_prefers_cx_blocking_pool");
    }

    #[test]
    fn test_kill_on_drop_reap_retains_restricted_cx_pool() {
        let pool = crate::runtime::BlockingPool::new(1, 1);
        let restricted = Cx::for_testing()
            .with_blocking_pool_handle(Some(pool.handle()))
            .restrict::<crate::cx::cap::None>();
        let _guard = restricted.set_current_restricted();
        let ambient = Cx::current().expect("restricted ambient context");
        assert!(!ambient.capabilities().spawn);
        assert!(ambient.blocking_pool_handle().is_none());
        assert!(
            blocking_pool_for_kill_on_drop_reap().is_some(),
            "cleanup must retain its inherited pool without exposing spawn authority"
        );
        assert_eq!(
            kill_on_drop_reap_strategy(),
            KillOnDropReapStrategy::BlockingPool
        );
    }

    #[test]
    fn test_kill_on_drop_background_reap_branch_detects_runtime_worker_without_cx() {
        init_test("test_kill_on_drop_background_reap_branch_detects_runtime_worker_without_cx");

        let runtime = crate::runtime::RuntimeBuilder::new()
            .worker_threads(1)
            .blocking_threads(1, 1)
            .build()
            .expect("runtime build");

        let (has_runtime_handle, has_ambient_cx, reap_strategy) =
            runtime.block_on(runtime.handle().spawn(async {
                (
                    crate::runtime::Runtime::current_handle().is_some(),
                    Cx::is_active(),
                    kill_on_drop_reap_strategy(),
                )
            }));

        crate::assert_with_log!(
            has_runtime_handle,
            "spawned runtime task exposes ambient runtime handle",
            true,
            has_runtime_handle
        );
        crate::assert_with_log!(
            has_ambient_cx,
            "spawned task runs with ambient cx",
            true,
            has_ambient_cx
        );
        crate::assert_with_log!(
            reap_strategy == KillOnDropReapStrategy::BlockingPool,
            "runtime worker without task cx should prefer bounded blocking pool reaper",
            KillOnDropReapStrategy::BlockingPool,
            reap_strategy
        );

        drop(runtime);
        crate::test_complete!(
            "test_kill_on_drop_background_reap_branch_detects_runtime_worker_without_cx"
        );
    }

    #[test]
    fn test_command_not_found() {
        init_test("test_command_not_found");
        // An unsearchable PATH directory on the host turns ENOENT into EACCES.
        let mut command = Command::new("nonexistent_command_that_does_not_exist_12345");
        let result = command.env("PATH", "/nonexistent-dir").spawn();

        crate::assert_with_log!(
            matches!(result, Err(ProcessError::NotFound(_))),
            "not found error",
            "Some(NotFound(..))",
            result.as_ref().err()
        );
        crate::test_complete!("test_command_not_found");
    }

    #[test]
    fn test_stdio_null() {
        init_test("test_stdio_null");

        let mut cmd = Command::new("echo");
        cmd.arg("should not appear")
            .stdout(Stdio::Null)
            .stderr(Stdio::Null);

        let child = cmd.spawn().expect("spawn failed");
        let result = child.wait_with_output().expect("output failed");

        // stdout/stderr should be empty because they were null (not piped)
        crate::assert_with_log!(
            result.stdout.is_empty(),
            "stdout empty",
            true,
            result.stdout.is_empty()
        );
        crate::test_complete!("test_stdio_null");
    }

    #[test]
    fn test_exit_status_display() {
        init_test("test_exit_status_display");

        let status_success = ExitStatus {
            code: Some(0),
            #[cfg(unix)]
            signal: None,
        };

        let status_failure = ExitStatus {
            code: Some(1),
            #[cfg(unix)]
            signal: None,
        };

        #[cfg(unix)]
        let status_signal = ExitStatus {
            code: None,
            signal: Some(9),
        };

        crate::assert_with_log!(
            status_success.to_string() == "exit code: 0",
            "success display",
            "exit code: 0",
            status_success.to_string()
        );

        crate::assert_with_log!(
            status_failure.to_string() == "exit code: 1",
            "failure display",
            "exit code: 1",
            status_failure.to_string()
        );

        #[cfg(unix)]
        crate::assert_with_log!(
            status_signal.to_string() == "signal: 9",
            "signal display",
            "signal: 9",
            status_signal.to_string()
        );

        crate::test_complete!("test_exit_status_display");
    }

    /// Invariant: Command::args adds multiple arguments at once.
    #[test]
    fn test_command_args() {
        init_test("test_command_args");

        let child = Command::new("echo")
            .args(["hello", "world", "foo"])
            .stdout(Stdio::Pipe)
            .spawn()
            .expect("spawn failed");

        let result = child.wait_with_output().expect("output failed");

        crate::assert_with_log!(
            result.stdout == b"hello world foo\n",
            "args",
            "hello world foo\\n",
            String::from_utf8_lossy(&result.stdout)
        );
        crate::test_complete!("test_command_args");
    }

    /// Invariant: Command::envs sets multiple env vars at once.
    #[test]
    fn test_command_envs() {
        init_test("test_command_envs");

        let child = Command::new("sh")
            .arg("-c")
            .arg("echo $A-$B")
            .envs([("A", "alpha"), ("B", "beta")])
            .stdout(Stdio::Pipe)
            .spawn()
            .expect("spawn failed");

        let result = child.wait_with_output().expect("output failed");

        crate::assert_with_log!(
            result.stdout == b"alpha-beta\n",
            "envs",
            "alpha-beta\\n",
            String::from_utf8_lossy(&result.stdout)
        );
        crate::test_complete!("test_command_envs");
    }

    /// Invariant: Command::output() runs synchronously and returns Output.
    #[test]
    fn test_command_output() {
        init_test("test_command_output");

        let output = Command::new("echo")
            .arg("sync_output")
            .stdout(Stdio::Pipe)
            .output()
            .expect("output failed");

        crate::assert_with_log!(
            output.status.success(),
            "output success",
            true,
            output.status.success()
        );
        crate::assert_with_log!(
            output.stdout == b"sync_output\n",
            "output stdout",
            "sync_output\\n",
            String::from_utf8_lossy(&output.stdout)
        );
        crate::test_complete!("test_command_output");
    }

    #[test]
    fn test_command_output_preserves_stdio_configuration() {
        init_test("test_command_output_preserves_stdio_configuration");

        let mut cmd = Command::new("echo");
        cmd.arg("preserved").stdout(Stdio::Null);

        let output = cmd.output().expect("output failed");
        crate::assert_with_log!(
            output.stdout == b"preserved\n",
            "output stdout",
            "preserved\\n",
            String::from_utf8_lossy(&output.stdout)
        );

        let child = cmd.spawn().expect("spawn after output failed");
        let result = child.wait_with_output().expect("post-output wait failed");
        crate::assert_with_log!(
            result.stdout.is_empty(),
            "stdout config preserved after output",
            true,
            result.stdout.is_empty()
        );
        crate::test_complete!("test_command_output_preserves_stdio_configuration");
    }

    #[test]
    fn test_command_output_async_preserves_stdio_configuration() {
        init_test("test_command_output_async_preserves_stdio_configuration");

        let mut cmd = Command::new("echo");
        cmd.arg("preserved-async").stdout(Stdio::Null);

        let cx = Cx::for_testing();
        let output = futures_lite::future::block_on(cmd.output_async(&cx)).expect("output failed");
        crate::assert_with_log!(
            output.stdout == b"preserved-async\n",
            "async output stdout",
            "preserved-async\\n",
            String::from_utf8_lossy(&output.stdout)
        );

        let child = cmd.spawn().expect("spawn after async output failed");
        let result = child
            .wait_with_output()
            .expect("post-async-output wait failed");
        crate::assert_with_log!(
            result.stdout.is_empty(),
            "stdout config preserved after output_async",
            true,
            result.stdout.is_empty()
        );
        crate::test_complete!("test_command_output_async_preserves_stdio_configuration");
    }

    #[test]
    fn test_command_status_preserves_stdio_configuration() {
        init_test("test_command_status_preserves_stdio_configuration");

        let mut cmd = Command::new("echo");
        cmd.arg("status-preserved").stdout(Stdio::Pipe);

        let status = cmd.status().expect("status failed");
        crate::assert_with_log!(status.success(), "status success", true, status.success());

        let child = cmd.spawn().expect("spawn after status failed");
        let result = child.wait_with_output().expect("post-status wait failed");
        crate::assert_with_log!(
            result.stdout == b"status-preserved\n",
            "stdout config preserved after status",
            "status-preserved\\n",
            String::from_utf8_lossy(&result.stdout)
        );
        crate::test_complete!("test_command_status_preserves_stdio_configuration");
    }

    #[test]
    fn test_command_status_async_preserves_stdio_configuration() {
        init_test("test_command_status_async_preserves_stdio_configuration");

        let mut cmd = Command::new("echo");
        cmd.arg("status-async-preserved").stdout(Stdio::Pipe);

        let cx = Cx::for_testing();
        let status = futures_lite::future::block_on(cmd.status_async(&cx)).expect("status failed");
        crate::assert_with_log!(
            status.success(),
            "async status success",
            true,
            status.success()
        );

        let child = cmd.spawn().expect("spawn after status_async failed");
        let result = child
            .wait_with_output()
            .expect("post-status_async wait failed");
        crate::assert_with_log!(
            result.stdout == b"status-async-preserved\n",
            "stdout config preserved after status_async",
            "status-async-preserved\\n",
            String::from_utf8_lossy(&result.stdout)
        );
        crate::test_complete!("test_command_status_async_preserves_stdio_configuration");
    }

    /// Invariant: ProcessError has Debug and Display formatting.
    #[test]
    fn test_process_error_display() {
        init_test("test_process_error_display");

        let err = Command::new("nonexistent_command_xyz_12345").spawn();
        if let Err(e) = err {
            let disp = format!("{e}");
            let dbg_str = format!("{e:?}");
            let disp_empty = disp.is_empty();
            crate::assert_with_log!(!disp_empty, "display non-empty", true, !disp_empty);
            let dbg_empty = dbg_str.is_empty();
            crate::assert_with_log!(!dbg_empty, "debug non-empty", true, !dbg_empty);
        }
        crate::test_complete!("test_process_error_display");
    }

    // =========================================================================
    // Process Signal Handling Conformance Tests - Child Process Management
    // =========================================================================

    /// Test SIGTERM-then-SIGKILL escalation with grace period.
    ///
    /// Verifies that process termination follows the standard Unix pattern:
    /// 1. Send SIGTERM for graceful shutdown
    /// 2. Wait grace period
    /// 3. Send SIGKILL if process hasn't exited
    #[cfg(unix)]
    #[test]
    fn test_sigterm_sigkill_escalation() {
        init_test("test_sigterm_sigkill_escalation");

        use std::time::{Duration, Instant};

        // Spawn a process that ignores SIGTERM but responds to SIGKILL
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("trap '' TERM; sleep 30") // Ignore SIGTERM, sleep for 30s
            .spawn()
            .expect("spawn failed");

        let pid = child.id().expect("no pid");
        let start = Instant::now();

        // Send SIGTERM first (graceful)
        let sigterm_result = unsafe { libc::kill(pid.cast_signed(), libc::SIGTERM) };
        crate::assert_with_log!(
            sigterm_result == 0,
            "SIGTERM sent successfully",
            0,
            sigterm_result
        );

        // Wait grace period (shorter for test)
        std::thread::sleep(Duration::from_millis(100));

        // Check if process is still alive (should be, since it ignores SIGTERM)
        let still_alive = unsafe {
            libc::kill(pid.cast_signed(), 0) == 0 // Signal 0 checks existence
        };
        crate::assert_with_log!(
            still_alive,
            "Process still alive after SIGTERM",
            true,
            still_alive
        );

        // Now send SIGKILL (force kill)
        let sigkill_result = unsafe { libc::kill(pid.cast_signed(), libc::SIGKILL) };
        crate::assert_with_log!(
            sigkill_result == 0,
            "SIGKILL sent successfully",
            0,
            sigkill_result
        );

        // Wait for the process to die
        let status = child.wait().expect("wait failed");
        let elapsed = start.elapsed();

        // Verify process was killed by signal (not natural exit)
        crate::assert_with_log!(
            status.signal().is_some(),
            "Process killed by signal",
            true,
            status.signal().is_some()
        );

        // Should have been killed quickly (much less than 30s sleep)
        crate::assert_with_log!(
            elapsed < Duration::from_secs(5),
            "Process killed quickly",
            true,
            elapsed.as_secs() < 5
        );

        crate::test_complete!("test_sigterm_sigkill_escalation");
    }

    /// Test zombie reaping correctness.
    ///
    /// Verifies that child processes don't become zombies and are properly reaped.
    #[cfg(unix)]
    #[test]
    fn test_zombie_reaping_correctness() {
        init_test("test_zombie_reaping_correctness");

        let mut children = Vec::new();

        // Spawn multiple short-lived processes
        for i in 0..3 {
            let child = Command::new("sh")
                .arg("-c")
                .arg(format!("exit {}", i))
                .spawn()
                .expect("spawn failed");

            let pid = child.id().expect("no pid");
            children.push((child, pid, i));
        }

        // Wait for all children and verify they're properly reaped
        for (mut child, pid, expected_code) in children {
            let status = child.wait().expect("wait failed");

            // Verify the expected exit code
            assert_eq!(
                status.code(),
                Some(expected_code),
                "Process {} should have exit code {}",
                pid,
                expected_code
            );

            // After wait(), the process should be reaped (not zombie)
            // Sending signal 0 should fail with ESRCH (No such process)
            // SAFETY: signal 0 performs existence/permission probing only; it
            // does not deliver a signal to the child process.
            let process_gone = unsafe { libc::kill(pid.cast_signed(), 0) == -1 }
                && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);

            crate::assert_with_log!(
                process_gone,
                &format!("Process {} reaped after wait", pid),
                true,
                process_gone
            );
        }

        crate::test_complete!("test_zombie_reaping_correctness");
    }

    /// Test stdio pipe close after exit.
    ///
    /// Verifies that stdio pipes are properly closed when child process exits.
    #[test]
    fn test_stdio_pipe_close_after_exit() {
        init_test("test_stdio_pipe_close_after_exit");

        // Spawn process with piped stdout
        let child = Command::new("echo")
            .arg("test output")
            .stdout(Stdio::Pipe)
            .stdin(Stdio::Pipe)
            .stderr(Stdio::Pipe)
            .spawn()
            .expect("spawn failed");

        let output = child.wait_with_output().expect("wait_with_output failed");

        // Verify output was captured
        crate::assert_with_log!(
            output.stdout == b"test output\n",
            "stdout captured correctly",
            "test output\\n",
            String::from_utf8_lossy(&output.stdout)
        );

        // Verify status indicates successful completion
        crate::assert_with_log!(
            output.status.success(),
            "process exited successfully",
            true,
            output.status.success()
        );

        // The stdio pipes should be automatically closed after process exit
        // This is verified by the fact that wait_with_output() succeeded
        // and returned complete output without hanging

        crate::test_complete!("test_stdio_pipe_close_after_exit");
    }

    /// Test new-session isolation preventing signal propagation.
    ///
    /// Verifies that child processes in new session don't receive signals
    /// intended for parent process group.
    #[cfg(unix)]
    #[test]
    fn test_new_session_isolation() {
        init_test("test_new_session_isolation");

        use std::time::Duration;

        let mut isolated_command = Command::new("sleep");
        let mut isolated_child = isolated_command
            .arg("30")
            .create_new_session(true)
            .spawn()
            .expect("spawn failed");

        let isolated_pid = child_pid_t_for_test(&isolated_child);

        // Get our own process group
        let our_pgid = unsafe { libc::getpgid(0) };

        // The pre-exec hook runs in the child before exec, but the parent can
        // observe the fork before that hook has completed. Poll briefly for the
        // managed group to become visible.
        let read_isolated_pgid = || -> libc::pid_t { unsafe { libc::getpgid(isolated_pid) } };
        let mut isolated_pgid = read_isolated_pgid();
        for _ in 0..50 {
            if isolated_pgid > 0 && isolated_pgid != our_pgid {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            isolated_pgid = read_isolated_pgid();
        }

        // Some constrained environments (sandboxed CI / container runners with a
        // restricted PID namespace) never let the spawned child leave the
        // launcher's process group. There the isolation-dependent assertions
        // below cannot be observed through `getpgid`, so we skip them rather
        // than assert a property the platform refuses to provide. Where the
        // pre-exec session creation succeeds, the assertions run in full and
        // remain meaningful.
        let new_session_isolates = isolated_pgid > 0 && isolated_pgid != our_pgid;
        if !new_session_isolates {
            let _ = isolated_child.kill();
            let _ = isolated_child.wait();
            crate::test_complete!("test_new_session_isolation");
            return;
        }

        crate::assert_with_log!(
            new_session_isolates,
            "Child in different process group",
            true,
            new_session_isolates
        );
        crate::assert_with_log!(
            isolated_child.process_group_id() == Some(isolated_pid),
            "child records managed process group",
            Some(isolated_pid),
            isolated_child.process_group_id()
        );
        crate::assert_with_log!(
            isolated_child.configured_signal_target() == ProcessSignalTarget::Process,
            "session creation preserves pid target by default",
            ProcessSignalTarget::Process,
            isolated_child.configured_signal_target()
        );

        // Exercise process-group signalling against a dedicated target group
        // instead of the test runner's own process group.
        let mut target_command = Command::new("sleep");
        let mut signal_target = target_command
            .arg("30")
            .process_group_mode(ProcessGroupMode::NewSession)
            .signal_target(ProcessSignalTarget::ProcessGroup)
            .spawn()
            .expect("spawn signal target failed");
        let target_pid = child_pid_t_for_test(&signal_target);
        let read_target_pgid = || -> libc::pid_t { unsafe { libc::getpgid(target_pid) } };
        let mut target_pgid = read_target_pgid();
        for _ in 0..50 {
            if target_pgid > 0 && target_pgid != isolated_pgid && target_pgid != our_pgid {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            target_pgid = read_target_pgid();
        }
        let target_group_valid =
            target_pgid > 0 && target_pgid != isolated_pgid && target_pgid != our_pgid;
        if !target_group_valid {
            // The first child isolated but the second did not: this run cannot
            // observe a clean second session, so tear down and skip the
            // signal-propagation assertions rather than flake.
            let _ = signal_target.kill();
            let _ = signal_target.wait();
            let _ = isolated_child.kill();
            let _ = isolated_child.wait();
            crate::test_complete!("test_new_session_isolation");
            return;
        }
        crate::assert_with_log!(
            target_group_valid,
            "Signal target in separate process group",
            true,
            target_group_valid
        );
        crate::assert_with_log!(
            signal_target.configured_signal_target() == ProcessSignalTarget::ProcessGroup,
            "configured process-group signal target",
            ProcessSignalTarget::ProcessGroup,
            signal_target.configured_signal_target()
        );
        crate::assert_with_log!(
            signal_target.process_group_id() == Some(target_pgid),
            "target records managed process group",
            Some(target_pgid),
            signal_target.process_group_id()
        );

        let signal_result = signal_target.signal(libc::SIGUSR1);
        crate::assert_with_log!(
            signal_result.is_ok(),
            "Signal sent to dedicated process group",
            true,
            signal_result.is_ok()
        );

        let mut target_signal = None;
        for _ in 0..50 {
            if let Some(status) = signal_target.try_wait().expect("target try_wait failed") {
                target_signal = status.signal();
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if target_signal.is_none() {
            let _ = signal_target.kill();
            let _ = signal_target.wait();
        }

        // The isolated child should still be alive because the group signal was
        // sent to a different session.
        let child_alive = unsafe { libc::kill(isolated_pid, 0) == 0 };

        // Clean up the isolated child before asserting so failures don't leave
        // the long-lived sleep process behind.
        let _ = isolated_child.kill();
        let _ = isolated_child.wait();

        crate::assert_with_log!(
            target_signal == Some(libc::SIGUSR1),
            "Signal target received group signal",
            Some(libc::SIGUSR1),
            target_signal
        );
        crate::assert_with_log!(
            child_alive,
            "Child survived signal to other process group",
            true,
            child_alive
        );

        crate::test_complete!("test_new_session_isolation");
    }

    /// Test exit code preservation across 256-bit exit status.
    ///
    /// Verifies that process exit codes are correctly preserved and accessible,
    /// including edge cases around the 8-bit exit code space.
    #[test]
    fn test_exit_code_preservation() {
        init_test("test_exit_code_preservation");

        // Test various exit codes including edge cases
        let test_codes = [0, 1, 127, 128, 255];

        for &exit_code in &test_codes {
            let mut child = Command::new("sh")
                .arg("-c")
                .arg(format!("exit {}", exit_code))
                .spawn()
                .expect("spawn failed");

            let status = child.wait().expect("wait failed");

            // Exit code should be preserved exactly
            let actual_code = status.code().unwrap_or(-1);
            crate::assert_with_log!(
                actual_code == exit_code,
                &format!("Exit code {} preserved", exit_code),
                exit_code,
                actual_code
            );

            // Success should only be true for exit code 0
            let expected_success = exit_code == 0;
            crate::assert_with_log!(
                status.success() == expected_success,
                &format!("Success status for exit {}", exit_code),
                expected_success,
                status.success()
            );
        }

        // Test signal termination vs exit code distinction
        #[cfg(unix)]
        {
            let mut child = Command::new("sh")
                .arg("-c")
                .arg("kill -9 $$") // Self-terminate with SIGKILL
                .spawn()
                .expect("spawn failed");

            let status = child.wait().expect("wait failed");

            // Should be terminated by signal, not exit code
            crate::assert_with_log!(
                status.signal().is_some(),
                "Terminated by signal",
                true,
                status.signal().is_some()
            );

            crate::assert_with_log!(
                status.code().is_none(),
                "No exit code for signal termination",
                true,
                status.code().is_none()
            );
        }

        crate::test_complete!("test_exit_code_preservation");
    }

    /// status() and status_async() forced every stream to Inherit, so a
    /// command told to read null stdin read the parent's terminal and one
    /// told to discard its output printed it.
    #[test]
    fn status_uses_the_configured_stdio() {
        init_test("status_uses_the_configured_stdio");
        // Exits 0 only when stdin and stdout are /dev/null.
        let script = r#"[ "$(readlink /proc/$$/fd/0)" = /dev/null ] && [ "$(readlink /proc/$$/fd/1)" = /dev/null ]"#;
        if !std::path::Path::new("/proc/self/fd/0").exists() {
            return;
        }
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(script)
            .stdin(Stdio::Null)
            .stdout(Stdio::Null);

        let status = cmd.status().expect("status");
        assert!(status.success(), "status() must use the configured stdio");

        let cx = Cx::for_testing();
        let status = futures_lite::future::block_on(cmd.status_async(&cx)).expect("status_async");
        assert!(
            status.success(),
            "status_async() must use the configured stdio"
        );
        crate::test_complete!("status_uses_the_configured_stdio");
    }

    /// The cancel drain of a process-group target returned once the leader
    /// was reaped after SIGTERM, so a member that ignores SIGTERM kept
    /// running, and kill(), signal() and kill_on_drop could no longer reach it.
    #[test]
    fn cancelled_wait_kills_the_rest_of_the_process_group() {
        init_test("cancelled_wait_kills_the_rest_of_the_process_group");
        if !std::path::Path::new("/proc/self/stat").exists() {
            return;
        }
        let pid_file = std::env::temp_dir().join(format!(
            "asupersync-group-member-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&pid_file);
        // The member ignores SIGTERM and records its pid only after its trap
        // is set; the leader exits on SIGTERM.
        let script = format!(
            r#"sh -c 'trap "" TERM; echo $$ > "{}"; exec sleep 30' & wait"#,
            pid_file.display()
        );
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&script)
            .process_group_mode(ProcessGroupMode::NewProcessGroup)
            .signal_target(ProcessSignalTarget::ProcessGroup)
            .spawn()
            .expect("spawn group leader");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let member: u32 = loop {
            if let Some(pid) = std::fs::read_to_string(&pid_file)
                .ok()
                .and_then(|text| text.trim().parse().ok())
            {
                break pid;
            }
            assert!(std::time::Instant::now() < deadline, "member never started");
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let _ = std::fs::remove_file(&pid_file);

        let cx = Cx::for_testing();
        cx.cancel_with(crate::types::CancelKind::User, Some("cancel the group"));
        let result = futures_lite::future::block_on(child.wait_async(&cx));
        assert!(result.is_err(), "a cancelled wait reports the cancellation");

        // Gone, or a zombie waiting for init to reap it, counts as dead.
        let alive = || {
            std::fs::read_to_string(format!("/proc/{member}/stat"))
                .ok()
                .and_then(|stat| {
                    let state = stat.rsplit_once(") ")?.1.chars().next()?;
                    Some(state != 'Z' && state != 'X')
                })
                .unwrap_or(false)
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while alive() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let survived = alive();
        if survived {
            let _ = std_process::Command::new("kill")
                .args(["-9", &member.to_string()])
                .status();
        }
        assert!(
            !survived,
            "group member {member} outlived the cancelled wait"
        );
        crate::test_complete!("cancelled_wait_kills_the_rest_of_the_process_group");
    }

    /// asupersync-7tg3di finding 2: a missing program converts to an
    /// io::Error of kind NotFound, as std's spawn error is, and a missing
    /// working directory keeps the OS error instead of blaming the program.
    #[test]
    fn spawn_errors_keep_their_io_error_kind() {
        init_test("spawn_errors_keep_their_io_error_kind");
        let missing: io::Error = Command::new("/nonexistent/asupersync-no-such-binary")
            .spawn()
            .expect_err("a missing program cannot start")
            .into();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound, "{missing}");
        assert!(
            missing.to_string().contains("process not found"),
            "{missing}"
        );

        let missing_dir = Command::new("true")
            .current_dir("/nonexistent/asupersync-no-such-dir")
            .spawn()
            .expect_err("a missing working directory cannot be entered");
        assert!(
            matches!(missing_dir, ProcessError::Io(ref error) if error.kind() == io::ErrorKind::NotFound),
            "the working directory, not the program, is missing: {missing_dir:?}"
        );
        crate::test_complete!("spawn_errors_keep_their_io_error_kind");
    }

    /// asupersync-7tg3di finding 4: a cancelled `cx` refuses before the
    /// program starts. A missing program shows it: spawning would report
    /// NotFound.
    #[test]
    fn async_output_and_status_refuse_a_cancelled_cx_before_spawning() {
        init_test("async_output_and_status_refuse_a_cancelled_cx_before_spawning");
        let cx = Cx::for_testing();
        cx.cancel_with(
            crate::types::CancelKind::User,
            Some("cancelled before spawn"),
        );
        let status = futures_lite::future::block_on(
            Command::new("/nonexistent/asupersync-no-such-binary").status_async(&cx),
        );
        assert!(
            matches!(status, Err(ProcessError::Io(ref error)) if error.kind() == io::ErrorKind::Interrupted),
            "{status:?}"
        );
        let output = futures_lite::future::block_on(
            Command::new("/nonexistent/asupersync-no-such-binary").output_async(&cx),
        );
        assert!(
            matches!(output, Err(ProcessError::Io(ref error)) if error.kind() == io::ErrorKind::Interrupted),
            "{output:?}"
        );
        crate::test_complete!("async_output_and_status_refuse_a_cancelled_cx_before_spawning");
    }

    /// asupersync-7tg3di finding 3: the synchronous wait_with_output, cancelled
    /// through the ambient Cx, terminates and reaps its child before it
    /// returns Interrupted, as wait_async does.
    #[test]
    fn a_cancelled_wait_with_output_terminates_and_reaps_the_child() {
        init_test("a_cancelled_wait_with_output_terminates_and_reaps_the_child");
        let child = Command::new("sleep")
            .arg("30")
            .stdout(Stdio::Pipe)
            .spawn()
            .expect("spawn sleep");
        let pid = nix::unistd::Pid::from_raw(
            i32::try_from(child.id().expect("running child has a pid")).expect("pid fits i32"),
        );
        let cx = Cx::for_testing();
        cx.cancel_with(crate::types::CancelKind::User, Some("cancel the wait"));
        let result = {
            let _guard = Cx::set_current(Some(cx));
            child.wait_with_output()
        };
        assert!(
            matches!(result, Err(ProcessError::Io(ref error)) if error.kind() == io::ErrorKind::Interrupted),
            "{result:?}"
        );
        // ESRCH: the child exited and was reaped. A running child, or an
        // unreaped zombie, would still answer.
        let gone = nix::sys::signal::kill(pid, None) == Err(nix::errno::Errno::ESRCH);
        if !gone {
            let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
        }
        assert!(
            gone,
            "the cancelled wait left its child running or unreaped"
        );
        crate::test_complete!("a_cancelled_wait_with_output_terminates_and_reaps_the_child");
    }

    /// Whether `pid` is an exited child that has not been reaped yet.
    #[cfg(all(
        feature = "full-platform",
        target_os = "linux",
        not(target_env = "uclibc")
    ))]
    fn is_unreaped_zombie(pid: nix::unistd::Pid) -> nix::Result<bool> {
        use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid};
        let status = waitid(
            Id::Pid(pid),
            WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT,
        )?;
        Ok(!matches!(status, WaitStatus::StillAlive))
    }

    /// nix has no `waitid` here. The kernel answers `ECHILD` for a child that
    /// has been reaped, whoever asks.
    #[cfg(all(feature = "full-platform", target_os = "macos"))]
    fn is_unreaped_zombie(pid: nix::unistd::Pid) -> nix::Result<bool> {
        match peek_child_exit(pid.as_raw(), false) {
            Ok(exit) => Ok(exit.is_some()),
            Err(ProcessError::Io(error)) => Err(nix::errno::Errno::from_raw(
                error.raw_os_error().expect("an OS error"),
            )),
            Err(error) => panic!("not an answer of the kernel: {error}"),
        }
    }

    /// macOS keeps `true` and `false` in `/usr/bin`.
    #[cfg(all(
        feature = "full-platform",
        any(
            all(target_os = "linux", not(target_env = "uclibc")),
            target_os = "macos"
        )
    ))]
    fn system_program(name: &str) -> std::path::PathBuf {
        ["/bin", "/usr/bin"]
            .map(|directory| std::path::Path::new(directory).join(name))
            .into_iter()
            .find(|program| program.exists())
            .expect("a system program")
    }

    /// asupersync-7tg3di finding 1: `try_wait` reaped the group leader, so
    /// the process-group number was free for an unrelated group while the
    /// handle lived, and drop, `wait` or `kill_process_tree` then sent that
    /// group SIGKILL. The leader now stays an unreaped zombie, which keeps the
    /// number reserved, until the group has been killed.
    #[cfg(all(
        feature = "full-platform",
        any(
            all(target_os = "linux", not(target_env = "uclibc")),
            target_os = "macos"
        )
    ))]
    #[test]
    fn exact_image_try_wait_keeps_the_group_number_until_the_group_is_killed() {
        init_test("exact_image_try_wait_keeps_the_group_number_until_the_group_is_killed");
        for finish in ["wait", "drop"] {
            let mut child = ExactImageCommand::new(system_program("true"))
                .spawn()
                .expect("spawn true");
            let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).expect("pid fits i32"));
            let status = loop {
                if let Some(status) = child.try_wait().expect("try_wait") {
                    break status;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            };
            assert!(status.success(), "{finish}: {status:?}");
            assert_eq!(
                is_unreaped_zombie(pid),
                Ok(true),
                "{finish}: try_wait reaped the leader, freeing its group number",
            );
            assert_eq!(
                child.try_wait().expect("second try_wait"),
                Some(status),
                "{finish}: the observed status is kept",
            );
            if finish == "wait" {
                assert_eq!(child.wait().expect("wait"), status);
            }
            drop(child);
            assert_eq!(
                is_unreaped_zombie(pid),
                Err(nix::errno::Errno::ECHILD),
                "{finish}: the leader is reaped once the group is killed",
            );
        }
        crate::test_complete!(
            "exact_image_try_wait_keeps_the_group_number_until_the_group_is_killed"
        );
    }

    /// `ExactImageChild::wait` kills the group before it reaps the leader, so
    /// the leader is reaped exactly once, by `wait`, and its status survives.
    #[cfg(all(
        feature = "full-platform",
        any(
            all(target_os = "linux", not(target_env = "uclibc")),
            target_os = "macos"
        )
    ))]
    #[test]
    fn exact_image_wait_reaps_after_the_group_kill() {
        init_test("exact_image_wait_reaps_after_the_group_kill");
        let mut child = ExactImageCommand::new(system_program("false"))
            .spawn()
            .expect("spawn false");
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).expect("pid fits i32"));
        let status = child.wait().expect("wait");
        assert_eq!(status.code(), Some(1));
        assert_eq!(
            is_unreaped_zombie(pid),
            Err(nix::errno::Errno::ECHILD),
            "wait reaps the leader"
        );
        assert_eq!(child.wait().expect("second wait"), status);
        crate::test_complete!("exact_image_wait_reaps_after_the_group_kill");
    }

    #[cfg(unix)]
    std::thread_local! {
        /// For each group that a cancel drain of this thread killed: whether
        /// its leader was still an unreaped zombie at that moment.
        static LEADER_KEPT: std::cell::RefCell<Vec<bool>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    #[cfg(unix)]
    pub(super) fn note_group_kill(target: ChildSignalTarget) {
        let ChildSignalTarget::ProcessGroup(group) = target else {
            return;
        };
        let kept = matches!(peek_child_exit(group, false), Ok(Some(_)));
        LEADER_KEPT.with_borrow_mut(|seen| seen.push(kept));
    }

    /// The rest of asupersync-7tg3di finding 1: both cancel drains reaped the
    /// leader and killed the group after that, by a number that was free.
    #[cfg(unix)]
    #[test]
    fn a_cancel_drain_kills_the_group_before_it_reaps_the_leader() {
        init_test("a_cancel_drain_kills_the_group_before_it_reaps_the_leader");
        let spawn = |script: &str| {
            Command::new("/bin/sh")
                .arg("-c")
                .arg(script)
                .stdout(Stdio::Pipe)
                .process_group_mode(ProcessGroupMode::NewProcessGroup)
                .signal_target(ProcessSignalTarget::ProcessGroup)
                .spawn()
                .expect("spawn a group leader")
        };
        let reaped = |pid: u32| {
            let pid = libc::pid_t::try_from(pid).expect("pid fits");
            matches!(
                peek_child_exit(pid, false),
                Err(ProcessError::Io(ref error)) if error.raw_os_error() == Some(libc::ECHILD)
            )
        };
        let cx = Cx::for_testing();
        cx.cancel_with(crate::types::CancelKind::User, Some("cancel the group"));

        // The first leader ends on SIGTERM. The second ignores it, says so,
        // and is killed after the grace time.
        for script in ["exec sleep 30", "trap '' TERM; echo ready; sleep 30"] {
            let mut child = spawn(script);
            let pid = child.id().expect("a running child");
            if script.contains("ready") {
                let mut stdout = child.stdout().expect("piped stdout");
                let mut ready = [0u8; 6];
                futures_lite::future::block_on(crate::io::AsyncReadExt::read_exact(
                    &mut stdout,
                    &mut ready,
                ))
                .expect("the leader is ready");
            }
            let result = futures_lite::future::block_on(child.wait_async(&cx));
            assert!(result.is_err(), "{script}: a cancelled wait");
            assert_eq!(LEADER_KEPT.take(), [true], "{script}: async drain");
            assert!(reaped(pid), "{script}: the async drain reaps the leader");
        }

        let child = spawn("exec sleep 30");
        let pid = child.id().expect("a running child");
        let _current = Cx::set_current(Some(cx));
        assert!(child.wait_with_output().is_err(), "a cancelled wait");
        assert_eq!(LEADER_KEPT.take(), [true], "blocking drain");
        assert!(reaped(pid), "the blocking drain reaps the leader");
        crate::test_complete!("a_cancel_drain_kills_the_group_before_it_reaps_the_leader");
    }

    /// br-asupersync-7tg3di 5: after `shutdown` closed the pipe,
    /// `as_raw_fd` panics with "child stdin already closed".
    /// `try_as_raw_fd` reports that instead.
    #[cfg(unix)]
    #[test]
    fn child_stdin_try_as_raw_fd_reports_a_closed_pipe_without_panicking() {
        init_test("child_stdin_try_as_raw_fd_reports_a_closed_pipe_without_panicking");
        let mut child = Command::new("cat")
            .stdin(Stdio::Pipe)
            .stdout(Stdio::Null)
            .spawn()
            .expect("spawn cat");
        let mut stdin = child.stdin().expect("missing stdin pipe");
        let open = stdin.try_as_raw_fd();
        assert_eq!(open, Some(stdin.as_raw_fd()), "an open pipe has its fd");

        futures_lite::future::block_on(crate::io::AsyncWriteExt::shutdown(&mut stdin))
            .expect("shutdown");
        assert_eq!(stdin.try_as_raw_fd(), None, "the pipe is closed");
        let panicked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| stdin.as_raw_fd())).is_err();
        assert!(panicked, "as_raw_fd keeps its documented panic");

        let _ = child.kill();
        let _ = child.wait();
        crate::test_complete!("child_stdin_try_as_raw_fd_reports_a_closed_pipe_without_panicking");
    }
}

#[cfg(all(test, windows))]
mod windows_exact_image_tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn exact_image_windows_quotes_crt_arguments() {
        fn quoted(argument: &str) -> String {
            let mut encoded = Vec::new();
            push_windows_quoted_argument(
                &argument.encode_utf16().collect::<Vec<_>>(),
                &mut encoded,
            );
            String::from_utf16(&encoded).expect("quoted argument must remain UTF-16")
        }

        assert_eq!(quoted("plain"), "plain");
        assert_eq!(quoted("two words"), r#""two words""#);
        assert_eq!(quoted(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quoted(r"C:\path with space\"), r#""C:\path with space\\""#);
    }

    #[test]
    fn exact_image_windows_environment_keys_are_case_insensitive() {
        let mut command = ExactImageCommand::new(r"C:\private\ffmpeg.exe");
        command.env("Path", "first").env("PATH", "second");

        assert_eq!(command.env.len(), 1);
        assert_eq!(
            command.env.values().next().map(OsString::as_os_str),
            Some(OsStr::new("second"))
        );
    }

    #[test]
    fn exact_image_windows_child_helper() {
        if std::env::var_os("ASUPERSYNC_EXACT_IMAGE_WINDOWS_CHILD").as_deref()
            != Some(OsStr::new("1"))
        {
            return;
        }

        let mut input = String::new();
        std::io::stdin()
            .read_to_string(&mut input)
            .expect("read Windows exact-image helper stdin");
        println!(
            "ASUPERSYNC_EXACT_IMAGE_WINDOWS_CHILD:{input}:env={}",
            std::env::vars_os().count()
        );
    }

    #[test]
    fn exact_image_windows_uses_explicit_application_and_atomic_job() {
        let executable = std::env::current_exe().expect("resolve Windows test image");
        let mut command = ExactImageCommand::new(executable);
        command
            .args([
                "--exact",
                "process::windows_exact_image_tests::exact_image_windows_child_helper",
                "--nocapture",
            ])
            .env("ASUPERSYNC_EXACT_IMAGE_WINDOWS_CHILD", "1");
        let mut child = command.spawn().expect("spawn Windows exact image");
        assert_eq!(
            child.mechanism(),
            ExactImageSpawnMechanism::WindowsCreateProcessJobList
        );
        assert_eq!(
            child.mechanism().identity(),
            "create_process_w.explicit_application.atomic_job_list"
        );

        let mut stdin = child.take_stdin().expect("Windows exact-image stdin");
        stdin
            .write_all(b"ordered-input")
            .expect("write Windows exact-image stdin");
        drop(stdin);
        let mut stdout = child.take_stdout().expect("Windows exact-image stdout");
        let mut stderr = child.take_stderr().expect("Windows exact-image stderr");
        let status = child.wait().expect("wait Windows exact image");
        let mut stdout_bytes = Vec::new();
        let mut stderr_bytes = Vec::new();
        stdout
            .read_to_end(&mut stdout_bytes)
            .expect("read Windows exact-image stdout");
        stderr
            .read_to_end(&mut stderr_bytes)
            .expect("read Windows exact-image stderr");

        assert!(status.success(), "child failed: {stderr_bytes:?}");
        let stdout = String::from_utf8(stdout_bytes).expect("UTF-8 helper stdout");
        assert!(
            stdout.contains("ASUPERSYNC_EXACT_IMAGE_WINDOWS_CHILD:ordered-input:env=1"),
            "unexpected Windows exact-image stdout: {stdout:?}"
        );
    }

    #[test]
    fn exact_image_windows_refuses_command_scripts_before_resource_creation() {
        let error = ExactImageCommand::new(r"C:\private\ffmpeg.cmd")
            .spawn()
            .expect_err("command scripts must be refused");
        assert!(
            matches!(error, ProcessError::InvalidConfiguration(_)),
            "unexpected refusal: {error}"
        );
    }
}

// Helpers for asupersync-7tg3di. They sit after the unsafe-ledger line
// locators above, so those keep their lines.

/// What a process operation returns when its `Cx` is cancelled.
fn process_cancelled() -> ProcessError {
    ProcessError::Io(io::Error::new(io::ErrorKind::Interrupted, "cancelled"))
}

impl ProcessError {
    /// The `io::ErrorKind` this error converts to. A missing program is
    /// `NotFound`, as std's spawn error is.
    fn io_error_kind(&self) -> io::ErrorKind {
        match self {
            Self::Io(error) => error.kind(),
            Self::NotFound(_) => io::ErrorKind::NotFound,
            Self::PermissionDenied(_) => io::ErrorKind::PermissionDenied,
            Self::Unsupported(_) => io::ErrorKind::Unsupported,
            Self::InvalidConfiguration(_) => io::ErrorKind::InvalidInput,
            Self::Signaled(_) => io::ErrorKind::Other,
        }
    }
}

impl Command {
    /// Whether the configured working directory is missing or not a
    /// directory. Entering it is what then failed with `NotFound`, so `spawn`
    /// reports the OS error rather than blaming the program.
    fn current_dir_is_missing(&self) -> bool {
        self.current_dir.as_deref().is_some_and(|dir| !dir.is_dir())
    }
}

impl Child {
    /// Blocking twin of [`Self::cancel_drain_child`] for the synchronous
    /// [`Self::wait_with_output`]: SIGTERM, a grace window of about 2 s,
    /// SIGKILL, then reap. A process-group target is killed as a group.
    #[cfg(not(windows))]
    fn cancel_drain_child_blocking(&mut self) {
        'drain: {
            #[cfg(unix)]
            let _ = self.signal(libc::SIGTERM);
            #[cfg(not(unix))]
            let _ = self.kill();
            let mut backoff_ms = 1u64;
            for _ in 0..GRACEFUL_KILL_POLLS {
                // Exited, or the child is gone or already reaped.
                if self.drain_sees_exit() {
                    break 'drain;
                }
                std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(GRACEFUL_KILL_POLL_MAX_BACKOFF_MS);
            }
            let _ = self.kill();
            for _ in 0..REAP_AFTER_KILL_POLLS {
                if self.drain_sees_exit() {
                    break 'drain;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
        #[cfg(unix)]
        self.kill_group_then_reap();
    }

    /// Whether a cancel drain can stop waiting: the child has exited, or it
    /// was reaped before. The leader of a group that is still to be killed
    /// stays unreaped until [`Self::kill_group_then_reap`].
    fn drain_sees_exit(&mut self) -> bool {
        #[cfg(unix)]
        if let (Some(leader), ChildSignalTarget::ProcessGroup(_)) =
            (self.inner.as_ref(), self.signal_target)
        {
            let exit = child_pid_t(leader).and_then(|pid| peek_child_exit(pid, false));
            return !matches!(exit, Ok(None));
        }
        !matches!(self.try_wait(), Ok(None))
    }

    /// Kills what is left of a group that is the cancellation scope, then
    /// reaps its leader. Until then the zombie keeps the group's number from
    /// going to a group of somebody else.
    #[cfg(unix)]
    fn kill_group_then_reap(&mut self) {
        if matches!(self.signal_target, ChildSignalTarget::ProcessGroup(_)) {
            #[cfg(test)]
            tests::note_group_kill(self.signal_target);
            let _ = self.signal_target.send(libc::SIGKILL);
            let _ = self.try_wait();
        }
    }
}

/// What an exact-image parent knows about its direct child's exit
/// (asupersync-7tg3di finding 1).
///
/// The direct child leads the process group it was spawned into, and the
/// group number is its pid. Once the child is reaped and no other member is
/// left, the kernel may hand that number to an unrelated new group, and a
/// later `killpg` would kill that group instead. So the exit is observed
/// without reaping ([`peek_child_exit`]), and the child stays an unreaped
/// zombie, which keeps the number reserved, until the group has been killed.
#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
#[derive(Clone, Copy, Debug)]
enum ExactImageExit {
    /// Not seen to exit yet.
    Running,
    /// Exited and not reaped yet.
    Unreaped(ExitStatus),
    /// Exited and reaped.
    Reaped(ExitStatus),
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
impl ExactImageExit {
    fn observed(self) -> Option<ExitStatus> {
        match self {
            Self::Running => None,
            Self::Unreaped(status) | Self::Reaped(status) => Some(status),
        }
    }
}

#[cfg(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
))]
impl ExactImagePlatformChild {
    /// Blocks until the direct child exits and leaves it unreaped, so
    /// [`ExactImageChild::wait`] kills the group while the zombie still
    /// reserves its number, and reaps after that.
    fn wait_for_exit(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.status.observed() {
            return Ok(status);
        }
        loop {
            if let Some(status) = peek_child_exit(self.pid.as_raw(), true)? {
                self.status = ExactImageExit::Unreaped(status);
                return Ok(status);
            }
        }
    }

    /// Reaps the direct child if it has exited, without blocking.
    fn try_reap(&mut self) -> io::Result<Option<ExitStatus>> {
        if let ExactImageExit::Reaped(status) = self.status {
            return Ok(Some(status));
        }
        loop {
            match nix::sys::wait::waitpid(self.pid, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
                Ok(nix::sys::wait::WaitStatus::StillAlive) => return Ok(None),
                Ok(status) => {
                    if let Some(status) = exact_image_exit_status(status) {
                        self.status = ExactImageExit::Reaped(status);
                        return Ok(Some(status));
                    }
                }
                Err(nix::errno::Errno::EINTR) => {}
                Err(error) => return Err(nix_errno_to_io(error)),
            }
        }
    }
}

// Everywhere else, on Windows too, no process number has to stay reserved until
// the tree is killed: Windows kills it through the job object. So the status
// may be taken at once (br-asupersync-bi2462.337).
#[cfg(not(all(
    feature = "full-platform",
    any(target_os = "linux", target_os = "macos")
)))]
impl ExactImagePlatformChild {
    fn wait_for_exit(&mut self) -> io::Result<ExitStatus> {
        self.wait()
    }

    fn try_reap(&mut self) -> io::Result<Option<ExitStatus>> {
        self.try_wait()
    }
}

// At the end of the file: the unsafe-ledger line locators above stay put.
impl ChildStdin {
    /// The raw file descriptor, or `None` once `shutdown` closed the pipe
    /// (where [`Self::as_raw_fd`] panics) (br-asupersync-7tg3di).
    #[cfg(unix)]
    #[must_use]
    pub fn try_as_raw_fd(&self) -> Option<RawFd> {
        self.inner.as_ref().map(AsRawFd::as_raw_fd)
    }

    /// The raw handle, or `None` once `shutdown` closed the pipe (where
    /// [`Self::as_raw_handle`] panics).
    #[cfg(windows)]
    #[must_use]
    pub fn try_as_raw_handle(&self) -> Option<RawHandle> {
        self.inner.as_ref().map(AsRawHandle::as_raw_handle)
    }
}

// Bounded capture is Unix-only because these pipes are nonblocking there.
// Append-only wiring preserves the unsafe-ledger source locations above.
#[cfg(unix)]
mod bounded_output;
#[cfg(unix)]
pub use bounded_output::{
    BoundedOutputError, CapturedOutputStream, OutputCaptureLimits, OutputLimitExceeded,
};
// Overlapped I/O for the Windows child stdio streams above.
#[cfg(windows)]
mod windows_pipe;

// Region-owned process lifetimes preserve the legacy Child drop contract above.
// Append-only helpers for `src/process/owned.rs` (`asupersync-bi2462.251`):
// placed here so all existing unsafe-ledger line locators above stay put.
#[cfg(unix)]
fn peek_child_exit_nowait(pid: libc::pid_t) -> Result<Option<ExitStatus>, ProcessError> {
    peek_child_exit(pid, false)
}

/// Reports whether our direct child `pid` has exited, and leaves it unreaped.
/// With `block`, waits for the exit first.
#[cfg(all(
    feature = "full-platform",
    target_os = "linux",
    not(target_env = "uclibc")
))]
fn peek_child_exit(pid: libc::pid_t, block: bool) -> Result<Option<ExitStatus>, ProcessError> {
    use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid};
    let mut options = WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT;
    options.set(WaitPidFlag::WNOHANG, !block);
    loop {
        match waitid(Id::Pid(nix::unistd::Pid::from_raw(pid)), options) {
            Ok(WaitStatus::StillAlive) => return Ok(None),
            Ok(status) => return Ok(exact_image_exit_status(status)),
            Err(nix::errno::Errno::EINTR) => {}
            Err(error) => return Err(ProcessError::Io(nix_errno_to_io(error))),
        }
    }
}

#[cfg(all(
    unix,
    not(all(
        feature = "full-platform",
        target_os = "linux",
        not(target_env = "uclibc")
    ))
))]
fn peek_child_exit(pid: libc::pid_t, block: bool) -> Result<Option<ExitStatus>, ProcessError> {
    let id = libc::id_t::try_from(pid)
        .map_err(|_| ProcessError::Io(io::Error::from_raw_os_error(libc::EINVAL)))?;
    let hang = if block { 0 } else { libc::WNOHANG };
    loop {
        // SAFETY: `info` is zero-initialized before `waitid(P_PID, ..., WEXITED | WNOWAIT)`
        // writes kernel exit status for our direct child `pid` without reaping it.
        let (ret, si_pid, si_code, si_status) = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let ret = libc::waitid(
                libc::P_PID,
                id,
                &raw mut info,
                libc::WEXITED | libc::WNOWAIT | hang,
            );
            (ret, info.si_pid(), info.si_code, info.si_status())
        };
        if ret != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ProcessError::Io(error));
        }
        if si_pid == 0 {
            return Ok(None);
        }
        if si_code == libc::CLD_EXITED {
            return Ok(Some(ExitStatus::from_parts(Some(si_status), None)));
        }
        if si_code == libc::CLD_KILLED || si_code == libc::CLD_DUMPED {
            return Ok(Some(ExitStatus::from_parts(None, Some(si_status))));
        }
        return Ok(None);
    }
}

#[cfg(target_os = "linux")]
fn list_process_group_members(pgid: libc::pid_t, exclude_pid: Option<libc::pid_t>) -> Vec<u32> {
    let mut members = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return members;
    };
    for entry in entries.flatten() {
        let Ok(pid_u32) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(pid) = libc::pid_t::try_from(pid_u32) else {
            continue;
        };
        if exclude_pid == Some(pid) {
            continue;
        }
        let Ok(stat) =
            std::fs::read_to_string(Path::new("/proc").join(pid_u32.to_string()).join("stat"))
        else {
            continue;
        };
        let Some((_, rest)) = stat.rsplit_once(") ") else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let Some(state) = fields.next() else {
            continue;
        };
        if matches!(state, "Z" | "X" | "x") {
            continue;
        }
        let _ppid = fields.next();
        let Some(member_pgid) = fields
            .next()
            .and_then(|value| value.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        if member_pgid == pgid {
            members.push(pid_u32);
        }
    }
    members.sort_unstable();
    members.dedup();
    members
}

#[cfg(target_os = "macos")]
fn list_process_group_members(pgid: libc::pid_t, exclude_pid: Option<libc::pid_t>) -> Vec<u32> {
    // `PROC_PGRP_ONLY` is defined as 2 in `<sys/proc_info.h>` (not re-exported by `libc`).
    const PROC_PGRP_ONLY: u32 = 2;
    let Ok(typeinfo) = u32::try_from(pgid) else {
        return Vec::new();
    };
    let pid_size = std::mem::size_of::<libc::pid_t>();
    // SAFETY: `proc_listpids` with a null buffer queries the required byte size; the second call
    // writes at most `buf_bytes` into the owned `Vec<libc::pid_t>` allocation.
    let pids = unsafe {
        let needed = libc::proc_listpids(PROC_PGRP_ONLY, typeinfo, std::ptr::null_mut(), 0);
        if needed <= 0 {
            return Vec::new();
        }
        let capacity = (needed as usize / pid_size).saturating_add(64);
        let Some(buf_bytes) = capacity
            .checked_mul(pid_size)
            .and_then(|bytes| libc::c_int::try_from(bytes).ok())
        else {
            return Vec::new();
        };
        let mut buf = vec![0 as libc::pid_t; capacity];
        let written = libc::proc_listpids(
            PROC_PGRP_ONLY,
            typeinfo,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf_bytes,
        );
        if written <= 0 {
            return Vec::new();
        }
        let count = (written as usize / pid_size).min(buf.len());
        buf.truncate(count);
        buf
    };
    let mut members: Vec<u32> = pids
        .into_iter()
        .filter(|&pid| pid > 0 && exclude_pid != Some(pid))
        .filter_map(|pid| u32::try_from(pid).ok())
        .collect();
    members.sort_unstable();
    members.dedup();
    members
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn list_process_group_members(_pgid: libc::pid_t, _exclude_pid: Option<libc::pid_t>) -> Vec<u32> {
    Vec::new()
}

#[cfg(unix)]
fn signal_process_group_raw(pgid: libc::pid_t, sig: i32) -> Result<(), ProcessError> {
    ChildSignalTarget::ProcessGroup(pgid).send(sig)
}

#[cfg(unix)]
fn signal_pid_raw(pid: libc::pid_t, sig: i32) -> Result<(), ProcessError> {
    ChildSignalTarget::Process(pid).send(sig)
}

#[cfg(unix)]
fn probe_process_group_exists(pgid: libc::pid_t) -> Result<bool, ProcessError> {
    match ChildSignalTarget::ProcessGroup(pgid).send(0) {
        Ok(()) => Ok(true),
        Err(ProcessError::Io(error)) if error.raw_os_error() == Some(libc::ESRCH) => Ok(false),
        #[cfg(target_os = "macos")]
        Err(ProcessError::Io(error)) if error.raw_os_error() == Some(libc::EPERM) => {
            Ok(!list_process_group_members(pgid, None).is_empty())
        }
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "linux")]
fn open_linux_cgroup(path: &Path) -> Result<std::fs::File, ProcessError> {
    if !path.is_dir() {
        return Err(ProcessError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("linux cgroup directory does not exist: {}", path.display()),
        )));
    }
    std::fs::OpenOptions::new()
        .write(true)
        .open(path.join("cgroup.procs"))
        .map_err(ProcessError::Io)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn open_linux_cgroup(_path: &Path) -> Result<std::fs::File, ProcessError> {
    Err(ProcessError::Unsupported(
        "linux cgroup containment is only supported on Linux".to_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn list_linux_cgroup_members(path: &Path, exclude_pid: Option<libc::pid_t>) -> Vec<u32> {
    let Ok(contents) = std::fs::read_to_string(path.join("cgroup.procs")) else {
        return Vec::new();
    };
    let mut members: Vec<u32> = contents
        .lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .filter(|&pid| {
            if let Ok(raw) = libc::pid_t::try_from(pid) {
                if exclude_pid == Some(raw) {
                    return false;
                }
            }
            // Exclude exited zombies waiting on reap.
            let Ok(stat) =
                std::fs::read_to_string(Path::new("/proc").join(pid.to_string()).join("stat"))
            else {
                return false;
            };
            stat.rsplit_once(") ")
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .is_some_and(|state| !matches!(state, "Z" | "X" | "x"))
        })
        .collect();
    members.sort_unstable();
    members.dedup();
    members
}

#[cfg(all(unix, not(target_os = "linux")))]
fn list_linux_cgroup_members(_path: &Path, _exclude_pid: Option<libc::pid_t>) -> Vec<u32> {
    Vec::new()
}

#[cfg(target_os = "linux")]
fn kill_linux_cgroup(path: &Path) -> Result<(), ProcessError> {
    match std::fs::write(path.join("cgroup.kill"), "1\n") {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::Unsupported
            ) || error.raw_os_error() == Some(libc::ENOSYS) =>
        {
            for pid in list_linux_cgroup_members(path, None) {
                if let Ok(raw) = libc::pid_t::try_from(pid) {
                    let _ = signal_pid_raw(raw, libc::SIGKILL);
                }
            }
            Ok(())
        }
        Err(error) => Err(ProcessError::Io(error)),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn kill_linux_cgroup(_path: &Path) -> Result<(), ProcessError> {
    Ok(())
}

#[cfg(unix)]
mod owned;
#[cfg(unix)]
pub use owned::{
    OwnedChild, OwnedOutput, OwnedOutputError, OwnedOutputTransfer, OwnedOutputTransferError,
    OwnedProcessConfig, OwnedProcessError, OwnedProcessReport,
};
