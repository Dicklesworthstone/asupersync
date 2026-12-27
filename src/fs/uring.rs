//! io_uring-backed async file operations for Linux.
//!
//! This module uses io_uring's `READ`, `WRITE`, and `FSYNC` opcodes. The async
//! traits offload terminal-completion waits to the inherited blocking pool;
//! the synchronous constructors and borrowed operation futures retain their
//! synchronous completion boundary. An absent or rejecting pool uses the inline
//! fallback provided by ordinary filesystem I/O for the traits. The additive
//! `*_owned` operations retain their paths, file handles and buffers, and never
//! run filesystem calls or kernel completion waits inline, including when no
//! pool is available. They cover opening, data transfer, seeking, resizing,
//! metadata, permissions, and synchronization.
//!
//! # Platform Requirements
//!
//! - Linux kernel 5.6+ (for full feature set)
//! - `io-uring` feature enabled in Cargo.toml
//!
//! # Cancel Safety
//!
//! - `open`/`create`/`open_with_flags`: synchronous constructors; any create or
//!   truncate effect completes before the function returns
//! - `read`/`read_at`/`write`/`write_at` and `sync_data`/`sync_all`: lazy
//!   futures whose poll drives one request through its terminal completion and
//!   returns `Ready`; dropping an unpolled future has no effect. On a regular
//!   file async cancellation cannot interleave inside that synchronous poll
//! - tracked operations used by teardown tests: cancellation is only a request;
//!   drop drains their terminal completions before releasing kernel-owned data
//! - async traits: owned buffers and file state survive a dropped borrowing
//!   future. A retry collects the retained operation; interleaved reads and
//!   flushes preserve write credit, and smaller reads retain unread bytes.
//!   Other trait operations also preserve completed seek results, so retrying
//!   a relative seek does not move the cursor twice.
//!   Synchronous cursor and data operations return `WouldBlock` until a retained
//!   trait operation has been collected. Polling the original trait operation
//!   or `poll_flush` collects it. An explicit seek or a different write starts
//!   a new write sequence, so identical bytes after a seek are written again.
//! - owned operations: admission can be cancelled before the worker claims the
//!   operation; a claimed operation keeps its file and buffer through terminal
//!   completion even if the waiting future is dropped. Its effects may commit
//!   after cancellation, including creation, truncation, cursor changes, and
//!   permissions. Keep the future when its result must be recovered.
//!
//! # Region close and interrupted waits
//!
//! From submission to completion the kernel owns the buffer of a read or a
//! write. While a worker waits for it, the region of the task that asked for it
//! answers for the operation and does not finish closing before the completion.
//! The task itself may end first, for example after a read under a timeout.
//! `open`, `seek`, `set_len`, `metadata` and `set_permissions` hold no region:
//! they are plain system calls and lend the kernel nothing.
//!
//! A pipe, a terminal or another character device, or a socket can keep a
//! request waiting for as long as its peer likes. There the waiting thread looks
//! about every 20 milliseconds whether somebody still wants the result. It asks
//! the kernel to give the request up when the task has been cancelled (and does
//! not mask it), when the file or the owned operation was dropped, or when the
//! task has ended and its region closes. The kernel's answer still ends the wait.
//! A cancelled task then reads the error `ECANCELED`; a request that was given
//! up for another reason took no effect, and the next use of the file starts it
//! again. A request on a regular file or a block device is never given up: it
//! ends by itself.
//!
//! One ring serves one file, one request at a time: a second positioned
//! operation on the same pipe waits for the first.

#![cfg(all(target_os = "linux", feature = "io-uring"))]
#![allow(unsafe_code)]

use crate::cx::Cx;
use crate::fs::metadata::{Metadata, Permissions};
use crate::io::{AsyncRead, AsyncSeek, AsyncWrite, ReadBuf};
use crate::record::ObligationAbortReason;
use crate::runtime::obligation_mailbox::ObligationToken;
use crate::sync::atomic::{AtomicU64, Ordering};
use io_uring::{IoUring, opcode, types};
use parking_lot::Mutex;
use std::ffi::CString;
use std::future::Future;
use std::io::{self, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

/// Default io_uring queue size for file operations.
const DEFAULT_ENTRIES: u32 = 64;

/// How long a worker waits for a pipe or a terminal before it looks whether
/// somebody still wants the result.
const INTEREST_CHECK_MS: i32 = 20;

/// High bits reserved for operation kind tags in io_uring `user_data`.
const USER_DATA_KIND_SHIFT: u32 = 56;
const USER_DATA_SEQUENCE_MASK: u64 = (1u64 << USER_DATA_KIND_SHIFT).saturating_sub(1);

/// Logical operation kind for io_uring requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum OpKind {
    Read = 1,
    Write = 2,
    Fsync = 3,
    Fdatasync = 4,
    Close = 5,
    /// Asks the kernel to give up the request of the same sequence number.
    Cancel = 6,
}

impl OpKind {
    fn encode(self, sequence: u64) -> u64 {
        (u64::from(self as u8) << USER_DATA_KIND_SHIFT) | (sequence & USER_DATA_SEQUENCE_MASK)
    }

    fn from_user_data(user_data: u64) -> Option<Self> {
        match (user_data >> USER_DATA_KIND_SHIFT) as u8 {
            1 => Some(Self::Read),
            2 => Some(Self::Write),
            3 => Some(Self::Fsync),
            4 => Some(Self::Fdatasync),
            5 => Some(Self::Close),
            6 => Some(Self::Cancel),
            _ => None,
        }
    }
}

/// State for a pending io_uring operation.
#[derive(Debug)]
#[allow(dead_code)]
enum OpState {
    /// Operation not yet submitted.
    Idle,
    /// Operation submitted, waiting for completion.
    Pending {
        user_data: u64,
        waker: Option<Waker>,
    },
    /// Operation completed with result.
    Complete(i32),
}

/// Shared state for io_uring file operations.
struct IoUringFileInner {
    /// The io_uring instance for this file.
    ring: Mutex<IoUring>,
    /// The open file descriptor.
    fd: OwnedFd,
    /// A request can wait for as long as a peer likes, as on a pipe or a
    /// terminal, so the kernel may be asked to give it up.
    interruptible: bool,
    /// Logical file position for sequential read/write.
    position: AtomicU64,
    /// Serializes implicit-cursor operations and logical seeks.
    cursor_lock: Mutex<()>,
    /// State for pending read operation.
    read_state: Mutex<OpState>,
    /// State for pending write operation.
    write_state: Mutex<OpState>,
    /// State for pending sync operation.
    sync_state: Mutex<OpState>,
    /// Monotonic request-id source used to disambiguate io_uring completions.
    next_user_data: AtomicU64,
}

impl std::fmt::Debug for IoUringFileInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IoUringFileInner")
            .field("fd", &self.fd)
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

/// An io_uring-backed file with asynchronous I/O traits on Linux.
///
/// The traits retain bounded owned buffers and use the inherited blocking
/// pool to wait for terminal kernel completion. The borrowed operation futures
/// keep their synchronous poll behavior. Finish a pending trait operation before
/// mixing in synchronous cursor or data operations; otherwise they return
/// [`io::ErrorKind::WouldBlock`].
/// The additive [`read_owned`](Self::read_owned), [`write_owned`](Self::write_owned),
/// and other owned file methods accept an `Arc<Self>` to move filesystem calls
/// and completion waits off the polling thread without changing the borrowed
/// methods' boundary. [`open_owned`](Self::open_owned) and its constructor
/// variants also offload descriptor acquisition and ring initialization.
///
/// # Example
///
/// ```no_run
/// use asupersync::fs::uring::IoUringFile;
///
/// async fn example() -> std::io::Result<()> {
///     let file = IoUringFile::open("/tmp/test.txt")?; // `open` is synchronous
///     let mut buf = vec![0u8; 1024];
///     let n = file.read(&mut buf).await?;
///     Ok(())
/// }
/// ```
#[derive(Debug)]
pub struct IoUringFile {
    inner: Arc<IoUringFileInner>,
    trait_io: Mutex<TraitIoState>,
}

fn any_ops_pending(inner: &IoUringFileInner) -> bool {
    matches!(&*inner.read_state.lock(), OpState::Pending { .. })
        || matches!(&*inner.write_state.lock(), OpState::Pending { .. })
        || matches!(&*inner.sync_state.lock(), OpState::Pending { .. })
}

fn state_pending_user_data(state: &Mutex<OpState>) -> Option<u64> {
    match &*state.lock() {
        OpState::Pending { user_data, .. } => Some(*user_data),
        _ => None,
    }
}

fn mark_op_complete(state: &Mutex<OpState>, user_data: u64, result: i32) -> bool {
    let waker_to_wake = {
        let mut guard = state.lock();
        let waker = match &mut *guard {
            OpState::Pending {
                user_data: pending_user_data,
                waker,
            } if *pending_user_data == user_data => waker.take(),
            _ => return false,
        };
        *guard = OpState::Complete(result);
        waker
    };

    if let Some(w) = waker_to_wake {
        w.wake();
    }
    true
}

fn mark_tracked_op_complete(inner: &IoUringFileInner, user_data: u64, result: i32) -> bool {
    match OpKind::from_user_data(user_data) {
        Some(OpKind::Read) => mark_op_complete(&inner.read_state, user_data, result),
        Some(OpKind::Write) => mark_op_complete(&inner.write_state, user_data, result),
        Some(OpKind::Fsync | OpKind::Fdatasync) => {
            mark_op_complete(&inner.sync_state, user_data, result)
        }
        Some(OpKind::Close | OpKind::Cancel) | None => false,
    }
}

fn tracked_pending_user_data(inner: &IoUringFileInner) -> Vec<u64> {
    let mut pending = Vec::with_capacity(3);
    if let Some(user_data) = state_pending_user_data(&inner.read_state) {
        pending.push(user_data);
    }
    if let Some(user_data) = state_pending_user_data(&inner.write_state) {
        pending.push(user_data);
    }
    if let Some(user_data) = state_pending_user_data(&inner.sync_state) {
        pending.push(user_data);
    }
    pending
}

fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains null bytes"))
}

fn polled_after_completion_error(operation: &str) -> io::Error {
    io::Error::other(format!(
        "io_uring {operation} future polled after completion"
    ))
}

fn missing_explicit_offset_error(operation: &str) -> io::Error {
    io::Error::other(format!(
        "io_uring {operation}_at future missing explicit offset"
    ))
}

/// Drive a published SQE until its terminal completion has been observed.
///
/// Once an SQE is visible in the submission queue, a syscall error is not a
/// lifetime boundary: the kernel may own the request already, or the SQE may
/// remain queued for a later submission. Only a completion lets a caller
/// release memory referenced by the SQE. A permanently broken ring can
/// therefore block this loop indefinitely; that liveness loss is preferable
/// to returning while the kernel may still dereference caller memory.
fn wait_until_submitted_completion<T>(
    mut wait_and_drain: impl FnMut() -> (io::Result<usize>, Option<T>),
) -> T {
    loop {
        let (_wait_result, completion) = wait_and_drain();
        if let Some(completion) = completion {
            return completion;
        }

        // Retrying is intentionally fail-closed. Returning an error here
        // could release a borrowed buffer while the kernel still references
        // it. Yield whenever a cycle makes no terminal progress so an
        // anomalous successful zero-result cannot become a hot loop either.
        std::thread::yield_now();
    }
}

fn drain_tracked_until_quiescent(
    mut is_pending: impl FnMut() -> bool,
    mut next_completions: impl FnMut() -> Vec<(u64, i32)>,
    mut record_completion: impl FnMut(u64, i32),
) {
    while is_pending() {
        for (user_data, result) in next_completions() {
            record_completion(user_data, result);
        }
    }
}

/// Why a request ended without having taken effect: the kernel gave it up
/// because nobody wanted its result any more.
#[derive(Debug)]
struct GivenUp;

impl std::fmt::Display for GivenUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the io_uring request was given up before it took effect")
    }
}

impl std::error::Error for GivenUp {}

fn given_up_error() -> io::Error {
    io::Error::other(GivenUp)
}

fn is_given_up(error: &io::Error) -> bool {
    let inner = error.get_ref();
    inner.is_some_and(<dyn std::error::Error + Send + Sync>::is::<GivenUp>)
}

fn cancelled_error() -> io::Error {
    io::Error::from_raw_os_error(libc::ECANCELED)
}

/// The error a caller sees for a request that was given up.
fn report_given_up(error: io::Error) -> io::Error {
    if is_given_up(&error) {
        cancelled_error()
    } else {
        error
    }
}

/// What the current task does with a request of this file that was given up:
/// an error if it is cancelled itself, else it may start the request again.
fn retry_given_up() -> io::Result<()> {
    if Requester::CurrentTask.is_cancelled() {
        Err(cancelled_error())
    } else {
        Ok(())
    }
}

/// Who waits for the result of a request.
#[derive(Clone, Copy)]
enum Requester<'a> {
    /// The task that polls, which blocks its own thread until the completion.
    CurrentTask,
    /// A task whose request a worker carries out; it may go away meanwhile.
    Offloaded(&'a RegionOperation),
}

impl Requester<'_> {
    /// Nobody is left to take the result.
    fn is_gone(self) -> bool {
        match self {
            Self::CurrentTask => false,
            Self::Offloaded(operation) => operation.is_abandoned(),
        }
    }

    /// Marks the request as about to reach the kernel, unless nobody waits.
    fn start(self) -> bool {
        match self {
            Self::CurrentTask => true,
            Self::Offloaded(operation) => operation.start(),
        }
    }

    /// The task has a cancel request that it does not mask.
    fn is_cancelled(self) -> bool {
        let cancelled = |cx: &Cx| cx.observable_cancel_reason().is_some();
        match self {
            Self::CurrentTask => Cx::with_current(cancelled).unwrap_or(false),
            Self::Offloaded(operation) => operation.cx.as_ref().is_some_and(cancelled),
        }
    }
}

/// A request that a worker carries out for a task.
///
/// The kernel owns its buffer from submission to completion, and the task may
/// be gone long before that: a read under a timeout drops its future and the
/// task ends normally. So the task's region answers for the request, and the
/// worker settles that obligation after the kernel's completion.
struct RegionOperation {
    /// The context of the task that asked; `None` outside a task.
    cx: Option<Cx>,
    claim: Mutex<OperationClaim>,
}

struct OperationClaim {
    /// The request goes to the kernel. Until then giving up needs no kernel.
    started: bool,
    /// The file or the future that would have taken the result was dropped.
    dropped: bool,
    /// `None` without a runtime, and once settled.
    obligation: Option<ObligationToken>,
}

impl RegionOperation {
    /// Registers a request of the current task. The worker's half settles the
    /// obligation; dropping the other half tells the worker that nobody waits.
    fn begin() -> (OperationWorker, OperationWaiter) {
        let cx = Cx::current();
        let obligation = cx.as_ref().and_then(Cx::register_kernel_io);
        let operation = Arc::new(Self {
            cx,
            claim: Mutex::new(OperationClaim {
                started: false,
                dropped: false,
                obligation,
            }),
        });
        (
            OperationWorker(Arc::clone(&operation)),
            OperationWaiter(operation),
        )
    }

    fn start(&self) -> bool {
        let mut claim = self.claim.lock();
        claim.started = !claim.dropped;
        claim.started
    }

    fn is_abandoned(&self) -> bool {
        let claim = self.claim.lock();
        claim.dropped
            || claim
                .obligation
                .as_ref()
                .is_some_and(ObligationToken::is_orphaned)
    }

    /// Takes the obligation out, so that it is settled outside this lock.
    fn take_obligation(&self) -> Option<ObligationToken> {
        self.claim.lock().obligation.take()
    }
}

struct OperationWorker(Arc<RegionOperation>);

impl OperationWorker {
    /// Runs the request unless its waiter has gone before it began.
    ///
    /// On a file whose requests can wait for a peer it begins only when it has
    /// the ring: until then it may wait behind another task's request, and its
    /// region must not have to wait for that one too.
    fn run<T>(
        self,
        file: &IoUringFile,
        request: impl FnOnce(Requester<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let requester = Requester::Offloaded(&self.0);
        let wanted = if file.inner.interruptible {
            !requester.is_gone()
        } else {
            requester.start()
        };
        if !wanted {
            return Err(given_up_error());
        }
        let result = request(requester);
        if !result.as_ref().is_err_and(is_given_up)
            && let Some(obligation) = self.0.take_obligation()
        {
            let _ = obligation.commit();
        }
        result
    }
}

impl Drop for OperationWorker {
    /// Reached with an open obligation only if the request was given up, never
    /// ran, or panicked. The kernel holds nothing then either.
    fn drop(&mut self) {
        if let Some(obligation) = self.0.take_obligation() {
            let _ = obligation.abort(ObligationAbortReason::Cancel);
        }
    }
}

struct OperationWaiter(Arc<RegionOperation>);

impl Drop for OperationWaiter {
    fn drop(&mut self) {
        let unstarted = {
            let mut claim = self.0.claim.lock();
            claim.dropped = true;
            if claim.started {
                None
            } else {
                claim.obligation.take()
            }
        };
        // The request may stay queued behind other blocking work or another
        // request for long. The kernel has not seen it, so the region need not
        // wait for that.
        if let Some(obligation) = unstarted {
            let _ = obligation.abort(ObligationAbortReason::Cancel);
        }
    }
}

/// Waits at most `timeout_ms` for a completion in the ring, without taking it.
fn wait_for_completion(ring: &IoUring, timeout_ms: i32) -> io::Result<bool> {
    let mut ready = libc::pollfd {
        fd: ring.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `ready` is one initialized pollfd that outlives the call, and the
    // ring keeps its descriptor open.
    let count = unsafe { libc::poll(&raw mut ready, 1, timeout_ms) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(count > 0)
}

/// Armed guard for a synchronous SQE that may reference caller-owned memory.
///
/// The guard is created immediately after publishing the SQE and is disarmed
/// only after its matching CQE is consumed. Its destructor preserves the same
/// invariant if stack unwinding crosses the post-submission wait loop.
struct SubmittedOperationGuard<'a> {
    file: &'a IoUringFile,
    ring: &'a mut IoUring,
    expected_user_data: u64,
    requester: Requester<'a>,
    /// The kernel has been asked to give the request up.
    giving_up: bool,
    completed: bool,
}

impl<'a> SubmittedOperationGuard<'a> {
    fn new(
        file: &'a IoUringFile,
        ring: &'a mut IoUring,
        expected_user_data: u64,
        requester: Requester<'a>,
    ) -> Self {
        Self {
            file,
            ring,
            expected_user_data,
            requester,
            giving_up: false,
            completed: false,
        }
    }

    /// Submits what is queued and waits a short while. If nothing came and
    /// nobody wants the result any more, queues a cancel request, which the next
    /// round submits. The request may be between two states of the kernel where
    /// a cancel does not find it, so every later round asks again.
    fn wait_while_wanted(&mut self) -> io::Result<usize> {
        self.ring.submit()?;
        if !wait_for_completion(self.ring, INTEREST_CHECK_MS)?
            && (self.requester.is_gone() || self.requester.is_cancelled())
        {
            let cancel = opcode::AsyncCancel::new(self.expected_user_data)
                .build()
                .user_data(OpKind::Cancel.encode(self.expected_user_data));
            // SAFETY: A cancel request names its target by number and points at
            // no memory.
            if unsafe { self.ring.submission().push(&cancel) }.is_ok() {
                self.giving_up = true;
            }
        }
        Ok(0)
    }

    fn drain_to_completion(&mut self) -> i32 {
        wait_until_submitted_completion(|| {
            if let Some(result) = self
                .file
                .drain_completions_locked(self.ring, Some(self.expected_user_data))
            {
                return (Ok(0), Some(result));
            }

            let wait_result = if self.file.inner.interruptible {
                self.wait_while_wanted()
            } else {
                self.ring.submit_and_wait(1)
            };
            let completion = self
                .file
                .drain_completions_locked(self.ring, Some(self.expected_user_data));
            (wait_result, completion)
        })
    }

    fn wait(mut self) -> io::Result<i32> {
        let result = self.drain_to_completion();
        self.completed = true;
        // A request that already runs in a kernel worker is interrupted there
        // and reports that. Any other result is the request's own: it won.
        if self.giving_up && (result == -libc::ECANCELED || result == -libc::EINTR) {
            return Err(given_up_error());
        }
        Ok(result)
    }
}

impl Drop for SubmittedOperationGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            let _terminal_result = self.drain_to_completion();
            self.completed = true;
        }
    }
}

impl Drop for IoUringFileInner {
    fn drop(&mut self) {
        // Final teardown is a lifetime boundary for tracked test operations.
        // Cancellation is only a request; the matching CQE is the proof that
        // the kernel has released any referenced buffer.
        drain_tracked_until_quiescent(
            || any_ops_pending(self),
            || {
                let mut ring = self.ring.lock();

                for user_data in tracked_pending_user_data(self) {
                    let _ = ring
                        .submitter()
                        .register_sync_cancel(None, types::CancelBuilder::user_data(user_data));
                }

                wait_until_submitted_completion(|| {
                    let ready = ring
                        .completion()
                        .map(|cqe| (cqe.user_data(), cqe.result()))
                        .collect::<Vec<_>>();
                    if !ready.is_empty() {
                        return (Ok(0), Some(ready));
                    }

                    let wait_result = ring.submit_and_wait(1);
                    let ready = ring
                        .completion()
                        .map(|cqe| (cqe.user_data(), cqe.result()))
                        .collect::<Vec<_>>();
                    let completion = (!ready.is_empty()).then_some(ready);
                    (wait_result, completion)
                })
            },
            |user_data, result| {
                let _ = mark_tracked_op_complete(self, user_data, result);
            },
        );
    }
}

impl IoUringFile {
    fn current_fd_position(fd: RawFd) -> io::Result<u64> {
        // SAFETY: lseek is safe with a valid fd. We only query the current
        // offset so the logical cursor matches the transferred descriptor.
        let result = unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        u64::try_from(result).map_err(|_| io::Error::other("seek result out of range"))
    }

    /// Opens a file in read-only mode using io_uring.
    ///
    /// This uses `IORING_OP_OPENAT` for async file open.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_flags(path, libc::O_RDONLY, 0)
    }

    /// Creates a new file in write-only mode using io_uring.
    ///
    /// This will create the file if it doesn't exist and truncate it if it does.
    /// The constructor is synchronous, so those effects complete before return.
    pub fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_flags(path, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC, 0o644)
    }

    /// Opens a file read-only without blocking the polling thread.
    ///
    /// Copies the path on first poll, checks the calling task's I/O capability,
    /// and opens the descriptor and initializes its ring on an inherited
    /// blocking worker. A missing pool uses a bounded background thread. A
    /// forbidden, closed, or otherwise refusing pool returns an error without
    /// opening the path; there is no inline fallback.
    ///
    /// Returns the same file type as [`Self::open`]. Wrap it in [`Arc`] for the
    /// owned read, write, metadata, seek, resize, permission, and sync methods.
    ///
    /// # Cancel safety
    ///
    /// Dropping an unpolled future or cancelling queued work before a worker
    /// claims it has no filesystem effect. Once claimed, the worker completes
    /// the open even if the wait is dropped; an uncollected file is closed by
    /// ordinary ownership cleanup. Keep the future to recover its result.
    pub async fn open_owned(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_flags_owned(path, libc::O_RDONLY, 0).await
    }

    /// Creates or truncates a write-only file on a blocking worker.
    ///
    /// Placement and cancellation follow [`Self::open_owned`]. In particular,
    /// a claimed request may create or truncate the path after its waiting
    /// future is dropped; cancellation cannot undo those effects.
    pub async fn create_owned(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_flags_owned(path, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC, 0o644)
            .await
    }

    /// Opens a file with custom flags and mode on a blocking worker.
    ///
    /// Uses the same flags, mode, cursor initialization, and error behavior as
    /// [`Self::open_with_flags`]. Placement and cancellation follow
    /// [`Self::open_owned`]. Mutating flags such as `O_CREAT` and `O_TRUNC` may
    /// take effect after cancellation once a worker claims the request.
    pub async fn open_with_flags_owned(
        path: impl AsRef<Path>,
        flags: i32,
        mode: u32,
    ) -> io::Result<Self> {
        // The worker has no authority to reconstruct the caller's I/O mask.
        // Authorize before handing it the owned path and mutating open flags.
        crate::cx::io_gate::require_ambient_io("fs::IoUringFile::open_owned")?;
        let path = path.as_ref().to_owned();
        Self::offload_owned_io(move || Self::open_with_flags(path, flags, mode)).await
    }

    /// Opens a file with custom flags and mode.
    ///
    /// This constructor is synchronous. Mutating flags such as `O_CREAT` or
    /// `O_TRUNC` take effect before this function returns.
    pub fn open_with_flags(path: impl AsRef<Path>, flags: i32, mode: u32) -> io::Result<Self> {
        let path = path.as_ref();
        let c_path = path_to_cstring(path)?;
        crate::cx::io_gate::require_ambient_io("fs::IoUringFile::open")?;
        // Open the descriptor synchronously, then use the file-local io_uring
        // queue for data-path operations. This keeps ownership and cleanup
        // deterministic before any request can be submitted against the fd.
        // SAFETY: We're calling openat with valid arguments.
        let fd = unsafe { libc::openat(libc::AT_FDCWD, c_path.as_ptr(), flags, mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: fd is a newly opened file descriptor that we own.
        let owned_fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Self::with_descriptor(owned_fd, 0)
    }

    fn with_descriptor(fd: OwnedFd, position: u64) -> io::Result<Self> {
        // `File` only lends its metadata call here; the descriptor comes back.
        let file = std::fs::File::from(fd);
        let interruptible = file.metadata().is_ok_and(|metadata| {
            let kind = metadata.file_type();
            kind.is_fifo() || kind.is_char_device() || kind.is_socket()
        });
        let ring = IoUring::new(DEFAULT_ENTRIES)?;

        Ok(Self {
            inner: Arc::new(IoUringFileInner {
                ring: Mutex::new(ring),
                fd: OwnedFd::from(file),
                interruptible,
                position: AtomicU64::new(position),
                cursor_lock: Mutex::new(()),
                read_state: Mutex::new(OpState::Idle),
                write_state: Mutex::new(OpState::Idle),
                sync_state: Mutex::new(OpState::Idle),
                next_user_data: AtomicU64::new(1),
            }),
            trait_io: Mutex::new(TraitIoState::default()),
        })
    }

    /// Creates an IoUringFile from an existing file descriptor.
    ///
    /// # Safety
    ///
    /// The caller must ensure that `fd` is a valid, open file descriptor
    /// that is not used elsewhere.
    pub unsafe fn from_raw_fd(fd: RawFd) -> io::Result<Self> {
        // SAFETY: caller guarantees fd is valid and not used elsewhere
        let owned_fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let position = Self::current_fd_position(owned_fd.as_raw_fd())?;
        Self::with_descriptor(owned_fd, position)
    }

    /// Reads bytes from the file at the current position.
    ///
    /// This uses `IORING_OP_READ` for true async read.
    #[must_use]
    pub fn read<'a>(&'a self, buf: &'a mut [u8]) -> ReadFuture<'a> {
        ReadFuture {
            file: self,
            buf,
            offset: None,
            update_position: true,
            done: false,
        }
    }

    /// Reads bytes from the file at a specific offset.
    ///
    /// This does not modify the file's current position. Offsets above
    /// [`i64::MAX`] are rejected with [`io::ErrorKind::InvalidInput`].
    #[must_use]
    pub fn read_at<'a>(&'a self, buf: &'a mut [u8], offset: u64) -> ReadFuture<'a> {
        ReadFuture {
            file: self,
            buf,
            offset: Some(offset),
            update_position: false,
            done: false,
        }
    }

    /// Writes bytes to the file at the current position.
    ///
    /// Polling the returned future drives one `IORING_OP_WRITE` through its
    /// terminal completion and returns `Ready`. Dropping it before its first
    /// poll has no effect. On a regular file
    /// cancellation cannot interleave inside the poll.
    #[must_use]
    pub fn write<'a>(&'a self, buf: &'a [u8]) -> WriteFuture<'a> {
        WriteFuture {
            file: self,
            buf,
            offset: None,
            update_position: true,
            done: false,
        }
    }

    /// Writes bytes to the file at a specific offset.
    ///
    /// This does not modify the file's current position. Its poll has the same
    /// synchronous-completion boundary as [`write`](Self::write). Offsets above
    /// [`i64::MAX`] are rejected with [`io::ErrorKind::InvalidInput`].
    #[must_use]
    pub fn write_at<'a>(&'a self, buf: &'a [u8], offset: u64) -> WriteFuture<'a> {
        WriteFuture {
            file: self,
            buf,
            offset: Some(offset),
            update_position: false,
            done: false,
        }
    }

    /// Syncs file data to disk (equivalent to fdatasync).
    ///
    /// Polling drives `IORING_OP_FSYNC` with `IORING_FSYNC_DATASYNC` through
    /// terminal completion and returns `Ready`; dropping it unpolled has no
    /// effect.
    #[must_use]
    pub fn sync_data(&self) -> SyncFuture<'_> {
        SyncFuture {
            file: self,
            datasync: true,
            done: false,
        }
    }

    /// Syncs all file data and metadata to disk (equivalent to fsync).
    ///
    /// Polling drives `IORING_OP_FSYNC` through terminal completion and returns
    /// `Ready`; dropping it unpolled has no effect.
    #[must_use]
    pub fn sync_all(&self) -> SyncFuture<'_> {
        SyncFuture {
            file: self,
            datasync: false,
            done: false,
        }
    }

    /// Returns the logical current position used by sequential read/write operations.
    #[must_use]
    pub fn position(&self) -> u64 {
        let io = self.trait_io.lock();
        if let Some(TraitOperation::Read { start, .. }) = &io.pending {
            return *start;
        }
        self.inner
            .position
            .load(Ordering::Relaxed)
            .saturating_sub(io.unread_len() as u64)
    }

    fn checked_io_offset(offset: u64) -> io::Result<u64> {
        // io_uring encodes a signed file offset in an unsigned SQE field.
        // In particular, u64::MAX is not a far-away position: it requests
        // I/O at the descriptor's current offset and advances that offset.
        // Never let a positioned operation silently become cursor I/O.
        i64::try_from(offset)
            .map(|_| offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file offset out of range"))
    }

    fn checked_seek_target(base: u64, delta: i64) -> io::Result<u64> {
        let target = base.checked_add_signed(delta).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "seek offset out of range")
        })?;
        Self::checked_io_offset(target)
    }

    /// Sets the logical file position used by sequential read/write operations.
    pub fn seek(&self, pos: SeekFrom) -> io::Result<u64> {
        if let SeekFrom::Start(offset) = pos {
            Self::checked_io_offset(offset)?;
        }
        self.prepare_synchronous_operation(true, true)?;
        // Preparation ends the previous trait seek and write sequences. This
        // synchronous call is a new seek, not a retry of a collected result;
        // keep the cursor gate through the actual position change below.
        let _cursor_guard = self.inner.cursor_lock.lock();
        self.seek_locked(pos)
    }

    fn seek_locked(&self, pos: SeekFrom) -> io::Result<u64> {
        let current = self.inner.position.load(Ordering::Relaxed);

        let new_pos = match pos {
            SeekFrom::Start(n) => Self::checked_io_offset(n)?,
            SeekFrom::End(delta) => {
                let end = self.metadata()?.len();
                Self::checked_seek_target(end, delta)?
            }
            SeekFrom::Current(delta) => Self::checked_seek_target(current, delta)?,
        };
        self.inner.position.store(new_pos, Ordering::Relaxed);
        Ok(new_pos)
    }

    /// Truncates or extends the underlying file to the specified length.
    ///
    /// Uses a synchronous `ftruncate` syscall (no io_uring opcode for
    /// truncate), so the mutation completes before this function returns.
    pub fn set_len(&self, size: u64) -> io::Result<()> {
        self.prepare_synchronous_operation(true, true)?;
        let fd = self.inner.fd.as_raw_fd();
        let size_off = libc::off_t::try_from(size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "size out of range"))?;
        let _cursor_guard = self.inner.cursor_lock.lock();
        // SAFETY: ftruncate is safe with a valid fd.
        let result = unsafe { libc::ftruncate(fd, size_off) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        // If position is past new length, clamp it
        let pos = self.inner.position.load(Ordering::Relaxed);
        if pos > size {
            self.inner.position.store(size, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Queries metadata about the underlying file via `fstat`.
    pub fn metadata(&self) -> io::Result<Metadata> {
        let fd = self.inner.fd.as_raw_fd();
        // SAFETY: We borrow the fd temporarily; the OwnedFd still owns it.
        let std_file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
        std_file.metadata().map(Metadata::from_std)
    }

    /// Changes the permissions on the underlying file synchronously.
    pub fn set_permissions(&self, perm: Permissions) -> io::Result<()> {
        let fd = self.inner.fd.as_raw_fd();
        let std_file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
        std_file.set_permissions(perm.into_inner())
    }

    /// Returns the raw file descriptor.
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.inner.fd.as_raw_fd()
    }

    fn allocate_user_data(&self, kind: OpKind) -> u64 {
        let sequence = self.inner.next_user_data.fetch_add(1, Ordering::Relaxed);
        kind.encode(sequence.max(1))
    }

    fn drain_completions_locked(
        &self,
        ring: &mut IoUring,
        expected_user_data: Option<u64>,
    ) -> Option<i32> {
        let completions = ring
            .completion()
            .map(|cqe| (cqe.user_data(), cqe.result()))
            .collect::<Vec<_>>();

        let mut expected_result = None;
        for (user_data, result) in completions {
            if expected_user_data.is_some_and(|expected| expected == user_data) {
                expected_result = Some(result);
            } else {
                let _ = mark_tracked_op_complete(&self.inner, user_data, result);
            }
        }

        expected_result
    }

    fn push_entry_with_recovery(
        &self,
        ring: &mut IoUring,
        entry: &io_uring::squeue::Entry,
    ) -> io::Result<()> {
        for attempt in 0..3 {
            // SAFETY: The entry points at buffers owned by the caller for the
            // duration of the synchronous submit/wait cycle below.
            let push_result = unsafe { ring.submission().push(entry) };
            if push_result.is_ok() {
                return Ok(());
            }

            if attempt == 2 {
                break;
            }

            ring.submit()?;
            let _ = self.drain_completions_locked(ring, None);
        }

        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "submission queue full",
        ))
    }

    /// Helper to submit an SQE and collect completion.
    fn submit_and_wait(
        &self,
        entry: &io_uring::squeue::Entry,
        expected_user_data: u64,
        requester: Requester<'_>,
    ) -> io::Result<i32> {
        let mut ring = self.inner.ring.lock();
        // The wait for the ring can have been long. A read that nobody takes
        // would swallow bytes of a pipe.
        if self.inner.interruptible && (requester.is_gone() || !requester.start()) {
            return Err(given_up_error());
        }
        let _ = self.drain_completions_locked(&mut ring, None);
        self.push_entry_with_recovery(&mut ring, entry)?;

        SubmittedOperationGuard::new(self, &mut ring, expected_user_data, requester).wait()
    }

    /// Blocking read using io_uring (for poll-based async trait).
    fn blocking_read_at(
        &self,
        buf: &mut [u8],
        offset: u64,
        requester: Requester<'_>,
    ) -> io::Result<usize> {
        let offset = Self::checked_io_offset(offset)?;
        let fd = self.inner.fd.as_raw_fd();
        let user_data = self.allocate_user_data(OpKind::Read);
        let entry = opcode::Read::new(
            types::Fd(fd),
            buf.as_mut_ptr(),
            u32::try_from(buf.len()).unwrap_or(u32::MAX),
        )
        .offset(offset)
        .build()
        .user_data(user_data);

        let result = self.submit_and_wait(&entry, user_data, requester)?;
        if result < 0 {
            Err(io::Error::from_raw_os_error(-result))
        } else {
            usize::try_from(result).map_err(|_| io::Error::other("read result out of range"))
        }
    }

    /// Blocking write using io_uring (for poll-based async trait).
    fn blocking_write_at(
        &self,
        buf: &[u8],
        offset: u64,
        requester: Requester<'_>,
    ) -> io::Result<usize> {
        let offset = Self::checked_io_offset(offset)?;
        let fd = self.inner.fd.as_raw_fd();
        let user_data = self.allocate_user_data(OpKind::Write);
        let entry = opcode::Write::new(
            types::Fd(fd),
            buf.as_ptr(),
            u32::try_from(buf.len()).unwrap_or(u32::MAX),
        )
        .offset(offset)
        .build()
        .user_data(user_data);

        let result = self.submit_and_wait(&entry, user_data, requester)?;
        if result < 0 {
            Err(io::Error::from_raw_os_error(-result))
        } else {
            usize::try_from(result).map_err(|_| io::Error::other("write result out of range"))
        }
    }

    /// Blocking sync using io_uring.
    fn blocking_sync(&self, datasync: bool, requester: Requester<'_>) -> io::Result<()> {
        let fd = self.inner.fd.as_raw_fd();
        let kind = if datasync {
            OpKind::Fdatasync
        } else {
            OpKind::Fsync
        };
        let user_data = self.allocate_user_data(kind);
        let mut builder = opcode::Fsync::new(types::Fd(fd));
        if datasync {
            builder = builder.flags(types::FsyncFlags::DATASYNC);
        }
        let entry = builder.build().user_data(user_data);

        let result = self.submit_and_wait(&entry, user_data, requester)?;
        if result < 0 {
            Err(io::Error::from_raw_os_error(-result))
        } else {
            Ok(())
        }
    }
}

impl AsRawFd for IoUringFile {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.fd.as_raw_fd()
    }
}

/// Test-only owner for a deliberately pending operation.
///
/// Field order is safety-relevant: final file teardown drains the tracked SQE
/// before the owned buffer can be released. Forgetting this value leaks both
/// together, so it cannot expose freed memory to the kernel.
#[cfg(any(test, feature = "test-internals"))]
struct PendingTestOperation {
    file: Option<IoUringFile>,
    buffer: Vec<u8>,
}

#[cfg(any(test, feature = "test-internals"))]
impl PendingTestOperation {
    fn finish_buffer(mut self) -> Vec<u8> {
        drop(self.file.take());
        std::mem::take(&mut self.buffer)
    }

    fn drain(mut self) {
        drop(self.file.take());
    }
}

#[cfg(any(test, feature = "test-internals"))]
impl IoUringFile {
    fn submit_unknown_nop_for_test(&self, user_data: u64) -> io::Result<()> {
        let entry = opcode::Nop::new().build().user_data(user_data);
        let mut ring = self.inner.ring.lock();
        // SAFETY: NOP has no external buffer dependencies.
        unsafe {
            ring.submission()
                .push(&entry)
                .map_err(|_| io::Error::other("submission queue full for unknown CQE probe"))?;
        }
        ring.submit()?;
        Ok(())
    }

    fn require_unique_test_owner(&self) -> io::Result<()> {
        if Arc::strong_count(&self.inner) == 1 {
            Ok(())
        } else {
            Err(io::Error::other(
                "pending io_uring test operation requires a unique file owner",
            ))
        }
    }

    /// Submit a tracked test read without awaiting it.
    fn submit_pending_read_for_test(
        self,
        buffer_len: usize,
        offset: u64,
    ) -> io::Result<PendingTestOperation> {
        self.require_unique_test_owner()?;
        let mut buffer = vec![0; buffer_len];
        let user_data = self.allocate_user_data(OpKind::Read);
        {
            let mut state = self.inner.read_state.lock();
            if !matches!(*state, OpState::Idle) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "test pending read already registered",
                ));
            }
            *state = OpState::Pending {
                user_data,
                waker: None,
            };
        }

        let entry = opcode::Read::new(
            types::Fd(self.inner.fd.as_raw_fd()),
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).unwrap_or(u32::MAX),
        )
        .offset(offset)
        .build()
        .user_data(user_data);

        let push_result = {
            let mut ring = self.inner.ring.lock();
            let push_result = self.push_entry_with_recovery(&mut ring, &entry);
            if push_result.is_ok() {
                // Once published, retain Pending even if submission reports an
                // error. Final inner teardown will submit/drain the request.
                let _ = ring.submit();
            }
            push_result
        };

        if let Err(err) = push_result {
            *self.inner.read_state.lock() = OpState::Idle;
            return Err(err);
        }

        Ok(PendingTestOperation {
            file: Some(self),
            buffer,
        })
    }

    /// Submit a tracked test write without awaiting it.
    fn submit_pending_write_for_test(
        self,
        buffer: Vec<u8>,
        offset: u64,
    ) -> io::Result<PendingTestOperation> {
        self.require_unique_test_owner()?;
        let user_data = self.allocate_user_data(OpKind::Write);
        {
            let mut state = self.inner.write_state.lock();
            if !matches!(*state, OpState::Idle) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "test pending write already registered",
                ));
            }
            *state = OpState::Pending {
                user_data,
                waker: None,
            };
        }

        let entry = opcode::Write::new(
            types::Fd(self.inner.fd.as_raw_fd()),
            buffer.as_ptr(),
            u32::try_from(buffer.len()).unwrap_or(u32::MAX),
        )
        .offset(offset)
        .build()
        .user_data(user_data);

        let push_result = {
            let mut ring = self.inner.ring.lock();
            let push_result = self.push_entry_with_recovery(&mut ring, &entry);
            if push_result.is_ok() {
                let _ = ring.submit();
            }
            push_result
        };

        if let Err(err) = push_result {
            *self.inner.write_state.lock() = OpState::Idle;
            return Err(err);
        }

        Ok(PendingTestOperation {
            file: Some(self),
            buffer,
        })
    }

    fn submit_pending_sync_for_test(self, datasync: bool) -> io::Result<PendingTestOperation> {
        self.require_unique_test_owner()?;
        let kind = if datasync {
            OpKind::Fdatasync
        } else {
            OpKind::Fsync
        };
        let user_data = self.allocate_user_data(kind);
        {
            let mut state = self.inner.sync_state.lock();
            if !matches!(*state, OpState::Idle) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "test pending sync already registered",
                ));
            }
            *state = OpState::Pending {
                user_data,
                waker: None,
            };
        }

        let mut builder = opcode::Fsync::new(types::Fd(self.inner.fd.as_raw_fd()));
        if datasync {
            builder = builder.flags(types::FsyncFlags::DATASYNC);
        }
        let entry = builder.build().user_data(user_data);

        let push_result = {
            let mut ring = self.inner.ring.lock();
            let push_result = self.push_entry_with_recovery(&mut ring, &entry);
            if push_result.is_ok() {
                let _ = ring.submit();
            }
            push_result
        };

        if let Err(err) = push_result {
            *self.inner.sync_state.lock() = OpState::Idle;
            return Err(err);
        }

        Ok(PendingTestOperation {
            file: Some(self),
            buffer: Vec::new(),
        })
    }
}

// Reserve a high-bit namespace for synthetic completion-queue entries used by
// both the unit tests and the test-internals integration helpers.
#[cfg(any(test, feature = "test-internals"))]
const UNKNOWN_CQE_USER_DATA: u64 = 0xFF00_0000_DEAD_BEEF;

#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub mod test_internals {
    use super::{IoUringFile, UNKNOWN_CQE_USER_DATA, any_ops_pending};
    use std::io;
    use std::path::Path;

    fn all_zero(bytes: &[u8]) -> bool {
        bytes.iter().all(|byte| *byte == 0)
    }

    fn payload_mismatch_error(operation: &str, expected: &[u8], actual: &[u8]) -> io::Error {
        io::Error::other(format!(
            "io_uring {operation} drop-drain mismatch: expected={:?} actual={:?}",
            String::from_utf8_lossy(expected),
            String::from_utf8_lossy(actual)
        ))
    }

    pub fn drop_drains_pending_read(path: &Path, payload: &[u8]) -> io::Result<&'static str> {
        std::fs::write(path, payload)?;
        let file = IoUringFile::open(path)?;
        let pending = file.submit_pending_read_for_test(payload.len(), 0)?;
        let buf = pending.finish_buffer();

        if buf != payload {
            if all_zero(&buf) {
                return Ok("cancelled");
            }
            return Err(payload_mismatch_error("read", payload, &buf));
        }
        Ok("completed")
    }

    pub fn drop_drains_pending_write(path: &Path, payload: &[u8]) -> io::Result<&'static str> {
        let file = IoUringFile::open_with_flags(
            path,
            libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC,
            0o644,
        )?;

        let pending = file.submit_pending_write_for_test(payload.to_vec(), 0)?;
        pending.drain();

        let contents = std::fs::read(path)?;
        if contents.as_slice() != payload {
            if contents.is_empty() {
                return Ok("cancelled");
            }
            return Err(payload_mismatch_error("write", payload, &contents));
        }
        Ok("completed")
    }

    pub fn drop_drains_pending_sync(path: &Path, payload: &[u8]) -> io::Result<&'static str> {
        std::fs::write(path, payload)?;
        let file = IoUringFile::open_with_flags(path, libc::O_RDWR, 0)?;

        let pending = file.submit_pending_sync_for_test(false)?;
        pending.drain();

        let contents = std::fs::read(path)?;
        if contents.as_slice() != payload {
            return Err(payload_mismatch_error("sync", payload, &contents));
        }
        Ok("drained")
    }

    pub async fn ignores_unknown_completion_before_read(
        path: &Path,
        payload: &[u8],
    ) -> io::Result<()> {
        std::fs::write(path, payload)?;
        let file = IoUringFile::open(path)?;

        file.submit_unknown_nop_for_test(UNKNOWN_CQE_USER_DATA)?;

        let mut buf = vec![0_u8; payload.len()];
        let n = file.read(&mut buf).await?;
        if n != payload.len() || buf.as_slice() != payload {
            return Err(payload_mismatch_error(
                "unknown-cqe-read",
                payload,
                &buf[..n],
            ));
        }

        Ok(())
    }

    pub async fn ignores_unknown_completion_before_write(
        path: &Path,
        payload: &[u8],
    ) -> io::Result<()> {
        let file = IoUringFile::open_with_flags(
            path,
            libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC,
            0o644,
        )?;

        file.submit_unknown_nop_for_test(UNKNOWN_CQE_USER_DATA)?;

        let n = file.write(payload).await?;
        if n != payload.len() {
            return Err(payload_mismatch_error(
                "unknown-cqe-write-len",
                payload,
                &payload[..n.min(payload.len())],
            ));
        }
        file.sync_all().await?;
        drop(file);

        let contents = std::fs::read(path)?;
        if contents.as_slice() != payload {
            return Err(payload_mismatch_error(
                "unknown-cqe-write",
                payload,
                &contents,
            ));
        }

        Ok(())
    }

    pub async fn ignores_unknown_completion_before_sync(
        path: &Path,
        payload: &[u8],
    ) -> io::Result<()> {
        std::fs::write(path, payload)?;
        let file = IoUringFile::open_with_flags(path, libc::O_RDWR, 0)?;

        file.submit_unknown_nop_for_test(UNKNOWN_CQE_USER_DATA)?;

        file.sync_all().await?;
        drop(file);

        let contents = std::fs::read(path)?;
        if contents.as_slice() != payload {
            return Err(payload_mismatch_error(
                "unknown-cqe-sync",
                payload,
                &contents,
            ));
        }

        Ok(())
    }

    pub fn truncate_is_sync_boundary(path: &Path, payload: &[u8], len: u64) -> io::Result<u64> {
        std::fs::write(path, payload)?;
        let file = IoUringFile::open_with_flags(path, libc::O_RDWR, 0)?;

        file.set_len(len)?;
        if any_ops_pending(&file.inner) {
            return Err(io::Error::other(
                "io_uring set_len boundary left pending operation state",
            ));
        }

        let actual_len = file.metadata()?.len();
        drop(file);
        Ok(actual_len)
    }
}

/// Future for async read operations.
pub struct ReadFuture<'a> {
    file: &'a IoUringFile,
    buf: &'a mut [u8],
    offset: Option<u64>,
    update_position: bool,
    done: bool,
}

impl std::future::Future for ReadFuture<'_> {
    type Output = io::Result<usize>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Drive the file-local ring to the matching completion for this
        // future. Completion records for other operations are retained in the
        // per-operation state and woken via mark_tracked_op_complete.
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(Err(polled_after_completion_error("read")));
        }
        let result = this
            .file
            .read_synchronously(
                this.buf,
                this.offset,
                this.update_position,
                Requester::CurrentTask,
            )
            .map_err(report_given_up);
        this.done = true;
        Poll::Ready(result)
    }
}

/// Future for async write operations.
pub struct WriteFuture<'a> {
    file: &'a IoUringFile,
    buf: &'a [u8],
    offset: Option<u64>,
    update_position: bool,
    done: bool,
}

impl std::future::Future for WriteFuture<'_> {
    type Output = io::Result<usize>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(Err(polled_after_completion_error("write")));
        }
        let result = this
            .file
            .write_synchronously(
                this.buf,
                this.offset,
                this.update_position,
                Requester::CurrentTask,
            )
            .map_err(report_given_up);
        this.done = true;
        Poll::Ready(result)
    }
}

/// Future for async sync operations.
pub struct SyncFuture<'a> {
    file: &'a IoUringFile,
    datasync: bool,
    done: bool,
}

impl std::future::Future for SyncFuture<'_> {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(Err(polled_after_completion_error("sync")));
        }

        let result = this
            .file
            .prepare_synchronous_operation(false, false)
            .and_then(|()| {
                this.file
                    .blocking_sync(this.datasync, Requester::CurrentTask)
            })
            .map_err(report_given_up);
        this.done = true;
        Poll::Ready(result)
    }
}

impl IoUringFile {
    fn read_synchronously(
        &self,
        buf: &mut [u8],
        offset: Option<u64>,
        update_position: bool,
        requester: Requester<'_>,
    ) -> io::Result<usize> {
        if let Some(offset) = offset {
            Self::checked_io_offset(offset)?;
        }
        self.prepare_synchronous_operation(update_position, false)?;
        if update_position {
            let _cursor_guard = self.inner.cursor_lock.lock();
            let offset = self.inner.position.load(Ordering::Relaxed);
            let result = self.blocking_read_at(buf, offset, requester);
            if let Ok(count) = result {
                self.inner
                    .position
                    .store(offset.saturating_add(count as u64), Ordering::Relaxed);
            }
            result
        } else {
            self.blocking_read_at(
                buf,
                offset.ok_or_else(|| missing_explicit_offset_error("read"))?,
                requester,
            )
        }
    }

    fn write_synchronously(
        &self,
        buf: &[u8],
        offset: Option<u64>,
        update_position: bool,
        requester: Requester<'_>,
    ) -> io::Result<usize> {
        if let Some(offset) = offset {
            Self::checked_io_offset(offset)?;
        }
        // Positioned writes invalidate unread trait data too, without changing
        // the caller's logical sequential position.
        self.prepare_synchronous_operation(true, true)?;
        if update_position {
            let _cursor_guard = self.inner.cursor_lock.lock();
            let offset = self.inner.position.load(Ordering::Relaxed);
            let result = self.blocking_write_at(buf, offset, requester);
            if let Ok(count) = result {
                self.inner
                    .position
                    .store(offset.saturating_add(count as u64), Ordering::Relaxed);
            }
            result
        } else {
            self.blocking_write_at(
                buf,
                offset.ok_or_else(|| missing_explicit_offset_error("write"))?,
                requester,
            )
        }
    }

    /// Reads into an owned buffer without waiting for kernel completion on the
    /// polling thread. Returns the original allocation with the operation result.
    ///
    /// The file's logical cursor advances by the number of bytes read. The
    /// buffer's length and capacity are unchanged; only its returned prefix is
    /// overwritten with file data. An inherited blocking pool runs the request;
    /// a missing pool uses a bounded background thread. A closed pool or failed
    /// thread admission returns an error and the original buffer, never runs the
    /// request inline, and leaves the file untouched.
    ///
    /// This consumes one `Arc`, so use `Arc::clone(&file)` to retain access to the
    /// handle. The worker owns that same file, including pending trait state,
    /// until the kernel's terminal completion. A retained trait operation must
    /// be collected before starting an owned operation, as for [`Self::read`].
    ///
    /// # Cancel safety
    ///
    /// Dropping an unpolled future has no I/O effect. Dropping while admission or
    /// execution is queued cancels work that no worker has claimed. After a
    /// worker claims the request, dropping the future discards its result, but
    /// the worker retains the file and buffer until terminal kernel completion;
    /// the cursor may still advance. Keep the future and resume polling it when
    /// the result must survive a cancelled wait. The region of the calling task
    /// does not finish closing before that completion.
    ///
    /// On a pipe, a terminal or another descriptor that waits for a peer, the
    /// worker asks the kernel to give the request up once the future is dropped
    /// or the task is cancelled. A cancelled task gets its buffer back with an
    /// `ECANCELED` error. See the [module documentation](self).
    ///
    /// ```no_run
    /// use asupersync::fs::uring::IoUringFile;
    /// use std::sync::Arc;
    ///
    /// async fn read_prefix() -> std::io::Result<Vec<u8>> {
    ///     let file = Arc::new(IoUringFile::open_owned("data.bin").await?);
    ///     let (result, mut bytes) = file.read_owned(vec![0; 4096]).await;
    ///     bytes.truncate(result?);
    ///     Ok(bytes)
    /// }
    /// ```
    pub async fn read_owned(self: Arc<Self>, buffer: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        self.run_owned_buffer_io(buffer, |file, bytes, requester| {
            file.read_synchronously(bytes, None, true, requester)
        })
        .await
    }

    /// Reads into an owned buffer at `offset`, leaving the logical cursor
    /// unchanged. Placement, buffer recovery, and cancellation follow
    /// [`Self::read_owned`]. Offsets above [`i64::MAX`] return
    /// [`io::ErrorKind::InvalidInput`] and the unchanged buffer.
    pub async fn read_at_owned(
        self: Arc<Self>,
        buffer: Vec<u8>,
        offset: u64,
    ) -> (io::Result<usize>, Vec<u8>) {
        self.run_owned_buffer_io(buffer, move |file, bytes, requester| {
            file.read_synchronously(bytes, Some(offset), false, requester)
        })
        .await
    }

    /// Writes an owned buffer at the logical cursor without blocking the
    /// polling thread. Returns the original allocation even on an I/O error.
    ///
    /// A short write advances the cursor by the returned count. Placement and
    /// cancellation follow [`Self::read_owned`]; after the worker claims the
    /// request, dropping the future does not undo bytes already written or stop
    /// the kernel from completing the write.
    pub async fn write_owned(self: Arc<Self>, buffer: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        self.run_owned_buffer_io(buffer, |file, bytes, requester| {
            file.write_synchronously(bytes, None, true, requester)
        })
        .await
    }

    /// Writes an owned buffer at `offset`, leaving the logical cursor
    /// unchanged. Placement, buffer recovery, and cancellation follow
    /// [`Self::write_owned`]. Offsets above [`i64::MAX`] return
    /// [`io::ErrorKind::InvalidInput`] and the unchanged buffer.
    pub async fn write_at_owned(
        self: Arc<Self>,
        buffer: Vec<u8>,
        offset: u64,
    ) -> (io::Result<usize>, Vec<u8>) {
        self.run_owned_buffer_io(buffer, move |file, bytes, requester| {
            file.write_synchronously(bytes, Some(offset), false, requester)
        })
        .await
    }

    /// Syncs file data on a blocking worker while retaining the file through
    /// terminal completion. Placement and cancellation follow [`Self::read_owned`].
    pub async fn sync_data_owned(self: Arc<Self>) -> io::Result<()> {
        self.run_owned_sync(true).await
    }

    /// Syncs file data and metadata on a blocking worker while retaining the
    /// file through terminal completion. Placement and cancellation follow
    /// [`Self::read_owned`].
    pub async fn sync_all_owned(self: Arc<Self>) -> io::Result<()> {
        self.run_owned_sync(false).await
    }

    /// Sets the logical cursor on a blocking worker while retaining the file.
    ///
    /// Preserves [`Self::seek`]'s checked offsets, read-ahead reconciliation,
    /// and write/seek retry boundaries. An uncollected trait request returns
    /// [`io::ErrorKind::WouldBlock`]; collect it before seeking. Placement and
    /// cancellation follow [`Self::read_owned`]. A claimed seek may change the
    /// cursor after its wait is dropped, so keep the future to recover the
    /// result instead of blindly repeating a relative seek.
    pub async fn seek_owned(self: Arc<Self>, position: SeekFrom) -> io::Result<u64> {
        self.run_owned_io(move |file| file.seek(position)).await
    }

    /// Truncates or extends the file on a blocking worker while retaining it.
    ///
    /// Preserves [`Self::set_len`]'s cursor and retained-trait-operation rules.
    /// Placement and cancellation follow [`Self::read_owned`]; a claimed
    /// resize can commit after the waiting future is dropped.
    pub async fn set_len_owned(self: Arc<Self>, size: u64) -> io::Result<()> {
        self.run_owned_io(move |file| file.set_len(size)).await
    }

    /// Queries metadata on a blocking worker while retaining the descriptor.
    ///
    /// Like [`Self::metadata`], this observes the underlying file without
    /// collecting pending trait requests or changing the logical cursor.
    /// Placement and cancellation follow [`Self::read_owned`].
    pub async fn metadata_owned(self: Arc<Self>) -> io::Result<Metadata> {
        self.run_owned_io(Self::metadata).await
    }

    /// Changes permissions on a blocking worker while retaining the descriptor.
    ///
    /// Like [`Self::set_permissions`], this does not collect pending trait
    /// requests or change the logical cursor. Placement and cancellation follow
    /// [`Self::read_owned`]; a claimed permission change may commit after its
    /// waiting future is dropped.
    pub async fn set_permissions_owned(
        self: Arc<Self>,
        permissions: Permissions,
    ) -> io::Result<()> {
        self.run_owned_io(move |file| file.set_permissions(permissions))
            .await
    }

    async fn offload_owned_io<T: Send + 'static>(
        operation: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let pool =
            crate::cx::Cx::current().and_then(|cx| cx.blocking_pool_handle_for_inheritance());
        crate::runtime::spawn_blocking::spawn_blocking_io_off_worker(pool, operation).await
    }

    async fn run_owned_io<T: Send + 'static>(
        self: Arc<Self>,
        operation: impl FnOnce(&Self) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        Self::offload_owned_io(move || operation(&self)).await
    }

    async fn run_owned_buffer_io(
        self: Arc<Self>,
        buffer: Vec<u8>,
        operation: impl FnOnce(&Self, &mut [u8], Requester<'_>) -> io::Result<usize> + Send + 'static,
    ) -> (io::Result<usize>, Vec<u8>) {
        // Admission refusal must return the user's allocation. The worker
        // removes it only after claiming the closure, and retains it on its own
        // stack through submit_and_wait's terminal-completion guard.
        let retained = Arc::new(Mutex::new(Some(buffer)));
        let worker_buffer = Arc::clone(&retained);
        let (worker, waiter) = RegionOperation::begin();
        let result = self
            .run_owned_io(move |file| {
                let mut buffer = worker_buffer
                    .lock()
                    .take()
                    .expect("owned io_uring buffer is claimed once");
                let result = worker
                    .run(file, |requester| operation(file, &mut buffer, requester))
                    .map_err(report_given_up);
                Ok((result, buffer))
            })
            .await;
        drop(waiter);
        match result {
            Ok(completed) => completed,
            Err(error) => (
                Err(error),
                retained
                    .lock()
                    .take()
                    .expect("unstarted io_uring request retains its buffer"),
            ),
        }
    }

    async fn run_owned_sync(self: Arc<Self>, datasync: bool) -> io::Result<()> {
        let (worker, waiter) = RegionOperation::begin();
        let result = self
            .run_owned_io(move |file| {
                worker
                    .run(file, |requester| {
                        file.prepare_synchronous_operation(false, false)?;
                        file.blocking_sync(datasync, requester)
                    })
                    .map_err(report_given_up)
            })
            .await;
        drop(waiter);
        result
    }
}

// Trait operations own their memory until the matching CQE is observed on the
// worker. Only their terminal result crosses back to the executor.
const TRAIT_IO_CHUNK_BYTES: usize = 128 * 1024;
type TraitIoFuture<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;

enum TraitOperation {
    Read {
        future: TraitIoFuture<Vec<u8>>,
        // Report the logical cursor until the caller consumes the result.
        // The worker still selects its actual offset under cursor_lock.
        start: u64,
    },
    Write {
        future: TraitIoFuture<usize>,
        chunk: Arc<Vec<u8>>,
        // Once a replacement abandons this result, observers must not revive it.
        retryable: bool,
    },
    Sync(TraitIoFuture<()>),
    Seek {
        future: TraitIoFuture<u64>,
        position: SeekFrom,
        retryable: bool,
    },
}

struct TraitReadAhead {
    bytes: Vec<u8>,
    consumed: usize,
}

struct TraitWriteCredit {
    chunk: Arc<Vec<u8>>,
    result: io::Result<usize>,
}

struct TraitSeekCredit {
    position: SeekFrom,
    result: io::Result<u64>,
}

fn copy_io_error(error: &io::Error) -> io::Error {
    error.raw_os_error().map_or_else(
        || io::Error::new(error.kind(), error.to_string()),
        io::Error::from_raw_os_error,
    )
}

/// A split reader/writer may both wait for the same serialized operation.
/// Forward its wake to each role instead of replacing the writer's wake when
/// a reader or flush starts waiting. User callbacks run outside this mutex.
#[derive(Default)]
struct TraitWaiters {
    slots: Mutex<[Option<Waker>; 4]>,
}

impl TraitWaiters {
    fn register(&self, role: usize, waker: &Waker) {
        let incoming = waker.clone();
        let old = self.slots.lock()[role].replace(incoming);
        drop(old);
    }

    fn clear(&self, role: usize) {
        let old = self.slots.lock()[role].take();
        drop(old);
    }
}

impl Wake for TraitWaiters {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let waiters = std::mem::take(&mut *self.slots.lock());
        let mut first_panic = None;
        for waker in waiters.into_iter().flatten() {
            if let Err(payload) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| waker.wake()))
            {
                if first_panic.is_none() {
                    first_panic = Some(payload);
                } else {
                    std::mem::forget(payload);
                }
            }
        }
        if let Some(payload) = first_panic {
            std::panic::resume_unwind(payload);
        }
    }
}

#[derive(Default)]
struct TraitIoState {
    pending: Option<TraitOperation>,
    read_ahead: Option<TraitReadAhead>,
    write_credit: Option<TraitWriteCredit>,
    seek_credit: Option<TraitSeekCredit>,
    waiters: Arc<TraitWaiters>,
}

impl std::fmt::Debug for TraitIoState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TraitIoState")
            .field("pending", &self.pending.is_some())
            .field("unread_bytes", &self.unread_len())
            .field("retained_write_credit", &self.write_credit.is_some())
            .field("retained_seek_credit", &self.seek_credit.is_some())
            .finish()
    }
}

impl TraitIoState {
    fn unread_len(&self) -> usize {
        self.read_ahead
            .as_ref()
            .map_or(0, |read| read.bytes.len() - read.consumed)
    }

    /// Called only after the outstanding worker has returned. Exclusive trait
    /// access excludes concurrent synchronous cursor operations; synchronous
    /// callers take the cursor lock before invoking it.
    fn rewind_read_ahead(&mut self, inner: &IoUringFileInner) -> io::Result<()> {
        let unread = self.unread_len() as u64;
        if unread != 0 {
            let position = inner
                .position
                .load(Ordering::Relaxed)
                .checked_sub(unread)
                .ok_or_else(|| io::Error::other("io_uring read-ahead exceeds cursor position"))?;
            inner.position.store(position, Ordering::Relaxed);
        }
        self.read_ahead = None;
        Ok(())
    }

    fn settle(
        &mut self,
        cx: &mut Context<'_>,
        retain_write: bool,
        retain_seek: bool,
    ) -> Poll<io::Result<()>> {
        let Some(operation) = self.pending.take() else {
            return Poll::Ready(Ok(()));
        };
        match operation {
            TraitOperation::Read { mut future, start } => match future.as_mut().poll(cx) {
                Poll::Pending => {
                    self.pending = Some(TraitOperation::Read { future, start });
                    Poll::Pending
                }
                // Its reader starts it again; the observer has seen no failure.
                Poll::Ready(Err(error)) if is_given_up(&error) => Poll::Ready(Ok(())),
                Poll::Ready(result) => {
                    let bytes = result?;
                    if !bytes.is_empty() {
                        self.read_ahead = Some(TraitReadAhead { bytes, consumed: 0 });
                    }
                    Poll::Ready(Ok(()))
                }
            },
            TraitOperation::Write {
                mut future,
                chunk,
                retryable,
            } => {
                // A different write or seek ends the original write's retry
                // sequence before waiting. Its dropped future cannot undo that
                // decision when a later read or flush collects the result.
                let retryable = retryable && retain_write;
                match future.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.pending = Some(TraitOperation::Write {
                            future,
                            chunk,
                            retryable,
                        });
                        Poll::Pending
                    }
                    // Nothing was written, so there is no credit to keep.
                    Poll::Ready(Err(error)) if is_given_up(&error) => Poll::Ready(Ok(())),
                    Poll::Ready(result) => {
                        if !retryable {
                            return Poll::Ready(result.map(|_| ()));
                        }
                        // The observer sees the failure too, but the writer keeps
                        // its original error and must not silently resubmit on its
                        // next poll. Preserve errno for errors produced by the OS.
                        let observed = result.as_ref().map(|_| ()).map_err(copy_io_error);
                        self.write_credit = Some(TraitWriteCredit { chunk, result });
                        Poll::Ready(observed)
                    }
                }
            }
            TraitOperation::Sync(mut future) => match future.as_mut().poll(cx) {
                Poll::Pending => {
                    self.pending = Some(TraitOperation::Sync(future));
                    Poll::Pending
                }
                Poll::Ready(Err(error)) if is_given_up(&error) => Poll::Ready(Ok(())),
                Poll::Ready(result) => Poll::Ready(result),
            },
            TraitOperation::Seek {
                mut future,
                position,
                retryable,
            } => {
                let retryable = retryable && retain_seek;
                match future.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.pending = Some(TraitOperation::Seek {
                            future,
                            position,
                            retryable,
                        });
                        Poll::Pending
                    }
                    Poll::Ready(result) => {
                        if !retryable {
                            return Poll::Ready(result.map(|_| ()));
                        }
                        let observed = result.as_ref().map(|_| ()).map_err(copy_io_error);
                        self.seek_credit = Some(TraitSeekCredit { position, result });
                        Poll::Ready(observed)
                    }
                }
            }
        }
    }
}

fn poll_trait_operation<T>(
    state: &mut TraitIoState,
    role: usize,
    cx: &Context<'_>,
    poll: impl FnOnce(&mut TraitIoState, &mut Context<'_>) -> Poll<T>,
) -> Poll<T> {
    let waiters = Arc::clone(&state.waiters);
    waiters.register(role, cx.waker());
    let waker = Waker::from(Arc::clone(&waiters));
    let result = poll(state, &mut Context::from_waker(&waker));
    if result.is_ready() {
        waiters.clear(role);
    }
    result
}

impl IoUringFile {
    fn prepare_synchronous_operation(&self, rewind: bool, new_write: bool) -> io::Result<()> {
        let mut state = self.trait_io.lock();
        if state.pending.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "collect the pending io_uring trait operation before a synchronous operation",
            ));
        }
        if rewind {
            let _cursor_guard = self.inner.cursor_lock.lock();
            state.rewind_read_ahead(&self.inner)?;
        }
        if new_write {
            state.write_credit = None;
            // A synchronous write, seek or resize also ends a previous trait
            // seek. Reusing its result after the cursor or EOF changes would
            // skip the new seek, including a newly valid End-relative seek.
            state.seek_credit = None;
        }
        Ok(())
    }

    fn submit_trait_io<T: Send + 'static>(
        inner: &Arc<IoUringFileInner>,
        operation: impl FnOnce(&Self) -> io::Result<T> + Send + 'static,
    ) -> TraitIoFuture<T> {
        let file = Self {
            inner: Arc::clone(inner),
            trait_io: Mutex::new(TraitIoState::default()),
        };
        let run = move || {
            let _cursor_guard = file.inner.cursor_lock.lock();
            operation(&file)
        };
        // Match File's placement policy without restoring restricted SPAWN
        // authority. A rejected pool or absent pool retains the inline fallback.
        match crate::cx::Cx::current().and_then(|cx| cx.blocking_pool_handle_for_inheritance()) {
            // A runtime that forbids blocking work gets an error, not the inline run below and not a panic.
            Some(pool) if pool.forbids_blocking() => {
                Box::pin(std::future::ready(Err::<T, io::Error>(
                    crate::runtime::spawn_blocking::forbidden_io_error(),
                )))
            }
            Some(pool) => Box::pin(crate::runtime::spawn_blocking::spawn_blocking_on_pool(
                pool, run,
            )),
            None => Box::pin(std::future::ready(run())),
        }
    }

    /// [`Self::submit_trait_io`] for a request whose buffer the kernel owns
    /// until its completion: the region of the current task answers for it.
    fn submit_trait_transfer<T: Send + 'static>(
        inner: &Arc<IoUringFileInner>,
        request: impl FnOnce(&Self, Requester<'_>) -> io::Result<T> + Send + 'static,
    ) -> TraitIoFuture<T> {
        let (worker, waiter) = RegionOperation::begin();
        let result = Self::submit_trait_io(inner, move |file| {
            worker.run(file, |requester| request(file, requester))
        });
        Box::pin(async move {
            let result = result.await;
            drop(waiter);
            result
        })
    }
}

impl AsyncRead for IoUringFile {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let inner = &this.inner;
        poll_trait_operation(this.trait_io.get_mut(), 0, cx, |state, task| {
            loop {
                if let Some(read) = state.read_ahead.as_mut() {
                    let count = (read.bytes.len() - read.consumed).min(buf.remaining());
                    buf.unfilled()[..count]
                        .copy_from_slice(&read.bytes[read.consumed..read.consumed + count]);
                    buf.advance(count);
                    read.consumed += count;
                    if read.consumed == read.bytes.len() {
                        state.read_ahead = None;
                    }
                    return Poll::Ready(Ok(()));
                }
                match state.pending.take() {
                    Some(TraitOperation::Read { mut future, start }) => {
                        match future.as_mut().poll(task) {
                            Poll::Pending => {
                                state.pending = Some(TraitOperation::Read { future, start });
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(error)) if is_given_up(&error) => {
                                retry_given_up()?;
                            }
                            Poll::Ready(result) => {
                                let bytes = result?;
                                if bytes.is_empty() {
                                    return Poll::Ready(Ok(()));
                                }
                                state.read_ahead = Some(TraitReadAhead { bytes, consumed: 0 });
                            }
                        }
                    }
                    None => {
                        let length = buf.remaining().min(TRAIT_IO_CHUNK_BYTES);
                        let start = inner.position.load(Ordering::Relaxed);
                        let future = Self::submit_trait_transfer(inner, move |file, requester| {
                            let mut bytes = vec![0; length];
                            let offset = file.inner.position.load(Ordering::Relaxed);
                            let count = file.blocking_read_at(&mut bytes, offset, requester)?;
                            file.inner
                                .position
                                .store(offset.saturating_add(count as u64), Ordering::Relaxed);
                            bytes.truncate(count);
                            Ok(bytes)
                        });
                        state.pending = Some(TraitOperation::Read { future, start });
                    }
                    other => {
                        state.pending = other;
                        match state.settle(task, true, true) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(result) => result?,
                        }
                    }
                }
            }
        })
    }
}

impl AsyncWrite for IoUringFile {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let inner = &this.inner;
        poll_trait_operation(this.trait_io.get_mut(), 1, cx, |state, task| {
            if let Some(credit) = state.write_credit.take()
                && buf.starts_with(&credit.chunk)
            {
                return Poll::Ready(credit.result);
            }
            loop {
                match state.pending.take() {
                    Some(TraitOperation::Write {
                        mut future,
                        chunk,
                        retryable,
                    }) if retryable && buf.starts_with(&chunk) => {
                        return match future.as_mut().poll(task) {
                            Poll::Pending => {
                                state.pending = Some(TraitOperation::Write {
                                    future,
                                    chunk,
                                    retryable,
                                });
                                Poll::Pending
                            }
                            Poll::Ready(Err(error)) if is_given_up(&error) => {
                                retry_given_up()?;
                                continue;
                            }
                            Poll::Ready(result) => Poll::Ready(result),
                        };
                    }
                    None => {
                        state.rewind_read_ahead(inner)?;
                        let chunk = Arc::new(buf[..buf.len().min(TRAIT_IO_CHUNK_BYTES)].to_vec());
                        let submitted = Arc::clone(&chunk);
                        let future = Self::submit_trait_transfer(inner, move |file, requester| {
                            let offset = file.inner.position.load(Ordering::Relaxed);
                            let written = file.blocking_write_at(&submitted, offset, requester)?;
                            file.inner
                                .position
                                .store(offset.saturating_add(written as u64), Ordering::Relaxed);
                            Ok(written)
                        });
                        state.pending = Some(TraitOperation::Write {
                            future,
                            chunk,
                            retryable: true,
                        });
                    }
                    other => {
                        state.pending = other;
                        match state.settle(task, false, true) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(result) => result?,
                        }
                    }
                }
            }
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let inner = &this.inner;
        poll_trait_operation(this.trait_io.get_mut(), 2, cx, |state, task| {
            loop {
                match state.pending.take() {
                    Some(TraitOperation::Sync(mut future)) => {
                        return match future.as_mut().poll(task) {
                            Poll::Pending => {
                                state.pending = Some(TraitOperation::Sync(future));
                                Poll::Pending
                            }
                            Poll::Ready(Err(error)) if is_given_up(&error) => {
                                retry_given_up()?;
                                continue;
                            }
                            Poll::Ready(result) => Poll::Ready(result),
                        };
                    }
                    None => {
                        let future = Self::submit_trait_transfer(inner, |file, requester| {
                            file.blocking_sync(true, requester)
                        });
                        state.pending = Some(TraitOperation::Sync(future));
                    }
                    other => {
                        state.pending = other;
                        match state.settle(task, true, true) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(result) => result?,
                        }
                    }
                }
            }
        })
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl AsyncSeek for IoUringFile {
    fn poll_seek(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pos: SeekFrom,
    ) -> Poll<io::Result<u64>> {
        if let SeekFrom::Start(offset) = pos {
            Self::checked_io_offset(offset)?;
        }
        let this = self.get_mut();
        let inner = &this.inner;
        poll_trait_operation(this.trait_io.get_mut(), 3, cx, |state, task| {
            // A foreign operation may have collected this seek and then moved
            // the cursor itself. Report the original result without applying a
            // relative offset again or discarding a later write's completion.
            if let Some(credit) = state.seek_credit.take()
                && credit.position == pos
            {
                return Poll::Ready(credit.result);
            }
            // A deliberate cursor operation starts a new write sequence,
            // matching File: identical bytes after seeking are a new write.
            state.write_credit = None;
            loop {
                match state.pending.take() {
                    Some(TraitOperation::Seek {
                        mut future,
                        position,
                        retryable,
                    }) if retryable && position == pos => {
                        return match future.as_mut().poll(task) {
                            Poll::Pending => {
                                state.pending = Some(TraitOperation::Seek {
                                    future,
                                    position,
                                    retryable,
                                });
                                Poll::Pending
                            }
                            Poll::Ready(result) => Poll::Ready(result),
                        };
                    }
                    None => {
                        state.rewind_read_ahead(inner)?;
                        state.pending = Some(TraitOperation::Seek {
                            future: Self::submit_trait_io(inner, move |file| file.seek_locked(pos)),
                            position: pos,
                            retryable: true,
                        });
                    }
                    other => {
                        state.pending = other;
                        match state.settle(task, false, false) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(result) => result?,
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
#[path = "uring_inline_tests.rs"]
mod tests;
