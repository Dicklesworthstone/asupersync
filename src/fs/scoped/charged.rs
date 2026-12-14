//! Explicit byte-charged filesystem work with region-owned retirement.

use super::{ScopedFs, ScopedFsError};
use crate::cx::Cx;
use crate::cx::cap::{CapSetRuntimeMask, HasIo, HasSpawn};
use crate::runtime::DrainedBlockingSubmitError;
use std::fmt;
use std::io;
use std::path::PathBuf;

/// Failure of an explicitly byte-charged filesystem operation.
///
/// Ordinary filesystem operations keep returning [`ScopedFsError`]. This
/// separate type preserves their existing exhaustive error matching while
/// retaining the charged blocking gateway's admission diagnostics.
#[derive(Debug)]
#[non_exhaustive]
pub enum ChargedScopedFsError {
    /// I/O authority, checkpoint, operation, or admitted-task retirement failed.
    Fs(ScopedFsError),
    /// The charged controller could not be admitted, its caller was cancelled
    /// during admission, or the controller failed.
    ///
    /// An interrupted admission wait is not a physical-retirement barrier:
    /// the region still owns any controller waiting to dispose of its captures.
    Admission(DrainedBlockingSubmitError),
}

impl fmt::Display for ChargedScopedFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fs(error) => fmt::Display::fmt(error, f),
            Self::Admission(error) => write!(f, "charged scoped filesystem admission: {error}"),
        }
    }
}

impl std::error::Error for ChargedScopedFsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Fs(error) => Some(error),
            Self::Admission(error) => Some(error),
        }
    }
}

impl From<ScopedFsError> for ChargedScopedFsError {
    fn from(error: ScopedFsError) -> Self {
        Self::Fs(error)
    }
}

impl From<DrainedBlockingSubmitError> for ChargedScopedFsError {
    fn from(error: DrainedBlockingSubmitError) -> Self {
        Self::Admission(error)
    }
}

impl<Caps> ScopedFs<Caps>
where
    Caps: HasIo + HasSpawn + CapSetRuntimeMask + Send + Sync + 'static,
{
    /// Run region-owned filesystem work with an explicit captured-heap charge.
    ///
    /// Unlike [`Self::run_io`], this can enter a
    /// [`BoundedBytes`](crate::runtime::BlockingAdmissionPolicy::BoundedBytes)
    /// blocking pool. Queue or byte saturation suspends admission without
    /// running the operation inline or starting a fallback thread. A charge
    /// that cannot fit is a typed permanent refusal.
    ///
    /// `declared_heap_bytes` describes heap allocations owned by the operation's
    /// captures behind pointers; include retained capacity, not just used
    /// length. The pool separately measures the full queued closure's inline
    /// storage, including this adapter. Waiting submissions, shared heap,
    /// runtime metadata, memory allocated by the OS call, and results transferred
    /// to a live caller are outside this accounting. It is not a whole-process
    /// memory bound. Use [`Self::write_charged`] to charge a path and byte buffer
    /// automatically.
    ///
    /// Both explicit I/O and spawn authority are required. The operation runs
    /// with its own child context installed, rechecks I/O authority at execution,
    /// and can checkpoint between OS calls. No operation is run inline on pool
    /// refusal; unadmitted capture destruction follows the charged gateway's
    /// existing controller-task retirement rules.
    ///
    /// # Cancellation and retirement
    ///
    /// After the admission wait succeeds, cancellation is forwarded to the
    /// operation and this wait drains physical retirement, preserving its actual
    /// `io::Result`. A running syscall cannot be interrupted. The reservation
    /// remains until
    /// the closure, captures, and any retained panic payload retire. Failed
    /// panic-payload disposal retains the existing pool quarantine reservation.
    ///
    /// Cancellation while this method is awaiting admission can instead return
    /// [`ChargedScopedFsError::Admission`] before capture disposal finishes.
    /// Dropping either phase's future requests cancellation; the region retains
    /// its controller until disposal completes. Region close remains the drain
    /// backstop. Neither cancellation nor future drop promises filesystem
    /// rollback. Published caller-owned results have their ordinary lifetime.
    ///
    /// # Errors
    ///
    /// Reports authority/checkpoint failures, charged admission refusal or
    /// interruption, and the admitted operation's I/O or retirement failure.
    pub async fn run_io_charged<F, T>(
        &self,
        declared_heap_bytes: usize,
        operation: F,
    ) -> Result<T, ChargedScopedFsError>
    where
        F: FnOnce(Cx<Caps>) -> io::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        if !self.cx.capabilities().io {
            return Err(ScopedFsError::CapabilityDenied.into());
        }
        self.cx.checkpoint().map_err(ScopedFsError::Checkpoint)?;
        let handle = self
            .cx
            .submit_blocking_drained_charged(declared_heap_bytes, move |child| {
                let _ambient = child.clone().set_current_restricted();
                crate::cx::io_gate::require_ambient_io("scoped_fs")?;
                child
                    .checkpoint()
                    .map_err(|error| io::Error::new(io::ErrorKind::Interrupted, error))?;
                operation(child)
            })
            .await?;
        self.finish_io(handle).await.map_err(Into::into)
    }

    /// Create or truncate a file and write owned bytes with explicit pool
    /// accounting for the path and the buffer's retained allocation.
    ///
    /// Charges `path.capacity() + contents.capacity()`, including spare
    /// capacity. The blocking pool additionally accounts for the queued
    /// closure's inline storage. The charge is held through actual operation
    /// and capture retirement; it is not merely a queue-entry charge.
    ///
    /// Uses the platform's ordinary write semantics, as [`Self::write`].
    /// There is no atomic replacement, rollback, or durability barrier.
    /// Cancellation and admission behavior follow [`Self::run_io_charged`].
    ///
    /// # Errors
    ///
    /// Charge arithmetic overflow returns an I/O `InvalidInput` error before
    /// admission or filesystem access. Other failures retain the charged
    /// gateway's diagnostics or the operation's actual I/O error.
    ///
    /// ```no_run
    /// use asupersync::cx::{ChargedScopedFsError, Cx};
    /// use std::path::PathBuf;
    ///
    /// async fn persist(
    ///     cx: &Cx,
    ///     path: PathBuf,
    ///     bytes: Vec<u8>,
    /// ) -> Result<(), ChargedScopedFsError> {
    ///     cx.scoped_fs().write_charged(path, bytes).await
    /// }
    /// ```
    pub async fn write_charged(
        &self,
        path: impl Into<PathBuf>,
        contents: Vec<u8>,
    ) -> Result<(), ChargedScopedFsError> {
        let path = path.into();
        let declared_heap_bytes = path
            .capacity()
            .checked_add(contents.capacity())
            .ok_or_else(|| {
                ScopedFsError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "scoped filesystem path and buffer charge overflow",
                ))
            })?;
        self.run_io_charged(declared_heap_bytes, move |_| std::fs::write(path, contents))
            .await
    }
}
