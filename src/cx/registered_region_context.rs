//! A checked obligation owner for work borrowing a child region.
//!
//! The holder is an ordinary admitted task, parked until its caller releases
//! the registration. Its identity, quota, cancellation and retirement all
//! follow the existing runtime paths (br-asupersync-3dridc).

use super::{ChildRegion, Cx, cap};
use crate::channel::oneshot;
use crate::runtime::{JoinError, SpawnError, TaskHandle};
use crate::types::PanicPayload;
use std::fmt;
use std::future::{Future, poll_fn};
use std::marker::PhantomData;
use std::pin::pin;

/// Failure to register a real task context in a child region.
#[derive(Debug)]
#[non_exhaustive]
pub enum RegisterRegionContextError {
    /// The caller lacks task-spawn authority or its runtime is unavailable.
    Spawn(SpawnError),
    /// The holder task was refused or failed before publishing its context.
    Task(JoinError),
}

impl fmt::Display for RegisterRegionContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(error) => write!(f, "region context spawn failed: {error:?}"),
            Self::Task(error) => write!(f, "region context admission failed: {error:?}"),
        }
    }
}

impl std::error::Error for RegisterRegionContextError {}

impl From<SpawnError> for RegisterRegionContextError {
    fn from(error: SpawnError) -> Self {
        Self::Spawn(error)
    }
}

/// A real child-region task identity retained for borrowed caller work.
///
/// Created by [`ChildRegion::register_context`]. Pass [`Self::cx`] to checked
/// channels, semaphores, pools, and obligation admission. The caller can use
/// borrowed or `!Send` data: the holder task only waits for this guard's
/// release and never executes the caller's work.
///
/// The registration consumes one ordinary task slot in the child region and
/// inherits the principal's capabilities and budgets. Region or ancestor
/// cancellation reaches its context, but cannot retire the holder while this
/// guard lives. A root drain therefore remains pending until the registration
/// is released. The guard borrows its `ChildRegion`, so that handle cannot be
/// consumed by `close` while the registration is still in use.
///
/// Resolve, drop according to the primitive's normal cleanup contract, or
/// explicitly transfer every checked obligation before releasing this guard.
/// Release does not commit or abort outstanding obligations for the caller:
/// the holder's normal completion audit and configured leak policy apply.
///
/// Dropping the guard synchronously revokes checked admission in every cloned
/// context, then releases the holder task. Use [`Self::close`] to also await
/// actual task retirement. Clones do not extend the registration's lifetime;
/// after release they cannot admit or receive transferred obligations.
///
/// The registration does not replace the caller's ambient `Cx::current()`.
/// Pass its context explicitly to the operations it should own.
#[must_use = "retain the registration while using its checked task context"]
pub struct RegisteredRegionContext<'region, Caps = cap::All> {
    cx: Cx<Caps>,
    release: Option<oneshot::Sender<()>>,
    task: TaskHandle<()>,
    _region: PhantomData<&'region ChildRegion<Caps>>,
}

impl<Caps> fmt::Debug for RegisteredRegionContext<'_, Caps> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredRegionContext")
            .field("region_id", &self.cx.region_id())
            .field("task_id", &self.cx.task_id())
            .field("released", &self.release.is_none())
            .finish_non_exhaustive()
    }
}

impl<Caps> RegisteredRegionContext<'_, Caps> {
    /// The admitted holder's capability context.
    ///
    /// Checked obligations are owned by this actual task in the child region.
    /// Cancellation, inherited budgets, and capability restrictions apply to
    /// each operation made through it.
    #[must_use]
    pub fn cx(&self) -> &Cx<Caps> {
        &self.cx
    }

    /// Revoke checked admission, release the holder, and await its retirement.
    ///
    /// This is a retirement wait; cancellation cannot interrupt it. Dropping
    /// the wait still releases the registration and leaves the region to drain
    /// the task. All caller-owned obligations must be resolved or transferred
    /// first, as for dropping the guard.
    ///
    /// # Errors
    ///
    /// Reports the holder's actual task outcome, including cancellation or
    /// panic. Cancellation acknowledged by the holder can complete normally
    /// under the ordinary task completion policy.
    pub async fn close(mut self) -> Result<(), JoinError> {
        self.release();
        poll_fn(|cx| self.task.poll_join(cx)).await
    }

    fn release(&mut self) {
        if let Some(release) = self.release.take() {
            // This is the same shared generation handle retained by every Cx
            // clone. Fence it before the holder can finish its mailbox sweep.
            // The local sender still releases the holder if revocation unwinds.
            self.cx.revoke_obligation_admission();
            drop(release);
        }
    }
}

impl<Caps> Drop for RegisteredRegionContext<'_, Caps> {
    fn drop(&mut self) {
        self.release();
    }
}

impl<Caps> ChildRegion<Caps>
where
    Caps: cap::HasSpawn + Send + Sync + 'static,
{
    /// Register a task-backed context for borrowed work in this child region.
    ///
    /// The ordinary [`Self::cx`] is a spawning principal, with no live holder
    /// identity for checked obligations. This method admits one real task and
    /// lends its context through a guard. Checked operations on that context
    /// participate in this region's obligation quota and close protocol,
    /// without requiring the caller's work or data to be `Send + 'static`.
    ///
    /// Each live registration costs one task slot. Multiple registrations have
    /// distinct task identities. Capabilities and budgets inherit from this
    /// region's principal and cannot widen its authority. Cancellation may
    /// race with successful registration; check the returned context normally.
    ///
    /// Dropping a pending registration releases any admitted holder even if
    /// its context was published concurrently. No task is started when this
    /// future is never polled. Release the returned guard after resolving its
    /// obligations and before closing the child region; see
    /// [`RegisteredRegionContext`] for the complete lifetime contract.
    ///
    /// # Errors
    ///
    /// Returns [`RegisterRegionContextError::Spawn`] without spawn authority or
    /// runtime wiring. Later task admission failure (for example a closing
    /// region or exhausted task quota), or failure before context publication,
    /// is reported through [`RegisterRegionContextError::Task`].
    pub async fn register_context(
        &self,
    ) -> Result<RegisteredRegionContext<'_, Caps>, RegisterRegionContextError> {
        let (publish, mut admitted) = oneshot::channel();
        let (release, mut released) = oneshot::channel();
        let mut task = self.cx().spawn(move |cx| async move {
            let mut holder = HolderWait {
                cx: cx.retype::<cap::None>(),
                cancel_waker: None,
                cancellation_observed: false,
            };
            let _ = publish.send_blocking(cx);
            let mut released = pin!(released.recv_uninterruptible());
            poll_fn(|task| {
                // Acknowledge cancellation without releasing the holder.
                // Register-then-check closes the wake race; after one ack the
                // task parks on release rather than repeatedly polling cancel.
                if !holder.cancellation_observed {
                    holder.cancel_waker = Some(
                        holder
                            .cx
                            .refresh_cancel_waker(holder.cancel_waker, task.waker()),
                    );
                    if holder.cx.checkpoint().is_err() {
                        holder.cancellation_observed = true;
                        holder.clear_cancel_waker();
                    }
                }
                released.as_mut().poll(task).map(|_| ())
            })
            .await;
        })?;
        let cx = match admitted.recv_uninterruptible().await {
            Ok(cx) => cx,
            Err(_) => {
                drop(release);
                let error = poll_fn(|cx| task.poll_join(cx))
                    .await
                    .err()
                    .unwrap_or_else(|| {
                        JoinError::Panicked(PanicPayload::new(
                            "region holder omitted its admitted context",
                        ))
                    });
                return Err(RegisterRegionContextError::Task(error));
            }
        };
        Ok(RegisteredRegionContext {
            cx,
            release: Some(release),
            task,
            _region: PhantomData,
        })
    }
}

/// Cancellation registration belongs to the holder future, not the caller.
struct HolderWait {
    cx: Cx<cap::None>,
    cancel_waker: Option<super::CancelWakerToken>,
    cancellation_observed: bool,
}

impl HolderWait {
    fn clear_cancel_waker(&mut self) {
        if let Some(token) = self.cancel_waker.take() {
            self.cx.clear_cancel_waker(token);
        }
    }
}

impl Drop for HolderWait {
    fn drop(&mut self) {
        self.clear_cancel_waker();
    }
}
