//! Charged blocking admission with a real region-owned retirement barrier.

use super::{DrainedBlockingHandle, DrainedBlockingState, DrainedBlockingWait};
use crate::channel::oneshot;
use crate::cx::Cx;
use crate::runtime::blocking_pool::{
    BlockingPanicReport, BlockingPoolHandle, BlockingSpawnErrorKind, discard_panic_payload,
};
use crate::runtime::{JoinError, SpawnError};
use crate::sync::pl::Mutex;
use crate::types::{CancelReason, PanicPayload};
use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

/// Failure to admit region-owned blocking work with an explicit heap charge.
///
/// Queue and live-byte saturation park the submission rather than returning
/// an error. A final pool refusal is reported only after its unadmitted
/// captures have been destroyed. Cancellation interrupts the caller's wait,
/// but the region retains the controller until its captures retire.
#[derive(Debug)]
#[non_exhaustive]
pub enum DrainedBlockingSubmitError {
    /// The runtime could not create the region-owned controller.
    Spawn(SpawnError),
    /// The pool permanently refused admission, for example because the
    /// charge cannot fit, blocking is forbidden, or the pool has shut down.
    Admission(BlockingSpawnErrorKind),
    /// The caller was cancelled while waiting, or the controller failed.
    /// A panic while destroying refused captures takes precedence over the
    /// admission refusal.
    Task(JoinError),
}

impl fmt::Display for DrainedBlockingSubmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(error) => write!(f, "blocking controller spawn failed: {error:?}"),
            Self::Admission(kind) => write!(f, "charged blocking admission refused: {kind:?}"),
            Self::Task(error) => write!(f, "charged blocking submission interrupted: {error:?}"),
        }
    }
}

impl std::error::Error for DrainedBlockingSubmitError {}

impl From<SpawnError> for DrainedBlockingSubmitError {
    fn from(error: SpawnError) -> Self {
        Self::Spawn(error)
    }
}

pub(crate) async fn finish_charged_submission<T, Caps>(
    cx: &Cx<Caps>,
    mut handle: DrainedBlockingHandle<T>,
    mut receipt: oneshot::Receiver<Result<(), BlockingSpawnErrorKind>>,
) -> Result<DrainedBlockingHandle<T>, DrainedBlockingSubmitError> {
    match receipt.recv(cx).await {
        Ok(Ok(())) => Ok(handle),
        Ok(Err(kind)) => {
            // The refusal receipt follows capture disposal, but the runtime
            // task must also retire before a final admission error is exposed.
            match handle.join().await {
                Err(error @ JoinError::Panicked(_)) => Err(DrainedBlockingSubmitError::Task(error)),
                _ => Err(DrainedBlockingSubmitError::Admission(kind)),
            }
        }
        Err(oneshot::RecvError::Cancelled) => {
            // Dropping the local handle closes the claim gate and requests
            // cancellation. Its controller remains owned by the region.
            Err(DrainedBlockingSubmitError::Task(JoinError::Cancelled(
                cx.cancel_reason().unwrap_or_else(CancelReason::shutdown),
            )))
        }
        Err(oneshot::RecvError::Closed | oneshot::RecvError::PolledAfterCompletion) => {
            let error = handle.join().await.err().unwrap_or_else(|| {
                JoinError::Panicked(PanicPayload::new(
                    "charged blocking controller omitted its admission receipt",
                ))
            });
            Err(DrainedBlockingSubmitError::Task(error))
        }
    }
}

impl<T> DrainedBlockingState<T> {
    fn publish_charged_result(&self, value: T) {
        let mut inner = self.inner.lock();
        debug_assert!(!inner.finished, "blocking result published once");
        if inner.abandoned {
            drop(inner);
            // Let the pool catch a result-destructor panic: it must destroy
            // that payload, or quarantine the charge, before reporting done.
            drop(value);
            self.inner.lock().finished = true;
        } else {
            inner.result = Some(Ok(value));
            inner.finished = true;
        }
        // No result waker: only pool completion opens the controller's
        // barrier, after captures, panic payloads, and the charge retire.
    }
}

struct ChargedWait<T>(DrainedBlockingWait<T>);

impl<T> Drop for ChargedWait<T> {
    fn drop(&mut self) {
        if let Some(task) = self.0.task.as_ref() {
            task.clear_done_waiter();
        }
    }
}

pub(crate) async fn drive_drained_blocking_charged<Caps, F, T>(
    cx: Cx<Caps>,
    pool: BlockingPoolHandle,
    declared_heap_bytes: usize,
    work: F,
    state: Arc<DrainedBlockingState<T>>,
    admitted: oneshot::Sender<Result<(), BlockingSpawnErrorKind>>,
) where
    Caps: Send + Sync + 'static,
    F: FnOnce(Cx<Caps>) -> T + Send + 'static,
    T: Send + 'static,
{
    let control = cx.retype::<crate::cx::cap::All>();
    let publication = Arc::clone(&state);
    let job = move || {
        if cx.checkpoint().is_err() {
            publication.cancel(cx.cancel_reason().unwrap_or_else(CancelReason::shutdown));
        }
        let claimed = publication.inner.lock().cancel.is_none();
        if claimed {
            let value = work(cx);
            publication.publish_charged_result(value);
        }
        // No panic interception here. The pool owns both the original panic
        // payload and this closure's reservation, including capture Drop.
    };
    let panic_report: BlockingPanicReport = Arc::new(Mutex::new(None));
    let mut admission = pool.submit_charged_observed(
        job,
        declared_heap_bytes,
        control.budget().priority,
        Arc::clone(&panic_report),
    );
    let mut admitted = Some(admitted);
    let mut wait = ChargedWait(DrainedBlockingWait {
        cx: control,
        state,
        task: None,
        cancel_waker: None,
        cancellation_observed: false,
        done: false,
    });
    poll_fn(|poll_cx| {
        let wait = &mut wait.0;
        if !wait.cancellation_observed {
            wait.cancel_waker = Some(
                wait.cx
                    .refresh_cancel_waker(wait.cancel_waker, poll_cx.waker()),
            );
            if wait.cx.checkpoint().is_err() {
                wait.cancellation_observed = true;
                wait.state.cancel(
                    wait.cx
                        .cancel_reason()
                        .unwrap_or_else(CancelReason::shutdown),
                );
                if let Some(task) = wait.task.as_ref() {
                    task.cancel();
                }
                if let Some(token) = wait.cancel_waker.take() {
                    wait.cx.clear_cancel_waker(token);
                }
            }
        }
        if wait.task.is_none() {
            // Cancellation fences execution, but it cannot drop captures on
            // an executor merely because a byte/queue limit is saturated.
            match Pin::new(&mut admission).poll(poll_cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(task)) => {
                    if wait.cancellation_observed {
                        task.cancel();
                    }
                    wait.task = Some(task);
                    let _ = admitted
                        .take()
                        .expect("one admission receipt")
                        .send_blocking(Ok(()));
                }
                Poll::Ready(Err(refused)) => {
                    let kind = refused.kind();
                    // A permanent refusal has no pool worker or reservation.
                    // Retire the unadmitted captures here, as for raw pool
                    // refusal, and contain a capture/payload destructor panic.
                    let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                        move || drop(refused),
                    )) {
                        Ok(()) => Err(JoinError::Cancelled(
                            wait.cx
                                .cancel_reason()
                                .unwrap_or_else(CancelReason::shutdown),
                        )),
                        Err(payload) => {
                            let diagnostic = PanicPayload::new(crate::cx::scope::payload_to_string(
                                &payload,
                            ));
                            discard_panic_payload(payload);
                            Err(JoinError::Panicked(diagnostic))
                        }
                    };
                    wait.state.finish(result);
                    let _ = admitted
                        .take()
                        .expect("one admission receipt")
                        .send_blocking(Err(kind));
                    return Poll::Ready(());
                }
            }
        }
        let task = wait.task.as_ref().expect("admitted blocking task");
        if task.poll_done(poll_cx).is_pending() {
            return Poll::Pending;
        }
        if let Some(panic) = panic_report.lock().take() {
            wait.state.finish(Err(JoinError::Panicked(panic)));
        } else if !wait.state.inner.lock().finished {
            let reason = {
                let inner = wait.state.inner.lock();
                match (inner.cancel.as_ref(), wait.cx.cancel_reason()) {
                    (Some(queued), Some(current)) => {
                        let mut reason = queued.clone();
                        reason.strengthen(&current);
                        reason
                    }
                    (Some(queued), None) => queued.clone(),
                    (None, current) => current.unwrap_or_else(CancelReason::shutdown),
                }
            };
            wait.state.finish(Err(JoinError::Cancelled(reason)));
        }
        Poll::Ready(())
    })
    .await;
    wait.0.done = true;
    let panic = wait.0.state.inner.lock().panic.clone();
    if let Some(panic) = panic {
        // Preserve the original message in the public handle while also
        // classifying the region-owned runtime task as panicked.
        panic!("charged drained blocking operation panicked: {panic}");
    }
}
