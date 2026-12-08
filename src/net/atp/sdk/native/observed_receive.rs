//! Keep the local receive result when runtime cancellation wins the task join.

use super::{NativeReceiveOutcome, NativeReceiver, NativeTransferError};
use crate::cx::{Cx, Scope};
use crate::runtime::TaskHandle;
use crate::types::Policy;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

type ReceiveResult = Result<NativeReceiveOutcome, NativeTransferError>;

/// Read-only access to the result of a single scope-owned receive.
///
/// Clones share one result, including local publication paths and any Proof or
/// cleanup errors. Reading the result neither consumes it nor affects the task.
/// An empty observation does not establish that the destination was untouched.
#[derive(Debug, Clone)]
pub struct NativeReceiveObserver {
    result: Arc<OnceLock<ReceiveResult>>,
}

impl NativeReceiveObserver {
    /// Borrow the actual transport result, once it has returned.
    ///
    /// A pending, never-started or forcibly retired receive may have no result.
    /// Use the task handle to wait for retirement or request cancellation.
    #[must_use]
    pub fn outcome(&self) -> Option<&Result<NativeReceiveOutcome, NativeTransferError>> {
        self.result.get()
    }

    fn spawn<P, F, Fut>(
        cx: &Cx,
        scope: &Scope<'_, P>,
        receive: F,
    ) -> Result<(TaskHandle<()>, Self), NativeTransferError>
    where
        P: Policy,
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = ReceiveResult> + Send + 'static,
    {
        let result = Arc::new(OnceLock::new());
        let retained = Arc::clone(&result);
        let worker = cx
            .spawn_in(scope, move |child| {
                let future: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
                    if child.is_cancel_requested() {
                        return;
                    }
                    let outcome = receive(child).await;
                    // There is exactly one writer. Record before the runtime
                    // classifies completion; no cancellation point intervenes.
                    retained.set(outcome).expect("single native receive result");
                });
                future
            })
            .map_err(NativeTransferError::Spawn)?;
        Ok((worker, Self { result }))
    }
}

impl NativeReceiver {
    /// Start this bound receiver with independent access to its publication result.
    ///
    /// The worker owns the existing bound socket and admission slot. Its join
    /// reports runtime retirement. Inspect the observer for the transfer result
    /// even after a cancelled join. A committed report may carry a later Proof
    /// or cleanup error. Successful task retirement alone does not establish
    /// publication, and an absent result cannot establish rollback.
    ///
    /// # Errors
    /// Returns the immediate spawn error, releasing the socket and its slot.
    pub fn spawn_observed<P: Policy>(
        self,
        cx: &Cx,
        scope: &Scope<'_, P>,
    ) -> Result<(TaskHandle<()>, NativeReceiveObserver), NativeTransferError> {
        NativeReceiveObserver::spawn(cx, scope, move |child| async move {
            self.receive_with_outcome(&child).await
        })
    }
}

#[cfg(test)]
#[path = "observed_receive_inline_tests.rs"]
mod tests;
